//! Sample echo origin for Tunnello playbook / benchmark / integration tests.
//!
//! - HTTP echo: any path returns a JSON summary (method, path, headers with
//!   `authorization`/`cookie` redacted, body length and a truncated body
//!   preview). `GET /bytes?n=N` returns exactly `N` bytes (pattern
//!   `i % 251`), capped at 64 MiB. `/ws` upgrades to a WebSocket echo.
//! - TCP echo: bytes are echoed back; half-close in one direction shuts
//!   down the write side of the other direction after draining.
//!
//! Both listeners bind loopback only (enforced in [`EchoConfig::validate`]);
//! this is a test origin, not a public server. It holds no state and logs
//! nothing per request.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

pub const MAX_HEAD_BYTES: usize = 64 * 1024;
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_BYTES_ROUTE: u64 = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum EchoError {
    #[error("echo config: {0}")]
    Config(String),
    #[error("echo io: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct EchoConfig {
    pub http_addr: SocketAddr,
    pub tcp_addr: SocketAddr,
}

impl Default for EchoConfig {
    fn default() -> Self {
        Self {
            http_addr: "127.0.0.1:18080".parse().expect("static addr"),
            tcp_addr: "127.0.0.1:18081".parse().expect("static addr"),
        }
    }
}

impl EchoConfig {
    pub fn validate(&self) -> Result<(), EchoError> {
        for (name, addr) in [("http", self.http_addr), ("tcp", self.tcp_addr)] {
            if !addr.ip().is_loopback() {
                return Err(EchoError::Config(format!(
                    "{name} bind {addr} is not loopback; echo origin binds loopback only"
                )));
            }
        }
        Ok(())
    }
}

/// Handle to a running echo origin. Dropping it does not stop the tasks;
/// call [`EchoHandle::shutdown`] (or drop after shutdown) explicitly.
pub struct EchoHandle {
    pub http_addr: SocketAddr,
    pub tcp_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl EchoHandle {
    pub fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Bind both listeners (port 0 allowed; actual addresses are in the handle)
/// and spawn accept loops.
pub async fn start_echo(config: EchoConfig) -> Result<EchoHandle, EchoError> {
    config.validate()?;
    let http_listener = TcpListener::bind(config.http_addr).await?;
    let tcp_listener = TcpListener::bind(config.tcp_addr).await?;
    let http_addr = http_listener.local_addr()?;
    let tcp_addr = tcp_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let http_task = tokio::spawn(serve_http(http_listener, shutdown_rx.clone()));
    let tcp_task = tokio::spawn(serve_tcp(tcp_listener, shutdown_rx));
    Ok(EchoHandle {
        http_addr,
        tcp_addr,
        shutdown_tx,
        tasks: vec![http_task, tcp_task],
    })
}

async fn serve_http(listener: TcpListener, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            accepted = listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    // Without NODELAY, the head+body two-write response hits
                    // Nagle/delayed-ACK and every request costs ~40 ms,
                    // which would mask the tunnel latency being measured.
                    let _ = stream.set_nodelay(true);
                    tokio::spawn(handle_http_conn(stream));
                }
            }
        }
    }
}

async fn serve_tcp(listener: TcpListener, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            accepted = listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    let _ = stream.set_nodelay(true);
                    tokio::spawn(handle_tcp_conn(stream));
                }
            }
        }
    }
}

async fn handle_tcp_conn(stream: TcpStream) {
    let (mut read, mut write) = stream.into_split();
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        match read.read(&mut buf).await {
            Ok(0) => {
                // Peer half-closed: flush done (writes are synchronous here),
                // then half-close our write side so the peer sees EOF.
                let _ = write.shutdown().await;
                return;
            }
            Ok(n) => {
                if write.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

async fn handle_http_conn(stream: TcpStream) {
    // Peek (without consuming) to detect a WebSocket upgrade to /ws, so
    // tokio-tungstenite can perform the handshake itself.
    if looks_like_ws_upgrade(&stream).await {
        if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
            while let Some(Ok(msg)) = ws.next().await {
                match msg {
                    Message::Text(_) | Message::Binary(_) => {
                        if ws.send(msg).await.is_err() {
                            return;
                        }
                    }
                    Message::Ping(payload) => {
                        if ws.send(Message::Pong(payload)).await.is_err() {
                            return;
                        }
                    }
                    Message::Close(_) => {
                        let _ = ws.send(Message::Close(None)).await;
                        return;
                    }
                    _ => {}
                }
            }
        }
        return;
    }

    let mut reader = BufReader::with_capacity(16 * 1024, stream);
    loop {
        match handle_one_http_request(&mut reader).await {
            Ok(true) => continue, // keep-alive
            _ => return,
        }
    }
}

async fn looks_like_ws_upgrade(stream: &TcpStream) -> bool {
    // Wait briefly for the request head to arrive, peeking without consuming.
    let mut buf = vec![0u8; 8192];
    for _ in 0..20 {
        match stream.peek(&mut buf).await {
            Ok(0) => return false,
            Ok(n) => {
                let text = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                if text.contains("\r\n\r\n") || n == buf.len() {
                    let first_line = text.lines().next().unwrap_or("");
                    return first_line.starts_with("get /ws")
                        && text.contains("upgrade: websocket");
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Err(_) => return false,
        }
    }
    false
}

/// Returns Ok(true) to keep the connection alive for another request.
async fn handle_one_http_request(
    reader: &mut BufReader<TcpStream>,
) -> Result<bool, std::io::Error> {
    // Request line.
    let mut request_line = String::new();
    let read = tokio::time::timeout(Duration::from_secs(30), reader.read_line(&mut request_line))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "head timeout"))??;
    if read == 0 {
        return Ok(false);
    }
    let mut head_bytes = read;
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        write_response(
            reader.get_mut(),
            400,
            "text/plain",
            b"bad request line",
            false,
        )
        .await?;
        return Ok(false);
    }
    let method = parts[0].to_string();
    let path = parts[1].to_string();

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        head_bytes += n;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if head_bytes > MAX_HEAD_BYTES {
            write_response(
                reader.get_mut(),
                431,
                "text/plain",
                b"head too large",
                false,
            )
            .await?;
            return Ok(false);
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }

    // Body: Content-Length or chunked.
    let mut body: Vec<u8> = Vec::new();
    if headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        loop {
            let mut size_line = String::new();
            if reader.read_line(&mut size_line).await? == 0 {
                break;
            }
            let size = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or("0"), 16)
                .unwrap_or(0);
            if size == 0 {
                // Trailer lines until empty line.
                loop {
                    let mut trailer = String::new();
                    let n = reader.read_line(&mut trailer).await?;
                    if n == 0 || trailer == "\r\n" || trailer == "\n" {
                        break;
                    }
                }
                break;
            }
            if body.len() + size > MAX_BODY_BYTES {
                write_response(
                    reader.get_mut(),
                    413,
                    "text/plain",
                    b"body too large",
                    false,
                )
                .await?;
                return Ok(false);
            }
            let mut chunk = vec![0u8; size + 2]; // data + CRLF
            reader.read_exact(&mut chunk).await?;
            body.extend_from_slice(&chunk[..size]);
        }
    } else if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        if len > MAX_BODY_BYTES {
            write_response(
                reader.get_mut(),
                413,
                "text/plain",
                b"body too large",
                false,
            )
            .await?;
            return Ok(false);
        }
        body = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut body).await?;
        }
    }

    let keep_alive = !headers
        .get("connection")
        .map(|v| v.to_ascii_lowercase().contains("close"))
        .unwrap_or(false);

    // /bytes?n=N
    if let Some(query) =
        path.strip_prefix("/bytes?")
            .or(if path == "/bytes" { Some("") } else { None })
    {
        let n: u64 = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("n="))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if n > MAX_BYTES_ROUTE {
            write_response(
                reader.get_mut(),
                400,
                "text/plain",
                b"n too large (max 64 MiB)",
                keep_alive,
            )
            .await?;
            return Ok(keep_alive);
        }
        let payload: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        write_response(
            reader.get_mut(),
            200,
            "application/octet-stream",
            &payload,
            keep_alive,
        )
        .await?;
        return Ok(keep_alive);
    }

    // Default: JSON echo summary. Redact credential headers.
    let mut shown_headers = headers.clone();
    for key in ["authorization", "cookie"] {
        if shown_headers.contains_key(key) {
            shown_headers.insert(key.to_string(), "***".to_string());
        }
    }
    let preview_len = body.len().min(4096);
    let summary = serde_json::json!({
        "method": method,
        "path": path,
        "headers": shown_headers,
        "body_len": body.len(),
        "body": String::from_utf8_lossy(&body[..preview_len]).into_owned(),
        "body_truncated": body.len() > preview_len,
    });
    let payload = serde_json::to_vec(&summary).unwrap_or_else(|_| b"{}".to_vec());
    write_response(
        reader.get_mut(),
        200,
        "application/json",
        &payload,
        keep_alive,
    )
    .await?;
    Ok(keep_alive)
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
) -> Result<(), std::io::Error> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Status",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: {}\r\n\r\n",
        body.len(),
        if keep_alive { "keep-alive" } else { "close" }
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

pub const HELP: &str = "\
tunnello-echo — sample HTTP/TCP/WebSocket echo origin (loopback only)

USAGE:
  tunnello-echo [--http 127.0.0.1:18080] [--tcp 127.0.0.1:18081]

ROUTES:
  any path        JSON summary of method/path/headers/body (credentials redacted)
  /bytes?n=N      exactly N bytes (max 64 MiB)
  /ws             WebSocket echo

This is a test/playbook origin, not a production server.
";

pub fn parse_args<I: IntoIterator<Item = String>>(
    args: I,
) -> Result<Option<EchoConfig>, EchoError> {
    let mut config = EchoConfig::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) => (f.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        let value = |iter: &mut I::IntoIter| -> Result<String, EchoError> {
            match inline.clone() {
                Some(v) => Ok(v),
                None => iter
                    .next()
                    .ok_or_else(|| EchoError::Config(format!("{flag} needs a value"))),
            }
        };
        match flag.as_str() {
            "--help" | "-h" => return Ok(None),
            "--http" => {
                config.http_addr = value(&mut iter)?.parse().map_err(|_| {
                    EchoError::Config("--http needs an IP:port socket address".into())
                })?;
            }
            "--tcp" => {
                config.tcp_addr = value(&mut iter)?.parse().map_err(|_| {
                    EchoError::Config("--tcp needs an IP:port socket address".into())
                })?;
            }
            other => return Err(EchoError::Config(format!("unknown argument {other}"))),
        }
    }
    config.validate()?;
    Ok(Some(config))
}
