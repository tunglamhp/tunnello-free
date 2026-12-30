//! Integration harness for Tunnello Wave 1: a real broker, a real client
//! and a real echo origin wired together in-process on loopback.
//!
//! The broker runs in plain-dev loopback mode (no TLS): this harness proves
//! broker <-> client <-> origin interop and measures loopback performance.
//! It does not prove the WSS/TLS path; that is covered by the broker/client
//! crate tests with dev certificates.
//!
//! Nothing here logs the raw token. The token lives only in [`Stack`]
//! (for revoke/reconnect scenarios) and in the client config.

use std::error::Error;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use tunnello_broker::{
    create_token_record, start_broker, AbusePolicy, BrokerConfig, BrokerHandle, TokenRecord,
    TunnelKind,
};
use tunnello_client::{
    run_client_with_events, CancellationToken, ClientConfig, ClientEvent, SessionInfo,
};
use tunnello_echo::{start_echo, EchoConfig, EchoHandle};
use tunnello_proto::Token;

pub type BoxError = Box<dyn Error + Send + Sync>;

/// A running broker + client + echo stack on loopback, ephemeral ports.
pub struct Stack {
    pub broker: Option<BrokerHandle>,
    pub echo: Option<EchoHandle>,
    /// Session info from the most recent `HelloAck` the client received.
    pub info: SessionInfo,
    pub record: TokenRecord,
    pub token: Token,
    pub shutdown: CancellationToken,
    pub client_task: Option<JoinHandle<tunnello_client::Result<()>>>,
    pub events: mpsc::UnboundedReceiver<ClientEvent>,
}

impl Stack {
    pub fn ws_addr(&self) -> SocketAddr {
        self.broker.as_ref().expect("broker running").ws_addr()
    }
    pub fn http_addr(&self) -> SocketAddr {
        self.broker.as_ref().expect("broker running").http_addr()
    }
    pub fn echo_http_addr(&self) -> SocketAddr {
        self.echo.as_ref().expect("echo running").http_addr
    }
    pub fn echo_tcp_addr(&self) -> SocketAddr {
        self.echo.as_ref().expect("echo running").tcp_addr
    }
    pub fn tcp_port(&self) -> u16 {
        self.info.tcp_port.expect("tcp tunnel granted")
    }

    /// Wait for the next `Connected` event (skipping Disconnected /
    /// Reconnecting noise) and refresh `self.info`.
    pub async fn wait_connected(&mut self, within: Duration) -> Result<SessionInfo, BoxError> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err("timed out waiting for client Connected event".into());
            }
            match timeout(remaining, self.events.recv()).await {
                Ok(Some(ClientEvent::Connected(info))) => {
                    self.info = info.clone();
                    return Ok(info);
                }
                Ok(Some(_)) => continue,
                Ok(None) => return Err("client event channel closed".into()),
                Err(_) => return Err("timed out waiting for client Connected event".into()),
            }
        }
    }

    /// Orderly teardown: cancel client, stop broker, stop echo.
    pub async fn stop(mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.client_task.take() {
            let _ = timeout(Duration::from_secs(5), task).await;
        }
        if let Some(broker) = self.broker.take() {
            broker.shutdown().await;
        }
        if let Some(echo) = self.echo.take() {
            echo.shutdown();
        }
    }
}

/// Start a broker on the given binds with one token record (plain loopback).
pub async fn start_broker_on(
    record: &TokenRecord,
    ws_bind: SocketAddr,
    http_bind: SocketAddr,
) -> Result<BrokerHandle, BoxError> {
    let config = BrokerConfig {
        ws_bind,
        http_bind,
        base_domain: "localhost".to_string(),
        tokens: vec![record.clone()],
        // The bench measures the tunnel, not the Wave 5 anti-abuse
        // limiter (which has its own tests): the default public
        // per-IP ceiling (1,200/min) would cut the 1,000-stream
        // churn stage from a single loopback source.
        // Same for the lab.27 public concurrency bounds: the
        // 1,000-stream churn stage holds more than the default
        // per-IP cap (256) from one loopback source at once.
        max_public_connections: 16_384,
        public_max_concurrent_per_ip: 4096,
        abuse_policy: AbusePolicy {
            public_per_ip: 1_000_000,
            public_per_token: 1_000_000,
            ..AbusePolicy::default()
        },
        ..BrokerConfig::default()
    };
    Ok(start_broker(config).await?)
}

/// Build the full stack: echo (ephemeral) + broker (ephemeral, plain
/// loopback dev) + reconnecting client exposing both echo targets.
/// Returns once the client has received `HelloAck` (`Connected` event).
pub async fn start_stack() -> Result<Stack, BoxError> {
    let echo = start_echo(EchoConfig {
        http_addr: "127.0.0.1:0".parse().unwrap(),
        tcp_addr: "127.0.0.1:0".parse().unwrap(),
    })
    .await?;

    let (record, token) = create_token_record(None, vec![TunnelKind::Http, TunnelKind::Tcp])?;
    let broker = start_broker_on(
        &record,
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await?;

    let mut client_config = ClientConfig::new(format!("ws://{}", broker.ws_addr()), token.clone());
    client_config.http_target = Some(echo.http_addr);
    client_config.tcp_target = Some(echo.tcp_addr);

    let shutdown = CancellationToken::new();
    let (event_tx, mut event_rx) = mpsc::unbounded_channel::<ClientEvent>();
    let client_task = tokio::spawn(run_client_with_events(
        client_config,
        shutdown.clone(),
        Some(event_tx),
    ));

    // Wait for the first Connected event.
    let info = {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match timeout(remaining, event_rx.recv()).await {
                Ok(Some(ClientEvent::Connected(info))) => break info,
                Ok(Some(_)) => continue,
                Ok(None) => return Err("client event channel closed before Connected".into()),
                Err(_) => return Err("client did not connect within 10s".into()),
            }
        }
    };

    Ok(Stack {
        broker: Some(broker),
        echo: Some(echo),
        info,
        record,
        token,
        shutdown,
        client_task: Some(client_task),
        events: event_rx,
    })
}

// ---------------------------------------------------------------- HTTP util

/// Minimal HTTP/1.1 keep-alive connection for tests/benchmarks.
/// Parses status + Content-Length bodies; leftover bytes are kept for the
/// next response on the same connection.
pub struct HttpConn {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl HttpConn {
    pub async fn connect(addr: SocketAddr) -> std::io::Result<Self> {
        let stream = TcpStream::connect(addr).await?;
        let _ = stream.set_nodelay(true);
        Ok(Self {
            stream,
            buf: Vec::new(),
        })
    }

    /// Send one request, return (status, head_text, body).
    pub async fn request(
        &mut self,
        method: &str,
        host: &str,
        path: &str,
        body: &[u8],
    ) -> std::io::Result<(u16, String, Vec<u8>)> {
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            body.len()
        );
        self.stream.write_all(head.as_bytes()).await?;
        if !body.is_empty() {
            self.stream.write_all(body).await?;
        }
        self.stream.flush().await?;

        // Read until head complete.
        let head_len = loop {
            if let Some(pos) = find_subslice(&self.buf, b"\r\n\r\n") {
                break pos + 4;
            }
            let mut chunk = [0u8; 8192];
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "connection closed before HTTP head complete",
                ));
            }
            self.buf.extend_from_slice(&chunk[..n]);
            if self.buf.len() > 256 * 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP head too large",
                ));
            }
        };
        let head_text = String::from_utf8_lossy(&self.buf[..head_len]).into_owned();
        let status: u16 = head_text
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "bad status line")
            })?;
        let content_length: usize = head_text
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.trim().eq_ignore_ascii_case("content-length") {
                    value.trim().parse().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);

        while self.buf.len() < head_len + content_length {
            let mut chunk = vec![0u8; 64 * 1024];
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "connection closed before HTTP body complete",
                ));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
        let body = self.buf[head_len..head_len + content_length].to_vec();
        self.buf.drain(..head_len + content_length);
        Ok((status, head_text, body))
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// One-shot HTTP request on a fresh connection.
pub async fn http_once(
    addr: SocketAddr,
    method: &str,
    host: &str,
    path: &str,
    body: &[u8],
) -> std::io::Result<(u16, String, Vec<u8>)> {
    let mut conn = HttpConn::connect(addr).await?;
    conn.request(method, host, path, body).await
}

// ------------------------------------------------------------------- stats

/// Percentile (nearest-rank) of an unsorted sample set. `p` in 0..=100.
pub fn percentile(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return f64::NAN;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

pub fn median(samples: &[f64]) -> f64 {
    percentile(samples, 50.0)
}

/// Open fd count of this process (`/proc/self/fd`).
pub fn fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|entries| entries.count())
        .unwrap_or(0)
}

/// Resident set size of this process in KiB (`VmRSS` in `/proc/self/status`).
pub fn rss_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(kib) = rest.split_whitespace().next() {
                return kib.parse().unwrap_or(0);
            }
        }
    }
    0
}

/// 1-minute load average from `/proc/loadavg` (for bench evidence).
pub fn load1() -> f64 {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(|v| v.to_string()))
        .and_then(|v| v.parse().ok())
        .unwrap_or(f64::NAN)
}
