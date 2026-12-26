use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tunnello_echo::{start_echo, EchoConfig};

async fn start() -> tunnello_echo::EchoHandle {
    start_echo(EchoConfig {
        http_addr: "127.0.0.1:0".parse().unwrap(),
        tcp_addr: "127.0.0.1:0".parse().unwrap(),
    })
    .await
    .unwrap()
}

async fn http_roundtrip(addr: std::net::SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    // Read until we have head + content-length body, or EOF/timeout.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                out.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&out).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if body.len() >= len {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn http_echo_summary_and_redaction() {
    let echo = start().await;
    let resp = http_roundtrip(
        echo.http_addr,
        b"POST /hello?x=1 HTTP/1.1\r\nhost: example\r\nauthorization: Bearer secret-value\r\ncontent-length: 5\r\nconnection: close\r\n\r\nworld",
    )
    .await;
    assert!(resp.contains("200"), "{resp}");
    assert!(resp.contains("\"method\":\"POST\""), "{resp}");
    assert!(resp.contains("/hello?x=1"), "{resp}");
    assert!(resp.contains("\"body\":\"world\""), "{resp}");
    assert!(!resp.contains("secret-value"), "credential leaked: {resp}");
    echo.shutdown();
}

#[tokio::test]
async fn http_bytes_route_exact_length() {
    let echo = start().await;
    // Raw bytes: the pattern is not valid UTF-8, so measure bytes not chars.
    let mut stream = TcpStream::connect(echo.http_addr).await.unwrap();
    stream
        .write_all(b"GET /bytes?n=1000 HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut raw),
    )
    .await
    .unwrap()
    .unwrap();
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(raw.len() - head_end, 1000);
    assert_eq!(raw[head_end], 0);
    assert_eq!(raw[head_end + 999], (999 % 251) as u8);
    echo.shutdown();
}

#[tokio::test]
async fn tcp_echo_and_half_close() {
    let echo = start().await;
    let mut stream = TcpStream::connect(echo.tcp_addr).await.unwrap();
    stream.write_all(b"ping-payload").await.unwrap();
    stream.shutdown().await.unwrap(); // half-close write side
    let mut out = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut out),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(out, b"ping-payload");
    echo.shutdown();
}

#[tokio::test]
async fn websocket_echo() {
    let echo = start().await;
    let url = format!("ws://{}/ws", echo.http_addr);
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    ws.send(Message::Text("hello-ws".into())).await.unwrap();
    let msg = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(msg, Message::Text("hello-ws".into()));
    echo.shutdown();
}

#[test]
fn non_loopback_bind_rejected() {
    let config = EchoConfig {
        http_addr: "0.0.0.0:18080".parse().unwrap(),
        tcp_addr: "127.0.0.1:18081".parse().unwrap(),
    };
    assert!(config.validate().is_err());
}
