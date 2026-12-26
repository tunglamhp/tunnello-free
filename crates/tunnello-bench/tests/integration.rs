//! Real interop tests: broker <-> client <-> echo, all three real modules
//! wired together in-process on loopback (plain WS dev mode; the TLS path
//! is covered by the broker/client crate tests).
//!
//! These are the first tests where the three Wave 1 modules meet each
//! other instead of mocks.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

use tunnello_bench::{http_once, start_stack};
use tunnello_client::{connect_once, CancellationToken, ClientConfig};
use tunnello_proto::{generate_token, is_valid_slug, PROTOCOL_VERSION};

const T: Duration = Duration::from_secs(15);

#[tokio::test]
async fn http_get_and_post_through_tunnel() {
    let stack = timeout(T, start_stack()).await.unwrap().unwrap();
    let host = stack.info.hostname.clone();

    let (status, _head, body) = timeout(
        T,
        http_once(stack.http_addr(), "GET", &host, "/hello?x=1", &[]),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(status, 200);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("\"method\":\"GET\""), "body: {text}");
    assert!(text.contains("/hello?x=1"), "body: {text}");
    // Broker must set X-Forwarded-Host to the tunnel hostname (SEC-21).
    assert!(
        text.contains(&format!("\"x-forwarded-host\":\"{host}\"")),
        "body: {text}"
    );

    let payload = b"xin chao tunnello";
    let (status, _head, body) = timeout(
        T,
        http_once(stack.http_addr(), "POST", &host, "/submit", payload),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(status, 200);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("\"method\":\"POST\""), "body: {text}");
    assert!(
        text.contains(&format!("\"body_len\":{}", payload.len())),
        "body: {text}"
    );
    assert!(text.contains("xin chao tunnello"), "body: {text}");

    stack.stop().await;
}

#[tokio::test]
async fn http_large_response_through_tunnel_exact_bytes() {
    let stack = timeout(T, start_stack()).await.unwrap().unwrap();
    let n = 1024 * 1024usize;
    let (status, _head, body) = timeout(
        T,
        http_once(
            stack.http_addr(),
            "GET",
            &stack.info.hostname.clone(),
            &format!("/bytes?n={n}"),
            &[],
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body.len(), n);
    for (i, b) in body.iter().enumerate() {
        assert_eq!(*b, (i % 251) as u8, "byte {i} corrupted through tunnel");
    }
    stack.stop().await;
}

#[tokio::test]
async fn tcp_echo_through_tunnel_larger_than_window() {
    let stack = timeout(T, start_stack()).await.unwrap().unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{}", stack.tcp_port()).parse().unwrap();
    // 300 KiB > 64 KiB initial window: exercises credit flow-control both ways.
    let payload: Vec<u8> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut read_half, mut write_half) = stream.into_split();
    let to_send = payload.clone();
    let writer = tokio::spawn(async move {
        write_half.write_all(&to_send).await.unwrap();
        write_half.shutdown().await.unwrap();
    });
    let mut got = Vec::new();
    timeout(T, read_half.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    writer.await.unwrap();
    assert_eq!(got, payload);
    stack.stop().await;
}

#[tokio::test]
async fn websocket_echo_through_http_tunnel() {
    let stack = timeout(T, start_stack()).await.unwrap().unwrap();
    let url = format!("ws://{}/ws", stack.http_addr());
    let mut request = url.into_client_request().unwrap();
    request
        .headers_mut()
        .insert("host", stack.info.hostname.parse().unwrap());
    let (mut ws, response) = timeout(T, tokio_tungstenite::connect_async(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status().as_u16(), 101);

    ws.send(Message::Text("hello-ws".into())).await.unwrap();
    let msg = timeout(T, ws.next()).await.unwrap().unwrap().unwrap();
    assert_eq!(msg, Message::Text("hello-ws".into()));

    let binary = vec![0u8, 1, 2, 250, 251, 255];
    ws.send(Message::Binary(binary.clone().into()))
        .await
        .unwrap();
    let msg = timeout(T, ws.next()).await.unwrap().unwrap().unwrap();
    assert_eq!(msg, Message::Binary(binary.into()));

    let _ = ws.close(None).await;
    stack.stop().await;
}

#[tokio::test]
async fn tcp_half_close_propagates_and_echo_completes() {
    let stack = timeout(T, start_stack()).await.unwrap().unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{}", stack.tcp_port()).parse().unwrap();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = b"half-close-payload";
    stream.write_all(payload).await.unwrap();
    // Half-close our write side; the echo must still deliver the payload
    // and then EOF (not hang, not truncate).
    stream.shutdown().await.unwrap();
    let mut got = Vec::new();
    timeout(T, stream.read_to_end(&mut got))
        .await
        .expect("half-close must produce EOF, not hang")
        .unwrap();
    assert_eq!(got, payload);
    stack.stop().await;
}

#[tokio::test]
async fn wrong_token_is_rejected_and_creates_no_session() {
    let stack = timeout(T, start_stack()).await.unwrap().unwrap();
    assert_eq!(stack.broker.as_ref().unwrap().session_count(), 1);

    let mut config = ClientConfig::new(
        format!("ws://{}", stack.ws_addr()),
        generate_token(), // well-formed but never issued
    );
    config.http_target = Some(stack.echo_http_addr());
    let result = timeout(T, connect_once(&config, CancellationToken::new(), None))
        .await
        .unwrap();
    let err = result.expect_err("wrong token must be rejected");
    assert!(err.is_fatal(), "auth failure must be fatal, got: {err}");
    assert!(
        err.to_string().contains("401"),
        "expected HTTP 401 in error, got: {err}"
    );
    assert_eq!(
        stack.broker.as_ref().unwrap().session_count(),
        1,
        "rejected token must not create a session"
    );
    stack.stop().await;
}

#[tokio::test]
async fn revoke_closes_live_client_session() {
    let mut stack = timeout(T, start_stack()).await.unwrap().unwrap();
    let host = stack.info.hostname.clone();
    let http_addr = stack.http_addr();
    let tcp_port = stack.tcp_port();

    // Tunnel works before revoke.
    let (status, _, _) = timeout(T, http_once(http_addr, "GET", &host, "/before", &[]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, 200);

    let revoked_at = Instant::now();
    assert!(
        stack
            .broker
            .as_ref()
            .unwrap()
            .revoke_token(&stack.record.id),
        "revoke must match the live token"
    );

    // Session must disappear within 1s (SEC-04).
    loop {
        if stack.broker.as_ref().unwrap().session_count() == 0 {
            break;
        }
        assert!(
            revoked_at.elapsed() < Duration::from_secs(1),
            "live session still present 1s after revoke"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // HTTP through the old hostname is now 404, TCP port refuses/closes.
    let (status, _, _) = timeout(T, http_once(http_addr, "GET", &host, "/after", &[]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, 404, "revoked tunnel must not serve HTTP");
    match timeout(
        Duration::from_secs(3),
        TcpStream::connect(("127.0.0.1", tcp_port)),
    )
    .await
    {
        Ok(Err(_)) => {} // refused: expected
        Ok(Ok(mut stream)) => {
            // Connected to a dying listener: must not echo.
            let _ = stream.write_all(b"ping").await;
            let mut buf = [0u8; 4];
            let read = timeout(Duration::from_secs(3), stream.read(&mut buf)).await;
            assert!(
                matches!(read, Ok(Ok(0)) | Ok(Err(_))),
                "revoked TCP tunnel must not echo, read: {read:?}"
            );
        }
        Err(_) => panic!("connect to revoked TCP port hung"),
    }

    // The running client must end up fatal (401 on reconnect), not loop
    // forever with a revoked token.
    let client_task = stack.client_task.take().unwrap();
    let client_result = timeout(Duration::from_secs(10), client_task)
        .await
        .expect("client must stop after revoke")
        .unwrap();
    let err = client_result.expect_err("client must fail after token revoke");
    assert!(err.is_fatal(), "revoked token must be fatal, got: {err}");

    stack.stop().await;
}

#[tokio::test]
async fn hello_ack_fields_match_client_view() {
    let stack = timeout(T, start_stack()).await.unwrap().unwrap();
    let info = &stack.info;
    assert_eq!(info.version, PROTOCOL_VERSION);
    assert_eq!(info.slug.len(), 16, "slug: {}", info.slug);
    assert!(
        is_valid_slug(&info.slug),
        "slug not canonical: {}",
        info.slug
    );
    assert_eq!(info.hostname, format!("{}.localhost", info.slug));
    assert!(!info.session_id.is_empty());
    let tcp_port = info.tcp_port.expect("tcp tunnel must be granted a port");
    assert!(tcp_port > 0);
    assert!(info.limits.max_streams > 0 && info.limits.max_streams <= 2048);
    assert!(info.limits.max_tunnels >= 2);
    assert_eq!(stack.broker.as_ref().unwrap().session_count(), 1);
    assert_eq!(stack.broker.as_ref().unwrap().stats().sessions, 1);

    // The advertised tcp_port is the one that actually echoes.
    let mut stream = TcpStream::connect(("127.0.0.1", tcp_port)).await.unwrap();
    stream.write_all(b"ack-check").await.unwrap();
    let mut buf = [0u8; 9];
    timeout(T, stream.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"ack-check");

    stack.stop().await;
}

#[tokio::test]
async fn unknown_host_gets_404_not_someone_elses_tunnel() {
    let stack = timeout(T, start_stack()).await.unwrap().unwrap();
    let (status, _, _) = timeout(
        T,
        http_once(
            stack.http_addr(),
            "GET",
            "nosuchslug000000.localhost",
            "/",
            &[],
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(status, 404);
    stack.stop().await;
}
