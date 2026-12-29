//! Integration tests: real client <-> mock broker (tokio-tungstenite accept
//! + proto frames) <-> real echo origin.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tunnello_client::{
    connect_once, run_client, CancellationToken, ClientConfig, ClientError, ClientEvent,
};
use tunnello_echo::{start_echo, EchoConfig, EchoHandle};
use tunnello_proto::{
    Frame, Hello, HelloAck, Limits, Opcode, Open, OpenAck, PingPong, TunnelKind, UdpRegisterAck,
    WindowUpdate, MAX_UDP_DATAGRAM, MAX_UDP_SESSIONS,
};

type MockWs = WebSocketStream<TcpStream>;

async fn start_echo_origin() -> EchoHandle {
    start_echo(EchoConfig {
        http_addr: "127.0.0.1:0".parse().unwrap(),
        tcp_addr: "127.0.0.1:0".parse().unwrap(),
    })
    .await
    .unwrap()
}

fn client_config(port: u16, echo: &EchoHandle) -> ClientConfig {
    let mut config = ClientConfig::new(
        format!("ws://127.0.0.1:{port}"),
        tunnello_proto::generate_token(),
    );
    config.http_target = Some(echo.http_addr);
    config.tcp_target = Some(echo.tcp_addr);
    config.ping_interval = Duration::from_secs(5);
    config.silence_timeout = Duration::from_secs(15);
    config
}

/// Accept one client, verify Authorization header + Hello, send HelloAck.
async fn mock_handshake(listener: &TcpListener) -> MockWs {
    let (stream, _) = listener.accept().await.unwrap();
    let seen_auth = Arc::new(AtomicUsize::new(0));
    let seen = seen_auth.clone();
    let mut ws = tokio_tungstenite::accept_hdr_async(
        stream,
        move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
            if let Some(value) = req.headers().get("authorization") {
                let text = value.to_str().unwrap_or("");
                if text.starts_with("Bearer tnl_") {
                    seen.fetch_add(1, Ordering::SeqCst);
                }
            }
            Ok(resp)
        },
    )
    .await
    .unwrap();
    assert_eq!(seen_auth.load(Ordering::SeqCst), 1, "Bearer token header");

    let hello_frame = recv_frame(&mut ws).await;
    assert_eq!(hello_frame.opcode, Opcode::Hello);
    let hello: Hello = hello_frame.parse_json().unwrap();
    assert_eq!(hello.versions, vec![2]);
    assert!(!hello.tunnels.is_empty());

    let ack = HelloAck {
        version: 2,
        session_id: "test-session".into(),
        slug: "0123456789abcdef".into(),
        hostname: "0123456789abcdef.broker.test".into(),
        tcp_port: Some(41022),
        limits: Limits::default(),
    };
    send_frame(&mut ws, Frame::json(Opcode::HelloAck, 0, &ack).unwrap()).await;
    ws
}

async fn send_frame(ws: &mut MockWs, frame: Frame) {
    ws.send(Message::Binary(frame.encode().unwrap().into()))
        .await
        .unwrap();
}

/// Receive one frame; auto-grant credit for Data and answer Ping with Pong
/// is the caller's job except credit, which a real broker must do.
async fn recv_frame(ws: &mut MockWs) -> Frame {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("frame within 10s")
            .expect("stream open")
            .expect("ws message ok");
        match msg {
            Message::Binary(bytes) => {
                let frame = Frame::decode_exact(&bytes).unwrap();
                if frame.opcode == Opcode::Data {
                    let credit = frame.payload.len() as u32;
                    let update = Frame::json(
                        Opcode::WindowUpdate,
                        frame.stream_id,
                        &WindowUpdate { credit },
                    )
                    .unwrap();
                    let _ = ws
                        .send(Message::Binary(update.encode().unwrap().into()))
                        .await;
                }
                return frame;
            }
            Message::Ping(payload) => {
                let _ = ws.send(Message::Pong(payload)).await;
            }
            Message::Close(_) => panic!("broker socket closed while waiting for frame"),
            _ => {}
        }
    }
}

/// Receive frames until `opcode` on `stream_id`, collecting Data payloads.
async fn recv_until(ws: &mut MockWs, opcode: Opcode, stream_id: u32) -> (Frame, Vec<u8>) {
    let mut data = Vec::new();
    loop {
        let frame = recv_frame(ws).await;
        match frame.opcode {
            Opcode::Data if frame.stream_id == stream_id => {
                data.extend_from_slice(&frame.payload);
                if opcode == Opcode::Data {
                    return (frame, data);
                }
            }
            Opcode::Ping => {
                let ping: PingPong = frame.parse_json().unwrap();
                send_frame(ws, Frame::json(Opcode::Pong, 0, &ping).unwrap()).await;
            }
            _ if frame.opcode == opcode && frame.stream_id == stream_id => {
                return (frame, data);
            }
            _ => {}
        }
    }
}

async fn open_stream(ws: &mut MockWs, id: u32, kind: TunnelKind) -> OpenAck {
    send_frame(ws, Frame::json(Opcode::Open, id, &Open { kind }).unwrap()).await;
    let (frame, _) = recv_until(ws, Opcode::OpenAck, id).await;
    frame.parse_json().unwrap()
}

fn spawn_client(
    config: ClientConfig,
) -> (
    CancellationToken,
    mpsc::UnboundedReceiver<ClientEvent>,
    tokio::task::JoinHandle<Result<tunnello_client::SessionInfo, ClientError>>,
) {
    let shutdown = CancellationToken::new();
    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let shutdown2 = shutdown.clone();
    let handle =
        tokio::spawn(async move { connect_once(&config, shutdown2, Some(event_tx)).await });
    (shutdown, event_rx, handle)
}

async fn wait_connected(events: &mut mpsc::UnboundedReceiver<ClientEvent>) {
    let event = tokio::time::timeout(Duration::from_secs(10), events.recv())
        .await
        .unwrap()
        .unwrap();
    match event {
        ClientEvent::Connected(info) => {
            assert_eq!(info.slug, "0123456789abcdef");
            assert_eq!(info.tcp_port, Some(41022));
        }
        other => panic!("expected Connected, got {other:?}"),
    }
}

#[tokio::test]
async fn http_tunnel_echo_and_ping_pong() {
    let echo = start_echo_origin().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (shutdown, mut events, client) = spawn_client(client_config(port, &echo));
    let mut ws = mock_handshake(&listener).await;
    wait_connected(&mut events).await;

    // Broker Ping -> client Pong echoing nonce.
    send_frame(
        &mut ws,
        Frame::json(
            Opcode::Ping,
            0,
            &PingPong {
                nonce: 42,
                ts_ms: 1,
            },
        )
        .unwrap(),
    )
    .await;
    let (pong, _) = recv_until(&mut ws, Opcode::Pong, 0).await;
    let pong: PingPong = pong.parse_json().unwrap();
    assert_eq!(pong.nonce, 42);

    let ack = open_stream(&mut ws, 1, TunnelKind::Http).await;
    assert!(ack.ok, "{ack:?}");
    let request = b"GET /hello HTTP/1.1\r\nhost: slug.broker.test\r\nconnection: close\r\n\r\n";
    send_frame(&mut ws, Frame::data(1, request.to_vec()).unwrap()).await;
    // Collect until HalfClose (origin closes after response).
    let (_, data) = recv_until(&mut ws, Opcode::HalfClose, 1).await;
    let text = String::from_utf8_lossy(&data);
    assert!(text.contains("200"), "{text}");
    assert!(text.contains("/hello"), "{text}");

    shutdown.cancel();
    let _ = client.await;
    echo.shutdown();
}

#[tokio::test]
async fn tcp_tunnel_echo_and_half_close() {
    let echo = start_echo_origin().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (shutdown, mut events, client) = spawn_client(client_config(port, &echo));
    let mut ws = mock_handshake(&listener).await;
    wait_connected(&mut events).await;

    let ack = open_stream(&mut ws, 1, TunnelKind::Tcp).await;
    assert!(ack.ok, "{ack:?}");
    send_frame(&mut ws, Frame::data(1, b"tcp-payload".to_vec()).unwrap()).await;
    let (_, data) = recv_until(&mut ws, Opcode::Data, 1).await;
    assert_eq!(data, b"tcp-payload");

    // Half-close from broker: client shuts down origin write; echo drains
    // and EOFs back, so client must HalfClose to broker.
    send_frame(
        &mut ws,
        Frame::new(Opcode::HalfClose, 1, Vec::new()).unwrap(),
    )
    .await;
    let _ = recv_until(&mut ws, Opcode::HalfClose, 1).await;

    shutdown.cancel();
    let _ = client.await;
    echo.shutdown();
}

#[tokio::test]
async fn open_unconfigured_kind_rejected() {
    let echo = start_echo_origin().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut config = client_config(port, &echo);
    config.tcp_target = None; // only HTTP configured
    let (shutdown, mut events, client) = spawn_client(config);
    let mut ws = mock_handshake(&listener).await;
    wait_connected(&mut events).await;

    let ack = open_stream(&mut ws, 1, TunnelKind::Tcp).await;
    assert!(!ack.ok, "tcp not configured must be rejected: {ack:?}");

    // Session still usable for the configured kind.
    let ack = open_stream(&mut ws, 3, TunnelKind::Http).await;
    assert!(ack.ok, "{ack:?}");

    shutdown.cancel();
    let _ = client.await;
    echo.shutdown();
}

#[tokio::test]
async fn origin_refused_openack_false() {
    let echo = start_echo_origin().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // Port 0 can never have a listener (binding it asks the OS for
    // an ephemeral port), so connecting is refused deterministically.
    // The previous bind-then-drop "dead port" raced the rest of the
    // parallel suite: another test could be assigned that exact
    // ephemeral port between the drop and the client's connect, the
    // connect then succeeded, and OpenAck came back ok:true
    // (lab.23 integrator flake).
    let mut config = client_config(port, &echo);
    config.http_target = Some("127.0.0.1:0".parse().unwrap());
    config.tcp_target = None;
    let (shutdown, mut events, client) = spawn_client(config);
    let mut ws = mock_handshake(&listener).await;
    wait_connected(&mut events).await;

    let ack = open_stream(&mut ws, 1, TunnelKind::Http).await;
    assert!(!ack.ok, "{ack:?}");
    assert_eq!(
        ack.error.as_deref(),
        Some("origin refused"),
        "error must be the fixed category, never the internal address: {ack:?}"
    );

    shutdown.cancel();
    let _ = client.await;
    echo.shutdown();
}

#[tokio::test]
async fn large_http_response_respects_credit_window() {
    let echo = start_echo_origin().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (shutdown, mut events, client) = spawn_client(client_config(port, &echo));
    let mut ws = mock_handshake(&listener).await;
    wait_connected(&mut events).await;

    let ack = open_stream(&mut ws, 1, TunnelKind::Http).await;
    assert!(ack.ok);
    // 200_000 bytes > 64 KiB initial window: only flows if WindowUpdate
    // credit is granted as the broker consumes.
    let request = b"GET /bytes?n=200000 HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
    send_frame(&mut ws, Frame::data(1, request.to_vec()).unwrap()).await;
    let (_, data) = recv_until(&mut ws, Opcode::HalfClose, 1).await;
    let head_end = data
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http head")
        + 4;
    assert_eq!(data.len() - head_end, 200_000);

    shutdown.cancel();
    let _ = client.await;
    echo.shutdown();
}

#[tokio::test]
async fn auth_401_is_fatal_no_retry() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let attempts = Arc::new(AtomicUsize::new(0));
    let counter = attempts.clone();
    let broker = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let _ = tokio_tungstenite::accept_hdr_async(
                stream,
                |_req: &Request, _resp: Response| -> Result<Response, ErrorResponse> {
                    let mut err = ErrorResponse::new(Some("unauthorized".into()));
                    *err.status_mut() = StatusCode::UNAUTHORIZED;
                    Err(err)
                },
            )
            .await;
        }
    });

    let echo = start_echo_origin().await;
    let config = client_config(port, &echo);
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        run_client(config, CancellationToken::new()),
    )
    .await
    .expect("auth failure must return, not retry forever");
    let err = result.expect_err("401 must be an error");
    assert!(matches!(err, ClientError::Auth(_)), "{err}");
    assert_eq!(err.exit_code(), 3);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "auth-fatal must not hot-retry"
    );
    broker.abort();
    echo.shutdown();
}

#[tokio::test]
async fn silent_broker_triggers_reconnect() {
    let echo = start_echo_origin().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut config = client_config(port, &echo);
    config.ping_interval = Duration::from_millis(100);
    config.silence_timeout = Duration::from_millis(350);

    let shutdown = CancellationToken::new();
    let client = tokio::spawn(run_client(config, shutdown.clone()));

    // First session: handshake, then go silent (ignore client Pings).
    let _ws1 = mock_handshake(&listener).await;
    // Client must notice silence and reconnect: second handshake arrives.
    let _ws2 = tokio::time::timeout(Duration::from_secs(10), mock_handshake(&listener))
        .await
        .expect("client reconnects after broker silence");

    shutdown.cancel();
    let result = tokio::time::timeout(Duration::from_secs(10), client)
        .await
        .unwrap()
        .unwrap();
    assert!(result.is_ok(), "{result:?}");
    echo.shutdown();
}

fn udp_client_config(port: u16, target: std::net::SocketAddr) -> ClientConfig {
    let mut config = ClientConfig::new(
        format!("ws://127.0.0.1:{port}"),
        tunnello_proto::generate_token(),
    );
    config.udp_target = Some(target);
    config.ping_interval = Duration::from_secs(5);
    config.silence_timeout = Duration::from_secs(15);
    config
}

fn udp_ack(ok: bool) -> Frame {
    Frame::json(
        Opcode::UdpRegisterAck,
        0,
        &UdpRegisterAck {
            ok,
            udp_port: ok.then_some(41023),
            idle_timeout_secs: 30,
            max_datagram: MAX_UDP_DATAGRAM as u32,
            max_sessions: MAX_UDP_SESSIONS,
            error: (!ok).then(|| "token has no udp scope".to_string()),
        },
    )
    .unwrap()
}

#[tokio::test]
async fn udp_register_refusal_is_fatal() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (_shutdown, _events, client) =
        spawn_client(udp_client_config(port, "127.0.0.1:51820".parse().unwrap()));
    let mut ws = mock_handshake(&listener).await;
    // Client registers right after HelloAck, with no destination
    // anywhere in the frame.
    let register = recv_frame(&mut ws).await;
    assert_eq!(register.opcode, Opcode::UdpRegister);
    assert_eq!(register.stream_id, 0);
    assert_eq!(register.payload, b"{}");
    send_frame(&mut ws, udp_ack(false)).await;
    let err = tokio::time::timeout(Duration::from_secs(10), client)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(err.is_fatal(), "{err}");
    assert!(err.to_string().contains("udp scope"), "{err}");
}

#[tokio::test]
async fn udp_datagram_without_registration_is_dropped() {
    // http/tcp-only client: a stray UdpDatagram is an anomaly,
    // the session stays up and nothing is forwarded anywhere.
    let echo = start_echo_origin().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (shutdown, mut events, client) = spawn_client(client_config(port, &echo));
    let mut ws = mock_handshake(&listener).await;
    wait_connected(&mut events).await;
    send_frame(&mut ws, Frame::udp_datagram(1, b"stray".to_vec()).unwrap()).await;
    send_frame(&mut ws, udp_ack(true)).await;
    // Session still answers Ping after the anomalies.
    send_frame(
        &mut ws,
        Frame::json(Opcode::Ping, 0, &PingPong { nonce: 7, ts_ms: 1 }).unwrap(),
    )
    .await;
    let (pong, _) = recv_until(&mut ws, Opcode::Pong, 0).await;
    let pong: PingPong = pong.parse_json().unwrap();
    assert_eq!(pong.nonce, 7);
    shutdown.cancel();
    let _ = client.await;
}

#[tokio::test]
async fn udp_datagram_echo_close_and_new_mapping() {
    // Some sandboxes forbid UDP sendto entirely (EPERM); the
    // registry/ack logic is unit-tested there and this socket
    // round-trip runs wherever UDP loopback works (CI/real host).
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    if probe.send_to(b"x", probe.local_addr().unwrap()).is_err() {
        eprintln!("SKIP udp_datagram_echo_close_and_new_mapping: UDP sendto not permitted here");
        return;
    }
    drop(probe);

    // Fixed local UDP echo service.
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_UDP_DATAGRAM + 1];
        while let Ok((n, from)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], from).await;
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (shutdown, mut events, client) = spawn_client(udp_client_config(port, echo_addr));
    let mut ws = mock_handshake(&listener).await;
    let register = recv_frame(&mut ws).await;
    assert_eq!(register.opcode, Opcode::UdpRegister);
    send_frame(&mut ws, udp_ack(true)).await;
    // Connected only after the ack, carrying the public UDP port.
    let event = tokio::time::timeout(Duration::from_secs(10), events.recv())
        .await
        .unwrap()
        .unwrap();
    match event {
        ClientEvent::Connected(info) => assert_eq!(info.udp_port, Some(41023)),
        other => panic!("expected Connected, got {other:?}"),
    }

    // Round-trip, including an empty datagram.
    for payload in [b"hello-udp".to_vec(), Vec::new()] {
        send_frame(&mut ws, Frame::udp_datagram(1, payload.clone()).unwrap()).await;
        let (frame, _) = recv_until(&mut ws, Opcode::UdpDatagram, 1).await;
        assert_eq!(frame.payload, payload);
    }
    // Broker Close drops the mapping; a new source gets a new ID
    // and a fresh socket to the same fixed target.
    send_frame(&mut ws, Frame::new(Opcode::Close, 1, Vec::new()).unwrap()).await;
    send_frame(&mut ws, Frame::udp_datagram(3, b"second".to_vec()).unwrap()).await;
    let (frame, _) = recv_until(&mut ws, Opcode::UdpDatagram, 3).await;
    assert_eq!(frame.payload, b"second");
    shutdown.cancel();
    let _ = client.await;
}
