//! Broker integration tests: raw WebSocket client speaking protocol v2
//! frames against a real broker on loopback. No mocks of the broker itself.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::http::Request;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{
    connect_async, connect_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream,
};

use tunnello_broker::{
    start_broker, BrokerConfig, BrokerHandle, Limits, SlugRegistry, TlsConfig, TokenRecord,
    TunnelKind,
};
use tunnello_proto::{
    generate_token, hash_token, parse_token, ErrorPayload, Frame, Hello, HelloAck, Opcode,
    PingPong, Token, TunnelRequest, WindowUpdate,
};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn record(slug: Option<&str>, scopes: Vec<TunnelKind>) -> (TokenRecord, Token) {
    let token = generate_token();
    (
        TokenRecord {
            id: format!("tok-{}", tunnello_proto::generate_slug()),
            token_hash: hash_token(&token),
            slug: slug.map(|s| s.to_string()),
            scopes,
            limits: Limits {
                max_streams: 128,
                max_tunnels: 2,
                bandwidth_bps: None,
                monthly_bytes: None,
                initial_window: tunnello_proto::INITIAL_WINDOW,
            },
        },
        token,
    )
}

async fn start(tokens: Vec<TokenRecord>) -> BrokerHandle {
    start_with(tokens, BrokerConfig::default()).await
}

async fn start_with(tokens: Vec<TokenRecord>, mut config: BrokerConfig) -> BrokerHandle {
    config.tokens = tokens;
    config.base_domain = "localhost".to_string();
    start_broker(config).await.expect("broker starts")
}

fn ws_request(addr: SocketAddr, token: Option<&Token>) -> Request<()> {
    let mut builder = Request::builder()
        .method("GET")
        .uri(format!("ws://{addr}/"))
        .header("Host", addr.to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", generate_key());
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {}", token.as_str()));
    }
    builder.body(()).unwrap()
}

async fn connect(addr: SocketAddr, token: &Token) -> Result<Client, u16> {
    match connect_async(ws_request(addr, Some(token))).await {
        Ok((ws, _)) => Ok(Client::new(ws)),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(resp.status().as_u16()),
        Err(e) => panic!("connect failed: {e}"),
    }
}

struct Client {
    write: futures_util::stream::SplitSink<Ws, Message>,
    read: futures_util::stream::SplitStream<Ws>,
    auto_pong: bool,
}

impl Client {
    fn new(ws: Ws) -> Self {
        let (write, read) = ws.split();
        Self {
            write,
            read,
            auto_pong: true,
        }
    }

    async fn send(&mut self, frame: Frame) {
        self.write
            .send(Message::Binary(frame.encode().unwrap().into()))
            .await
            .expect("send frame");
    }

    /// Next protocol frame, or None when the WebSocket closes.
    async fn recv(&mut self) -> Option<Frame> {
        loop {
            let msg = timeout(Duration::from_secs(10), self.read.next())
                .await
                .expect("recv timed out")?;
            match msg {
                Ok(Message::Binary(data)) => {
                    let frame = Frame::decode_exact(&data).expect("valid frame from broker");
                    if frame.opcode == Opcode::Ping && self.auto_pong {
                        let ping: PingPong = frame.parse_json().unwrap();
                        self.send(
                            Frame::json(
                                Opcode::Pong,
                                0,
                                &PingPong {
                                    nonce: ping.nonce,
                                    ts_ms: ping.ts_ms,
                                },
                            )
                            .unwrap(),
                        )
                        .await;
                        continue;
                    }
                    return Some(frame);
                }
                Ok(Message::Ping(payload)) => {
                    let _ = self.write.send(Message::Pong(payload)).await;
                }
                Ok(Message::Close(_)) | Err(_) => return None,
                Ok(_) => {}
            }
        }
    }

    async fn hello(&mut self, kinds: &[TunnelKind]) -> HelloAck {
        self.send_hello(kinds).await;
        let frame = self.recv().await.expect("HelloAck, got close");
        match frame.opcode {
            Opcode::HelloAck => frame.parse_json().unwrap(),
            Opcode::Error => {
                let err: ErrorPayload = frame.parse_json().unwrap();
                panic!("hello rejected: {} {}", err.code, err.message);
            }
            other => panic!("unexpected frame during hello: {other:?}"),
        }
    }

    async fn hello_expect_error(&mut self, kinds: &[TunnelKind]) -> ErrorPayload {
        self.send_hello(kinds).await;
        let frame = self.recv().await.expect("Error frame, got close");
        if frame.opcode == Opcode::Error {
            return frame.parse_json().unwrap();
        }
        panic!("expected Error, got {:?}", frame.opcode);
    }

    async fn send_hello(&mut self, kinds: &[TunnelKind]) {
        let hello = Hello {
            versions: vec![2],
            capabilities: vec!["http".to_string(), "tcp".to_string()],
            client_name: "broker-test/0.1.0".to_string(),
            tunnels: kinds
                .iter()
                .map(|kind| TunnelRequest {
                    kind: *kind,
                    name: None,
                })
                .collect(),
        };
        self.send(Frame::json(Opcode::Hello, 0, &hello).unwrap())
            .await;
    }

    async fn ack_open(&mut self, stream_id: u32) {
        self.send(
            Frame::json(
                Opcode::OpenAck,
                stream_id,
                &tunnello_proto::OpenAck {
                    ok: true,
                    error: None,
                },
            )
            .unwrap(),
        )
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_or_missing_token_gets_401() {
    let (rec, _token) = record(None, vec![TunnelKind::Http]);
    let broker = start(vec![rec]).await;
    let stranger = generate_token();
    assert_eq!(
        connect(broker.ws_addr(), &stranger).await.err(),
        Some(401),
        "wrong token must be 401"
    );
    // No Authorization header at all.
    match connect_async(ws_request(broker.ws_addr(), None)).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            assert_eq!(resp.status().as_u16(), 401);
        }
        other => panic!("missing token must be 401, got {other:?}"),
    }
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_scope_gets_403() {
    let (rec, token) = record(None, vec![]);
    let broker = start(vec![rec]).await;
    assert_eq!(connect(broker.ws_addr(), &token).await.err(), Some(403));
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_kind_outside_scope_rejected() {
    let (rec, token) = record(None, vec![TunnelKind::Http]);
    let broker = start(vec![rec]).await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    let err = client.hello_expect_error(&[TunnelKind::Tcp]).await;
    assert_eq!(err.code, "quota_exceeded");
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hello_ack_fixed_slug_hostname_and_tcp_port() {
    let (rec, token) = record(Some("myapp"), vec![TunnelKind::Http, TunnelKind::Tcp]);
    let broker = start(vec![rec]).await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    let ack = client.hello(&[TunnelKind::Http, TunnelKind::Tcp]).await;
    assert_eq!(ack.version, 2);
    assert_eq!(ack.slug, "myapp");
    assert_eq!(ack.hostname, "myapp.localhost");
    let tcp_port = ack.tcp_port.expect("tcp tunnel grants a port");
    assert!(tcp_port > 0);
    // The public TCP port is listening while the session lives.
    TcpStream::connect(("127.0.0.1", tcp_port))
        .await
        .expect("tcp port accepts");
    assert_eq!(broker.session_count(), 1);
    assert_eq!(broker.stats().sessions, 1);
    broker.shutdown().await;
}

#[test]
fn registry_collision_retry_reserved_and_duplicate() {
    let mut registry = SlugRegistry::new();
    registry.claim_fixed("taken-slug", 1).unwrap();
    // Duplicate fixed slug: refused, first owner keeps it.
    assert!(registry.claim_fixed("taken-slug", 2).is_err());
    // Reserved slugs refused even though they are valid labels.
    for reserved in ["admin", "www", "api", "dashboard"] {
        assert!(
            registry.claim_fixed(reserved, 3).is_err(),
            "reserved {reserved} must be refused"
        );
    }
    // Random allocation retries past collisions and invalid candidates.
    let taken_random = "0123456789abcdef".to_string();
    registry.claim_fixed(&taken_random, 4).unwrap();
    let mut candidates = vec![
        taken_random.clone(),
        "not a slug!".to_string(),
        "fedcba9876543210".to_string(),
    ]
    .into_iter();
    let slug = registry
        .claim_random_with(5, || candidates.next().unwrap())
        .unwrap();
    assert_eq!(slug, "fedcba9876543210");
    // Release by non-owner does nothing; by owner frees the slug.
    registry.release("taken-slug", 999);
    assert!(registry.contains("taken-slug"));
    registry.release("taken-slug", 1);
    assert!(!registry.contains("taken-slug"));
    registry.claim_fixed("taken-slug", 6).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reserved_fixed_slug_rejected_at_hello() {
    let (rec, token) = record(Some("admin"), vec![TunnelKind::Http]);
    let broker = start(vec![rec]).await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    let err = client.hello_expect_error(&[TunnelKind::Http]).await;
    assert_eq!(err.code, "slug_unavailable");
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slug_in_use_second_session_rejected_then_freed() {
    let (rec1, token1) = record(Some("shared-app"), vec![TunnelKind::Http]);
    let (rec2, token2) = record(Some("shared-app"), vec![TunnelKind::Http]);
    let broker = start(vec![rec1, rec2]).await;
    let mut first = connect(broker.ws_addr(), &token1).await.unwrap();
    first.hello(&[TunnelKind::Http]).await;
    let mut second = connect(broker.ws_addr(), &token2).await.unwrap();
    let err = second.hello_expect_error(&[TunnelKind::Http]).await;
    assert_eq!(err.code, "slug_unavailable");
    drop(first);
    // After the owner leaves, the slug can be claimed again.
    for _ in 0..50 {
        if broker.session_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(broker.session_count(), 0);
    let mut third = connect(broker.ws_addr(), &token2).await.unwrap();
    let ack = third.hello(&[TunnelKind::Http]).await;
    assert_eq!(ack.slug, "shared-app");
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_through_tunnel_with_forwarded_headers() {
    let (rec, token) = record(Some("webapp"), vec![TunnelKind::Http]);
    let broker = start(vec![rec]).await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    client.hello(&[TunnelKind::Http]).await;

    let http_addr = broker.http_addr();
    let visitor = tokio::spawn(async move {
        let mut sock = TcpStream::connect(http_addr).await.unwrap();
        sock.write_all(
            b"GET /hello HTTP/1.1\r\nHost: webapp.localhost\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(10), sock.read_to_end(&mut response))
            .await
            .expect("visitor read timeout")
            .unwrap();
        String::from_utf8_lossy(&response).into_owned()
    });

    // Fake origin on the client side.
    let open = client.recv().await.expect("Open frame");
    assert_eq!(open.opcode, Opcode::Open);
    let stream_id = open.stream_id;
    assert_eq!(stream_id % 2, 1, "broker stream ids are odd");
    client.ack_open(stream_id).await;
    let data = client.recv().await.expect("request head Data");
    assert_eq!(data.opcode, Opcode::Data);
    let head = String::from_utf8_lossy(&data.payload).into_owned();
    assert!(head.contains("GET /hello HTTP/1.1"), "head: {head}");
    assert!(
        head.contains("X-Forwarded-For: 127.0.0.1"),
        "broker-set XFF expected, head: {head}"
    );
    assert!(
        !head.contains("1.2.3.4"),
        "spoofed XFF must be stripped, head: {head}"
    );
    assert!(head.contains("X-Forwarded-Proto: http"), "head: {head}");
    assert!(
        head.contains("X-Forwarded-Host: webapp.localhost"),
        "head: {head}"
    );

    client
        .send(
            Frame::data(
                stream_id,
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec(),
            )
            .unwrap(),
        )
        .await;
    client
        .send(Frame::new(Opcode::HalfClose, stream_id, Vec::new()).unwrap())
        .await;

    let response = visitor.await.unwrap();
    assert!(response.contains("200 OK"), "response: {response}");
    assert!(response.ends_with("hello"), "response: {response}");
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_through_tunnel_echo_and_half_close() {
    let (rec, token) = record(Some("tcpapp"), vec![TunnelKind::Tcp]);
    let broker = start(vec![rec]).await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    let ack = client.hello(&[TunnelKind::Tcp]).await;
    let tcp_port = ack.tcp_port.unwrap();

    let visitor = tokio::spawn(async move {
        let mut sock = TcpStream::connect(("127.0.0.1", tcp_port)).await.unwrap();
        sock.write_all(b"ping").await.unwrap();
        sock.shutdown().await.unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(10), sock.read_to_end(&mut response))
            .await
            .expect("visitor read timeout")
            .unwrap();
        response
    });

    let open = client.recv().await.expect("Open frame");
    assert_eq!(open.opcode, Opcode::Open);
    let stream_id = open.stream_id;
    client.ack_open(stream_id).await;
    let data = client.recv().await.expect("Data ping");
    assert_eq!(data.payload, b"ping");
    let half = client.recv().await.expect("HalfClose after visitor EOF");
    assert_eq!(half.opcode, Opcode::HalfClose);
    client
        .send(Frame::data(stream_id, b"pong".to_vec()).unwrap())
        .await;
    client
        .send(Frame::new(Opcode::HalfClose, stream_id, Vec::new()).unwrap())
        .await;

    let response = visitor.await.unwrap();
    assert_eq!(response, b"pong");
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_closes_live_session_within_1s() {
    let (rec, token) = record(Some("revoke-me"), vec![TunnelKind::Http]);
    let rec_id = rec.id.clone();
    let broker = start(vec![rec]).await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    client.hello(&[TunnelKind::Http]).await;

    let started = Instant::now();
    assert!(broker.revoke_token(&rec_id));
    // The live WebSocket must close within one second.
    let closed = timeout(Duration::from_secs(1), async {
        while let Some(frame) = client.recv().await {
            if frame.opcode == Opcode::Error {
                break;
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "session not closed within 1s of revoke");
    assert!(started.elapsed() < Duration::from_secs(1));
    // And the token no longer authenticates.
    assert_eq!(connect(broker.ws_addr(), &token).await.err(), Some(401));
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_stream_is_closed_without_blocking_others() {
    // Large initial window so the per-stream queue (16 events) is the cap
    // that bites when the public consumer never reads.
    let (mut rec, token) = record(Some("slowapp"), vec![TunnelKind::Http]);
    rec.limits.initial_window = 1024 * 1024;
    let mut config = BrokerConfig::default();
    config.limits.initial_window = 1024 * 1024;
    let broker = start_with(vec![rec], config).await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    client.hello(&[TunnelKind::Http]).await;

    // Visitor 1 sends a request and never reads the response.
    let mut slow_visitor = TcpStream::connect(broker.http_addr()).await.unwrap();
    slow_visitor
        .write_all(b"GET / HTTP/1.1\r\nHost: slowapp.localhost\r\n\r\n")
        .await
        .unwrap();
    let open = client.recv().await.expect("Open slow stream");
    let slow_id = open.stream_id;
    client.ack_open(slow_id).await;
    let head = client.recv().await.expect("head Data");
    assert_eq!(head.opcode, Opcode::Data);

    // Flood the slow stream, respecting credit, until the broker closes
    // just this stream.
    let chunk = vec![b'x'; 32 * 1024];
    let mut credit: i64 = 1024 * 1024;
    let mut closed = false;
    for _ in 0..4096 {
        while credit < chunk.len() as i64 {
            let frame = client.recv().await.expect("frame while flooding");
            match frame.opcode {
                Opcode::WindowUpdate if frame.stream_id == slow_id => {
                    let update: WindowUpdate = frame.parse_json().unwrap();
                    credit += update.credit as i64;
                }
                Opcode::Close if frame.stream_id == slow_id => {
                    closed = true;
                    break;
                }
                Opcode::Error => panic!("session errored during slow-stream flood"),
                _ => {}
            }
        }
        if closed {
            break;
        }
        client
            .send(Frame::data(slow_id, chunk.clone()).unwrap())
            .await;
        credit -= chunk.len() as i64;
        // Drain any pending control frames without blocking long.
        while let Ok(Some(frame)) = timeout(Duration::from_millis(2), client.recv()).await {
            match frame.opcode {
                Opcode::WindowUpdate if frame.stream_id == slow_id => {
                    let update: WindowUpdate = frame.parse_json().unwrap();
                    credit += update.credit as i64;
                }
                Opcode::Close if frame.stream_id == slow_id => {
                    closed = true;
                    break;
                }
                Opcode::Error => panic!("session errored during slow-stream flood"),
                _ => {}
            }
        }
        if closed {
            break;
        }
    }
    assert!(closed, "broker never closed the slow stream");
    drop(slow_visitor);

    // A second stream on the same session still completes end to end.
    let http_addr = broker.http_addr();
    let visitor = tokio::spawn(async move {
        let mut sock = TcpStream::connect(http_addr).await.unwrap();
        sock.write_all(b"GET /ok HTTP/1.1\r\nHost: slowapp.localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(10), sock.read_to_end(&mut response))
            .await
            .expect("visitor2 timeout")
            .unwrap();
        String::from_utf8_lossy(&response).into_owned()
    });
    let stream_id = loop {
        let frame = client.recv().await.expect("Open for second stream");
        if frame.opcode == Opcode::Open {
            break frame.stream_id;
        }
        // Ignore late WindowUpdate/Close for the slow stream.
    };
    assert_ne!(stream_id, slow_id);
    client.ack_open(stream_id).await;
    loop {
        let frame = client.recv().await.expect("head for second stream");
        if frame.opcode == Opcode::Data && frame.stream_id == stream_id {
            break;
        }
    }
    client
        .send(
            Frame::data(
                stream_id,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
            )
            .unwrap(),
        )
        .await;
    client
        .send(Frame::new(Opcode::HalfClose, stream_id, Vec::new()).unwrap())
        .await;
    let response = visitor.await.unwrap();
    assert!(response.ends_with("ok"), "response: {response}");
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_beyond_credit_closes_session() {
    let (mut rec, token) = record(Some("creditapp"), vec![TunnelKind::Http]);
    rec.limits.initial_window = 1024;
    let mut config = BrokerConfig::default();
    config.limits.initial_window = 1024;
    let broker = start_with(vec![rec], config).await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    client.hello(&[TunnelKind::Http]).await;

    let mut visitor = TcpStream::connect(broker.http_addr()).await.unwrap();
    visitor
        .write_all(b"GET / HTTP/1.1\r\nHost: creditapp.localhost\r\n\r\n")
        .await
        .unwrap();
    let open = client.recv().await.expect("Open frame");
    let stream_id = open.stream_id;
    client.ack_open(stream_id).await;
    // Granted credit is 1024 bytes; send 2048 in one Data frame.
    client
        .send(Frame::data(stream_id, vec![b'y'; 2048]).unwrap())
        .await;
    let mut saw_error_or_close = false;
    for _ in 0..20 {
        match timeout(Duration::from_secs(5), client.recv()).await {
            Ok(None) => {
                saw_error_or_close = true;
                break;
            }
            Ok(Some(frame)) if frame.opcode == Opcode::Error => {
                let err: ErrorPayload = frame.parse_json().unwrap();
                assert_eq!(err.code, "protocol_error");
                saw_error_or_close = true;
                break;
            }
            Ok(Some(_)) => continue,
            Err(_) => break,
        }
    }
    assert!(
        saw_error_or_close,
        "credit violation must close the session"
    );
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pong_deadline_closes_dead_session() {
    let (rec, token) = record(Some("pingapp"), vec![TunnelKind::Http]);
    let config = BrokerConfig {
        ping_interval: Duration::from_millis(100),
        pong_deadline: Duration::from_millis(250),
        ..BrokerConfig::default()
    };
    let broker = start_with(vec![rec], config).await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    client.hello(&[TunnelKind::Http]).await;
    client.auto_pong = false;
    let started = Instant::now();
    let closed = timeout(Duration::from_secs(3), async {
        loop {
            match client.recv().await {
                None => break,
                Some(frame) if frame.opcode == Opcode::Error => break,
                Some(_) => continue, // swallow Ping without Pong
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "dead session not closed by pong deadline");
    assert!(started.elapsed() < Duration::from_secs(3));
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_host_gets_404() {
    let (rec, _token) = record(Some("knownapp"), vec![TunnelKind::Http]);
    let broker = start(vec![rec]).await;
    for host in [
        "nope.localhost",
        "localhost",
        "a.b.localhost",
        "evil.example.com",
    ] {
        let mut sock = TcpStream::connect(broker.http_addr()).await.unwrap();
        sock.write_all(
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(5), sock.read_to_end(&mut response))
            .await
            .expect("404 read timeout")
            .unwrap();
        let text = String::from_utf8_lossy(&response);
        assert!(text.contains("404"), "host {host}: {text}");
    }
    broker.shutdown().await;
}

#[test]
fn token_store_cli_no_plaintext_and_mode_600() {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-broker-test-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store = dir.join("tokens.json");
    let bin = env!("CARGO_BIN_EXE_tunnello-broker");

    let out = std::process::Command::new(bin)
        .args([
            "token",
            "create",
            "--store",
            store.to_str().unwrap(),
            "--slug",
            "cliapp",
            "--scope",
            "http",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "create failed: {:?}", out.stderr);
    let token = String::from_utf8(out.stdout).unwrap().trim().to_string();
    assert!(token.starts_with("tnl_"), "token format: {token}");
    let parsed = parse_token(&token).expect("printed token parses");
    let stored = std::fs::read_to_string(&store).unwrap();
    assert!(
        !stored.contains(&token),
        "store file must not contain the raw token"
    );
    assert!(
        stored.contains(&hash_token(&parsed)),
        "store file must contain the token hash"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&store).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "store file mode must be 600");
    }

    // Reserved slug via CLI is refused.
    let out = std::process::Command::new(bin)
        .args([
            "token",
            "create",
            "--store",
            store.to_str().unwrap(),
            "--slug",
            "admin",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "reserved slug create must fail");

    // list shows id/slug/scope but never the full hash or token.
    let out = std::process::Command::new(bin)
        .args(["token", "list", "--store", store.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let listing = String::from_utf8(out.stdout).unwrap();
    assert!(listing.contains("cliapp"), "listing: {listing}");
    assert!(!listing.contains(&token), "listing leaks token");
    assert!(
        !listing.contains(&hash_token(&parsed)),
        "listing leaks full hash"
    );
    let id = listing.split('\t').next().unwrap().trim().to_string();

    // revoke removes it.
    let out = std::process::Command::new(bin)
        .args(["token", "revoke", "--store", store.to_str().unwrap(), &id])
        .output()
        .unwrap();
    assert!(out.status.success(), "revoke failed: {:?}", out.stderr);
    let stored = std::fs::read_to_string(&store).unwrap();
    assert!(!stored.contains(&id), "revoked token still in store");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_wss_hello_with_self_signed_cert() {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "tunnello-broker-tls-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).unwrap();
    std::fs::write(&key_path, certified.key_pair.serialize_pem()).unwrap();

    let (rec, token) = record(Some("tlsapp"), vec![TunnelKind::Http]);
    let config = BrokerConfig {
        tls: Some(TlsConfig {
            cert_pem: cert_path,
            key_pem: key_path,
        }),
        ..BrokerConfig::default()
    };
    let broker = start_with(vec![rec], config).await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certified.cert.der().clone()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let request = Request::builder()
        .method("GET")
        .uri(format!("wss://localhost:{}/", broker.ws_addr().port()))
        .header("Host", format!("localhost:{}", broker.ws_addr().port()))
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", generate_key())
        .header("Authorization", format!("Bearer {}", token.as_str()))
        .body(())
        .unwrap();
    let (ws, _) = connect_async_tls_with_config(
        request,
        None,
        false,
        Some(Connector::Rustls(Arc::new(client_config))),
    )
    .await
    .expect("WSS connect with pinned self-signed cert");
    let mut client = Client::new(ws);
    let ack = client.hello(&[TunnelKind::Http]).await;
    assert_eq!(ack.slug, "tlsapp");
    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_ws_non_loopback_refused_without_dev_flag() {
    let (rec, _token) = record(None, vec![TunnelKind::Http]);
    let config = BrokerConfig {
        ws_bind: "0.0.0.0:0".parse().unwrap(),
        tokens: vec![rec.clone()],
        ..BrokerConfig::default()
    };
    let err = start_broker(config)
        .await
        .err()
        .expect("must refuse plain non-loopback");
    assert!(
        err.to_string().contains("plain"),
        "error should explain plain refusal: {err}"
    );
    // Explicit dev flag allows it (with a loud warning on stderr).
    let config = BrokerConfig {
        ws_bind: "0.0.0.0:0".parse().unwrap(),
        allow_plain_dev: true,
        tokens: vec![rec],
        ..BrokerConfig::default()
    };
    let broker = start_broker(config).await.expect("dev flag allows plain");
    broker.shutdown().await;
}
