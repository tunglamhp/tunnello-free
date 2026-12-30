//! Lab.27 lane B regression: public relay bounds — per-IP
//! concurrent-connection cap, shared pool cap, and idle deadline
//! (fail-closed, configurable, aggregate metrics only).
//!
//! Red measurement before the fix (probe on lab.26 main
//! `5054ad5`, same harness): 8 idle routed HTTP connections from
//! one IP were still held open after 1.5 s and a 9th was still
//! routed — no per-IP concurrency cap and no idle reap existed.
//! DEMO data only, loopback only.

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::http::Request;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

use tunnello_broker::{
    start_broker, BrokerConfig, BrokerHandle, Limits, TokenRecord, TunnelKind,
    DEFAULT_MAX_PUBLIC_CONNECTIONS, DEFAULT_PUBLIC_IDLE_TIMEOUT,
    DEFAULT_PUBLIC_MAX_CONCURRENT_PER_IP,
};
use tunnello_proto::{
    generate_token, hash_token, Frame, Hello, HelloAck, Opcode, PingPong, Token, TunnelRequest,
};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn record(slug: &str) -> (TokenRecord, Token) {
    let token = generate_token();
    (
        TokenRecord {
            id: format!("tok-{}", tunnello_proto::generate_slug()),
            token_hash: hash_token(&token),
            slug: Some(slug.to_string()),
            scopes: vec![TunnelKind::Http, TunnelKind::Tcp],
            limits: Limits {
                max_streams: 128,
                max_tunnels: 2,
                bandwidth_bps: None,
                monthly_bytes: None,
                initial_window: tunnello_proto::INITIAL_WINDOW,
            },
            ..TokenRecord::default()
        },
        token,
    )
}

async fn start(tokens: Vec<TokenRecord>, mut config: BrokerConfig) -> BrokerHandle {
    config.tokens = tokens;
    config.base_domain = "localhost".to_string();
    start_broker(config).await.expect("broker starts")
}

struct Client {
    write: futures_util::stream::SplitSink<Ws, Message>,
    read: futures_util::stream::SplitStream<Ws>,
}

impl Client {
    async fn connect(addr: SocketAddr, token: &Token) -> Client {
        let req = Request::builder()
            .method("GET")
            .uri(format!("ws://{addr}/"))
            .header("Host", addr.to_string())
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Authorization", format!("Bearer {}", token.as_str()))
            .body(())
            .unwrap();
        let (ws, _) = connect_async(req).await.expect("ws connect");
        let (write, read) = ws.split();
        Client { write, read }
    }
    async fn send(&mut self, frame: Frame) {
        self.write
            .send(Message::Binary(frame.encode().unwrap().into()))
            .await
            .expect("send frame");
    }
    async fn recv(&mut self) -> Option<Frame> {
        loop {
            let msg = timeout(Duration::from_secs(10), self.read.next())
                .await
                .expect("recv timed out")?;
            match msg {
                Ok(Message::Binary(data)) => {
                    let frame = Frame::decode_exact(&data).expect("valid frame");
                    if frame.opcode == Opcode::Ping {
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
                Ok(Message::Ping(p)) => {
                    let _ = self.write.send(Message::Pong(p)).await;
                }
                Ok(Message::Close(_)) | Err(_) => return None,
                Ok(_) => {}
            }
        }
    }
    async fn hello(&mut self) -> HelloAck {
        self.send(
            Frame::json(
                Opcode::Hello,
                0,
                &Hello {
                    versions: vec![2],
                    capabilities: vec!["http".into(), "tcp".into()],
                    client_name: "lab27-test/0.1.0".into(),
                    tunnels: vec![
                        TunnelRequest {
                            kind: TunnelKind::Http,
                            name: None,
                        },
                        TunnelRequest {
                            kind: TunnelKind::Tcp,
                            name: None,
                        },
                    ],
                },
            )
            .unwrap(),
        )
        .await;
        let frame = self.recv().await.expect("HelloAck");
        assert_eq!(frame.opcode, Opcode::HelloAck);
        frame.parse_json().unwrap()
    }
    /// Ack the next Open; return its stream id.
    async fn accept_open(&mut self) -> u32 {
        let frame = loop {
            let f = self.recv().await.expect("Open frame");
            if !matches!(
                f.opcode,
                Opcode::WindowUpdate | Opcode::HalfClose | Opcode::Close
            ) {
                break f;
            }
        };
        assert_eq!(frame.opcode, Opcode::Open);
        let stream_id = frame.stream_id;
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
        stream_id
    }
    /// Ack the next HTTP Open and swallow its request head; the
    /// stream then sits idle: no response is ever sent.
    async fn accept_idle_http(&mut self) -> u32 {
        let stream_id = self.accept_open().await;
        loop {
            let data = self.recv().await.expect("request head Data");
            if data.opcode == Opcode::Data {
                break;
            }
            assert_eq!(data.opcode, Opcode::WindowUpdate);
        }
        stream_id
    }
    async fn respond_ok(&mut self, stream_id: u32) {
        let body = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        self.send(Frame::data(stream_id, body.to_vec()).unwrap())
            .await;
        self.send(Frame::new(Opcode::HalfClose, stream_id, Vec::new()).unwrap())
            .await;
    }
}

async fn visitor(addr: SocketAddr, host: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.expect("connect public");
    let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream
}

async fn read_status(stream: &mut TcpStream) -> u16 {
    let mut raw = Vec::new();
    let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut raw)).await;
    String::from_utf8_lossy(&raw)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// True when the broker closes `stream` within `within`.
async fn closed_within(stream: &mut TcpStream, within: Duration) -> bool {
    let mut buf = [0u8; 64];
    matches!(
        timeout(within, stream.read(&mut buf)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_ip_concurrency_cap_refuses_excess_and_recovers() {
    let (rec, token) = record("demo-app");
    let broker = start(
        vec![rec],
        BrokerConfig {
            max_public_connections: 16,
            public_max_concurrent_per_ip: 2,
            public_idle_timeout: Duration::from_secs(60),
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    client.hello().await;

    let mut held = Vec::new();
    let mut held_ids = Vec::new();
    for _ in 0..2 {
        held.push(visitor(broker.http_addr(), "demo-app.localhost").await);
        held_ids.push(client.accept_idle_http().await);
    }
    // Third concurrent connection from the same IP: refused 429
    // at accept, never routed to the tunnel.
    let mut excess = visitor(broker.http_addr(), "demo-app.localhost").await;
    assert_eq!(read_status(&mut excess).await, 429);
    let snap = broker.metrics_snapshot();
    assert_eq!(snap.public_pool_capacity, 16);
    assert_eq!(snap.public_pool_in_use, 2);
    assert_eq!(snap.public_per_ip_rejected_total, 1);
    assert_eq!(snap.public_pool_rejected_total, 0);

    // Free one slot: client half-closes its stream and the
    // visitor socket closes, so the relay ends and releases its
    // permits; the next visitor from the same IP is admitted.
    client
        .send(Frame::new(Opcode::HalfClose, held_ids[0], Vec::new()).unwrap())
        .await;
    assert!(closed_within(&mut held[0], Duration::from_secs(5)).await);
    drop(held.remove(0));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut next = visitor(broker.http_addr(), "demo-app.localhost").await;
    let id = client.accept_idle_http().await;
    client.respond_ok(id).await;
    assert_eq!(read_status(&mut next).await, 200);
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pool_cap_refuses_503_without_per_ip_refusal() {
    let (rec, token) = record("demo-app");
    let broker = start(
        vec![rec],
        BrokerConfig {
            max_public_connections: 1,
            public_max_concurrent_per_ip: 16,
            public_idle_timeout: Duration::from_secs(60),
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    client.hello().await;

    let _held = visitor(broker.http_addr(), "demo-app.localhost").await;
    client.accept_idle_http().await;
    let mut excess = visitor(broker.http_addr(), "demo-app.localhost").await;
    assert_eq!(read_status(&mut excess).await, 503);
    let snap = broker.metrics_snapshot();
    assert_eq!(snap.public_pool_capacity, 1);
    assert_eq!(snap.public_pool_in_use, 1);
    assert_eq!(snap.public_pool_rejected_total, 1);
    assert_eq!(snap.public_per_ip_rejected_total, 0);
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_deadline_reaps_and_releases_permit() {
    let (rec, token) = record("demo-app");
    let broker = start(
        vec![rec],
        BrokerConfig {
            max_public_connections: 16,
            public_max_concurrent_per_ip: 1,
            public_idle_timeout: Duration::from_millis(400),
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    client.hello().await;

    let mut idle = visitor(broker.http_addr(), "demo-app.localhost").await;
    client.accept_idle_http().await;
    // While the idle relay holds the only per-IP slot, excess is 429.
    let mut excess = visitor(broker.http_addr(), "demo-app.localhost").await;
    assert_eq!(read_status(&mut excess).await, 429);
    // The idle deadline reaps it fail-closed...
    assert!(
        closed_within(&mut idle, Duration::from_secs(5)).await,
        "idle relay must be closed by the deadline"
    );
    let snap = broker.metrics_snapshot();
    assert!(snap.public_idle_timeouts_total >= 1, "{snap:?}");
    // ...and releases the permit: a new visitor is served.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut next = visitor(broker.http_addr(), "demo-app.localhost").await;
    let id = client.accept_idle_http().await;
    client.respond_ok(id).await;
    assert_eq!(read_status(&mut next).await, 200);
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activity_resets_idle_deadline() {
    let (rec, token) = record("demo-app");
    let broker = start(
        vec![rec],
        BrokerConfig {
            public_idle_timeout: Duration::from_millis(600),
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    client.hello().await;

    let mut stream = visitor(broker.http_addr(), "demo-app.localhost").await;
    let id = client.accept_idle_http().await;
    // Bytes every 200 ms for ~1 s total (> the 600 ms deadline):
    // the stream must stay open while it keeps moving.
    client
        .send(
            Frame::data(
                id,
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx".to_vec(),
            )
            .unwrap(),
        )
        .await;
    let mut buf = [0u8; 128];
    let n = timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("first chunk")
        .unwrap();
    assert!(n > 0);
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        client.send(Frame::data(id, b"x".to_vec()).unwrap()).await;
        let n = timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("keepalive chunk")
            .unwrap();
        assert_eq!(n, 1, "active stream must not be reaped");
    }
    // Silence now: reaped within the deadline window.
    assert!(
        closed_within(&mut stream, Duration::from_secs(5)).await,
        "silent stream must be reaped after activity stops"
    );
    assert!(broker.metrics_snapshot().public_idle_timeouts_total >= 1);
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_ip_cap_is_shared_across_http_and_tcp() {
    let (rec, token) = record("demo-app");
    let broker = start(
        vec![rec],
        BrokerConfig {
            public_max_concurrent_per_ip: 1,
            public_idle_timeout: Duration::from_secs(60),
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    let ack = client.hello().await;
    let tcp_port = ack.tcp_port.expect("tcp tunnel granted");

    // Hold the single per-IP slot with an idle HTTP relay.
    let _held = visitor(broker.http_addr(), "demo-app.localhost").await;
    client.accept_idle_http().await;
    // A TCP visitor from the same IP is dropped at accept: no
    // Open reaches the client, the socket closes.
    let mut tcp = TcpStream::connect(("127.0.0.1", tcp_port))
        .await
        .expect("connect tcp public");
    assert!(
        closed_within(&mut tcp, Duration::from_secs(5)).await,
        "excess TCP visitor must be dropped"
    );
    assert_eq!(broker.metrics_snapshot().public_per_ip_rejected_total, 1);
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_bound_config_is_fail_closed() {
    let config = BrokerConfig::default();
    assert_eq!(
        config.max_public_connections,
        DEFAULT_MAX_PUBLIC_CONNECTIONS
    );
    assert_eq!(DEFAULT_MAX_PUBLIC_CONNECTIONS, 4096);
    assert_eq!(
        config.public_max_concurrent_per_ip,
        DEFAULT_PUBLIC_MAX_CONCURRENT_PER_IP
    );
    assert_eq!(DEFAULT_PUBLIC_MAX_CONCURRENT_PER_IP, 256);
    assert_eq!(config.public_idle_timeout, DEFAULT_PUBLIC_IDLE_TIMEOUT);
    assert_eq!(DEFAULT_PUBLIC_IDLE_TIMEOUT, Duration::from_secs(900));

    for bad in [
        BrokerConfig {
            max_public_connections: 0,
            ..BrokerConfig::default()
        },
        BrokerConfig {
            max_public_connections: 16_385,
            ..BrokerConfig::default()
        },
        BrokerConfig {
            public_max_concurrent_per_ip: 0,
            ..BrokerConfig::default()
        },
        BrokerConfig {
            public_max_concurrent_per_ip: 4097,
            ..BrokerConfig::default()
        },
        BrokerConfig {
            public_idle_timeout: Duration::ZERO,
            ..BrokerConfig::default()
        },
        BrokerConfig {
            public_idle_timeout: Duration::from_secs(86_401),
            ..BrokerConfig::default()
        },
    ] {
        assert!(
            start_broker(bad).await.is_err(),
            "out-of-range public bound must refuse startup"
        );
    }
}
