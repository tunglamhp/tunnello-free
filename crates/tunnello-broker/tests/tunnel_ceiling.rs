//! Operator tunnel ceiling (lab.20 lane A): regression for the
//! 2026-12-29 demo finding — one session opening HTTP+TCP+UDP
//! (3 tunnels) was refused `quota_exceeded` even with a token
//! raised to `--max-tunnels 5`, because the broker-side ceiling
//! defaulted to 2, the effective cap is `min(ceiling, token)`,
//! and `serve` had no flag to raise the ceiling.
//!
//! `serve --max-tunnels-per-session <n>` now sets
//! `BrokerConfig.limits.max_tunnels` (the value these tests set
//! directly); the CLI parsing itself is unit-tested in `main.rs`.
//! Raw WebSocket client against a real broker on loopback, same
//! harness shape as `udp_datagram.rs`. No UDP datagram is sent:
//! registration only binds the public socket, so these cases do
//! not need UDP `sendto`.

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::http::Request;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

use tunnello_broker::{
    start_broker, BrokerConfig, BrokerHandle, Limits, TokenRecord, TunnelKind, MAX_TUNNELS,
};
use tunnello_proto::{
    generate_token, hash_token, ErrorPayload, Frame, Hello, HelloAck, Opcode, PingPong, Token,
    TunnelRequest, UdpRegister, UdpRegisterAck,
};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

const ALL_KINDS: [TunnelKind; 3] = [TunnelKind::Http, TunnelKind::Tcp, TunnelKind::Udp];

fn limits(max_tunnels: u32) -> Limits {
    Limits {
        max_streams: 128,
        max_tunnels,
        bandwidth_bps: None,
        monthly_bytes: None,
        initial_window: tunnello_proto::INITIAL_WINDOW,
    }
}

/// Token scoped for all three kinds with the given tunnel cap —
/// the demo token was `--scope http,tcp,udp --max-tunnels 5`.
fn record(token_max_tunnels: u32) -> (TokenRecord, Token) {
    let token = generate_token();
    (
        TokenRecord {
            id: format!("tok-{}", tunnello_proto::generate_slug()),
            token_hash: hash_token(&token),
            scopes: ALL_KINDS.to_vec(),
            limits: limits(token_max_tunnels),
            ..TokenRecord::default()
        },
        token,
    )
}

/// Broker whose operator ceiling is `ceiling`, exactly what
/// `serve --max-tunnels-per-session <ceiling>` configures.
/// `None` keeps the shipped default.
async fn start(rec: TokenRecord, ceiling: Option<u32>) -> BrokerHandle {
    let mut config = BrokerConfig {
        tokens: vec![rec],
        base_domain: "localhost".to_string(),
        ..BrokerConfig::default()
    };
    if let Some(ceiling) = ceiling {
        config.limits.max_tunnels = ceiling;
    }
    start_broker(config).await.expect("broker starts")
}

struct Client {
    write: futures_util::stream::SplitSink<Ws, Message>,
    read: futures_util::stream::SplitStream<Ws>,
}

impl Client {
    async fn connect(addr: SocketAddr, token: &Token) -> Client {
        let request = Request::builder()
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
        let (ws, _) = connect_async(request).await.expect("ws connect");
        let (write, read) = ws.split();
        Client { write, read }
    }

    async fn send(&mut self, frame: Frame) {
        self.write
            .send(Message::Binary(frame.encode().unwrap().into()))
            .await
            .expect("send frame");
    }

    /// Next protocol frame, answering broker Pings.
    async fn recv(&mut self) -> Frame {
        loop {
            let msg = timeout(Duration::from_secs(10), self.read.next())
                .await
                .expect("frame within deadline")
                .expect("stream open")
                .expect("ws message");
            match msg {
                Message::Binary(data) => {
                    let frame = Frame::decode_exact(&data).expect("valid frame from broker");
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
                    return frame;
                }
                Message::Ping(payload) => {
                    let _ = self.write.send(Message::Pong(payload)).await;
                }
                other => panic!("unexpected ws message: {other:?}"),
            }
        }
    }

    /// Hello asking for all three tunnels; returns the raw reply
    /// frame so refusal cases can assert the error code.
    async fn hello_all_kinds(&mut self) -> Frame {
        let hello = Hello {
            versions: vec![2],
            capabilities: vec!["http".into(), "tcp".into(), "udp".into()],
            client_name: "tunnel-ceiling-test/0.1.0".into(),
            tunnels: ALL_KINDS
                .iter()
                .map(|kind| TunnelRequest {
                    kind: *kind,
                    name: None,
                })
                .collect(),
        };
        self.send(Frame::json(Opcode::Hello, 0, &hello).unwrap())
            .await;
        self.recv().await
    }
}

fn expect_quota_exceeded(frame: Frame) {
    assert_eq!(frame.opcode, Opcode::Error, "expected refusal: {frame:?}");
    let err: ErrorPayload = frame.parse_json().unwrap();
    assert_eq!(err.code, "quota_exceeded");
}

#[tokio::test]
async fn three_tunnel_session_opens_when_ceiling_raised() {
    // The demo case, fixed: token cap 5 + operator ceiling 5
    // (serve --max-tunnels-per-session 5) opens HTTP+TCP+UDP in
    // one session.
    let (rec, token) = record(5);
    let broker = start(rec, Some(5)).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    let frame = client.hello_all_kinds().await;
    assert_eq!(frame.opcode, Opcode::HelloAck, "hello refused: {frame:?}");
    let ack: HelloAck = frame.parse_json().unwrap();
    assert_eq!(ack.limits.max_tunnels, 5);
    assert!(ack.tcp_port.is_some(), "tcp tunnel grants a port");
    // The UDP tunnel is live in the same session, not just acked.
    client
        .send(Frame::json(Opcode::UdpRegister, 0, &UdpRegister {}).unwrap())
        .await;
    let frame = client.recv().await;
    assert_eq!(frame.opcode, Opcode::UdpRegisterAck);
    let udp_ack: UdpRegisterAck = frame.parse_json().unwrap();
    assert!(udp_ack.ok, "udp register refused: {udp_ack:?}");
    assert!(udp_ack.udp_port.is_some());
    broker.shutdown().await;
}

#[tokio::test]
async fn effective_cap_is_the_narrower_of_ceiling_and_token() {
    // Ceiling 3 with token 5: session opens, ack advertises 3.
    let (rec, token) = record(5);
    let broker = start(rec, Some(3)).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    let frame = client.hello_all_kinds().await;
    assert_eq!(frame.opcode, Opcode::HelloAck, "hello refused: {frame:?}");
    let ack: HelloAck = frame.parse_json().unwrap();
    assert_eq!(ack.limits.max_tunnels, 3);
    broker.shutdown().await;
}

#[tokio::test]
async fn default_ceiling_still_refuses_three_tunnels() {
    // Safe default pinned: no flag, token raised to 5 — the
    // demo refusal is still the behaviour, now by explicit
    // operator choice rather than a missing knob.
    let (rec, token) = record(5);
    let broker = start(rec, None).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    expect_quota_exceeded(client.hello_all_kinds().await);
    broker.shutdown().await;
}

#[tokio::test]
async fn token_cap_still_binds_below_a_raised_ceiling() {
    // Raising the ceiling never widens a token: ceiling 5 with
    // token cap 2 still refuses 3 tunnels.
    let (rec, token) = record(2);
    let broker = start(rec, Some(5)).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    expect_quota_exceeded(client.hello_all_kinds().await);
    broker.shutdown().await;
}

#[tokio::test]
async fn invalid_ceiling_refuses_startup() {
    // Library-level fail-closed: 0 (never unlimited) and past
    // the hard cap refuse startup even without the CLI.
    let (rec, _token) = record(5);
    for bad in [0, MAX_TUNNELS + 1, u32::MAX] {
        let config = BrokerConfig {
            tokens: vec![rec.clone()],
            base_domain: "localhost".to_string(),
            limits: limits(bad),
            ..BrokerConfig::default()
        };
        assert!(
            start_broker(config).await.is_err(),
            "ceiling {bad} must refuse startup"
        );
    }
    // The hard cap itself is a legitimate operator choice.
    let broker = start(rec, Some(MAX_TUNNELS)).await;
    broker.shutdown().await;
}
