//! Operator stream ceiling + broker session hard cap (lab.21):
//! audit of the cap groups left after lab.20. The broker-side
//! stream ceiling defaulted to the protocol hard cap (2048)
//! with no `serve` flag to lower it, so a token raised with
//! `--max-streams` could open up to 2048 streams per session
//! whatever the operator wanted; and `serve --max-sessions`
//! had no upper bound at all. `serve
//! --max-streams-per-session <n>` now sets
//! `BrokerConfig.limits.max_streams` (the value these tests set
//! directly; CLI parsing is unit-tested in `main.rs`), and
//! `max_sessions` is validated `1..=MAX_BROKER_SESSIONS` in
//! `start_broker`. Raw WebSocket client on loopback, same
//! harness shape as `tunnel_ceiling.rs`.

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
    start_broker, BrokerConfig, BrokerHandle, Limits, TokenRecord, TunnelKind, MAX_BROKER_SESSIONS,
    MAX_STREAMS,
};
use tunnello_proto::{
    generate_token, hash_token, Frame, Hello, HelloAck, Opcode, PingPong, Token, TunnelRequest,
};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn record(token_max_streams: u32) -> (TokenRecord, Token) {
    let token = generate_token();
    (
        TokenRecord {
            id: format!("tok-{}", tunnello_proto::generate_slug()),
            token_hash: hash_token(&token),
            scopes: vec![TunnelKind::Http],
            limits: Limits {
                max_streams: token_max_streams,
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

async fn start(rec: TokenRecord, ceiling: Option<u32>) -> BrokerHandle {
    let mut config = BrokerConfig {
        tokens: vec![rec],
        base_domain: "localhost".to_string(),
        ..BrokerConfig::default()
    };
    if let Some(ceiling) = ceiling {
        config.limits.max_streams = ceiling;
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

    async fn hello(&mut self) -> HelloAck {
        let hello = Hello {
            versions: vec![2],
            capabilities: vec!["http".into()],
            client_name: "stream-ceiling-test/0.1.0".into(),
            tunnels: vec![TunnelRequest {
                kind: TunnelKind::Http,
                name: None,
            }],
        };
        self.write
            .send(Message::Binary(
                Frame::json(Opcode::Hello, 0, &hello)
                    .unwrap()
                    .encode()
                    .unwrap()
                    .into(),
            ))
            .await
            .expect("send hello");
        loop {
            let msg = timeout(Duration::from_secs(10), self.read.next())
                .await
                .expect("frame within deadline")
                .expect("stream open")
                .expect("ws message");
            if let Message::Binary(data) = msg {
                let frame = Frame::decode_exact(&data).expect("valid frame");
                if frame.opcode == Opcode::Ping {
                    let ping: PingPong = frame.parse_json().unwrap();
                    self.write
                        .send(Message::Binary(
                            Frame::json(
                                Opcode::Pong,
                                0,
                                &PingPong {
                                    nonce: ping.nonce,
                                    ts_ms: ping.ts_ms,
                                },
                            )
                            .unwrap()
                            .encode()
                            .unwrap()
                            .into(),
                        ))
                        .await
                        .expect("send pong");
                    continue;
                }
                assert_eq!(frame.opcode, Opcode::HelloAck, "hello refused: {frame:?}");
                return frame.parse_json().unwrap();
            }
        }
    }
}

#[tokio::test]
async fn stream_ceiling_caps_raised_token() {
    // Token raised to the protocol cap, operator ceiling 64:
    // the session is acked at 64, not 2048.
    let (rec, token) = record(MAX_STREAMS);
    let broker = start(rec, Some(64)).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    let ack = client.hello().await;
    assert_eq!(ack.limits.max_streams, 64);
    broker.shutdown().await;
}

#[tokio::test]
async fn stream_cap_is_narrower_of_ceiling_and_token() {
    // Token below the ceiling keeps its own cap; no ceiling
    // flag (default hard cap) leaves the token cap untouched.
    let (rec, token) = record(128);
    let broker = start(rec, Some(512)).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    assert_eq!(client.hello().await.limits.max_streams, 128);
    broker.shutdown().await;

    let (rec, token) = record(128);
    let broker = start(rec, None).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    assert_eq!(client.hello().await.limits.max_streams, 128);
    broker.shutdown().await;
}

#[tokio::test]
async fn start_broker_refuses_out_of_range_caps() {
    // Library-level fail-closed, mirroring the CLI: stream
    // ceiling 0 / past hard cap and session cap 0 / past
    // MAX_BROKER_SESSIONS all refuse startup.
    for bad_streams in [0, MAX_STREAMS + 1] {
        let (rec, _token) = record(128);
        let mut config = BrokerConfig {
            tokens: vec![rec],
            ..BrokerConfig::default()
        };
        config.limits.max_streams = bad_streams;
        assert!(
            start_broker(config).await.is_err(),
            "max_streams {bad_streams} must refuse"
        );
    }
    for bad_sessions in [0, MAX_BROKER_SESSIONS + 1] {
        let (rec, _token) = record(128);
        let config = BrokerConfig {
            tokens: vec![rec],
            max_sessions: bad_sessions,
            ..BrokerConfig::default()
        };
        assert!(
            start_broker(config).await.is_err(),
            "max_sessions {bad_sessions} must refuse"
        );
    }
}
