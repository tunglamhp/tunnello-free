//! WS handshake pool (lab.23 lane B): concurrent handshakes on the
//! tunnel listener are bounded by a fail-closed permit pool
//! (`serve --ws-max-handshakes`, default 256, hard cap 4096)
//! instead of only by `max_sessions`, and TLS + WS upgrade +
//! Hello share one overall deadline measured from accept.
//!
//! Before this, an unauthenticated/slowloris flood could hold up
//! to `max_sessions` (default 1024, up to 65536) connection tasks
//! and session permits for up to 3x the handshake timeout (each
//! phase had its own), starving legitimate logins. Raw TCP + raw
//! WebSocket clients against a real broker on loopback, same
//! harness shape as `tunnel_ceiling.rs`.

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
    DEFAULT_MAX_CONCURRENT_HANDSHAKES, MAX_CONCURRENT_HANDSHAKES,
};
use tunnello_proto::{
    generate_token, hash_token, Frame, Hello, HelloAck, Opcode, Token, TunnelRequest,
};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn record() -> (TokenRecord, Token) {
    let token = generate_token();
    (
        TokenRecord {
            id: format!("tok-{}", tunnello_proto::generate_slug()),
            token_hash: hash_token(&token),
            scopes: vec![TunnelKind::Http],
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

/// Broker with the given handshake-pool size — exactly what
/// `serve --ws-max-handshakes <pool>` configures — and an optional
/// handshake deadline override for the slowloris cases.
async fn start(rec: TokenRecord, pool: usize, deadline: Option<Duration>) -> BrokerHandle {
    let mut config = BrokerConfig {
        tokens: vec![rec],
        base_domain: "localhost".to_string(),
        max_concurrent_handshakes: pool,
        ..BrokerConfig::default()
    };
    if let Some(deadline) = deadline {
        config.handshake_timeout = deadline;
    }
    start_broker(config).await.expect("broker starts")
}

/// A raw peer that connects and trickles a partial upgrade head,
/// then stalls: the classic slowloris holding a handshake permit.
async fn slowloris(addr: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.expect("raw connect");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n")
        .await
        .expect("partial head");
    // Let the accept loop take the permit before the next peer.
    tokio::time::sleep(Duration::from_millis(250)).await;
    stream
}

/// One raw connection attempt; returns whatever head comes back
/// (empty when the broker just closes).
async fn raw_attempt(addr: SocketAddr, head: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("raw connect");
    stream.write_all(head).await.expect("write head");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match timeout(Duration::from_secs(5), stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Ok(Err(_)) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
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

    async fn hello_ack(&mut self) -> HelloAck {
        let hello = Hello {
            versions: vec![2],
            capabilities: vec!["http".into()],
            client_name: "handshake-pool-test/0.1.0".into(),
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
                .expect("ack within deadline")
                .expect("stream open")
                .expect("ws message");
            if let Message::Binary(data) = msg {
                let frame = Frame::decode_exact(&data).expect("valid frame");
                assert_eq!(frame.opcode, Opcode::HelloAck, "hello refused: {frame:?}");
                return frame.parse_json().unwrap();
            }
        }
    }
}

#[tokio::test]
async fn pool_exhausted_refuses_503_then_recovers() {
    let (rec, token) = record();
    let broker = start(rec, 1, None).await;
    let addr = broker.ws_addr();

    // One stalled peer holds the only handshake permit.
    let stalled = slowloris(addr).await;

    // The next peer is refused at accept time with a uniform 503
    // before any auth work — even a fully valid upgrade head gets
    // no auth oracle while the pool is exhausted.
    let head = format!(
        "GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: {}\r\nAuthorization: Bearer {}\r\n\r\n",
        generate_key(),
        token.as_str()
    );
    let refused = raw_attempt(addr, head.as_bytes()).await;
    assert!(
        refused.starts_with("HTTP/1.1 503"),
        "pool-full peer must get 503, got: {refused:?}"
    );

    // Once the stalled peer goes away the permit returns and a
    // legitimate client handshakes end to end.
    drop(stalled);
    tokio::time::sleep(Duration::from_millis(250)).await;
    let mut client = Client::connect(addr, &token).await;
    let ack = client.hello_ack().await;
    assert!(!ack.slug.is_empty());
    broker.shutdown().await;
}

#[tokio::test]
async fn established_session_releases_handshake_permit() {
    // Pool of 1 must not become a session cap of 1: the permit is
    // released once the Hello is acked, so a second session can
    // handshake while the first stays established.
    let (rec, token) = record();
    let broker = start(rec, 1, None).await;
    let addr = broker.ws_addr();

    let mut first = Client::connect(addr, &token).await;
    first.hello_ack().await;
    let mut second = Client::connect(addr, &token).await;
    second.hello_ack().await;
    assert_eq!(broker.stats().sessions, 2);
    broker.shutdown().await;
}

#[tokio::test]
async fn stalled_handshake_deadline_releases_permit() {
    // Slowloris bound: a peer that never finishes the upgrade is
    // dropped at the overall deadline and its permit returns —
    // no client cooperation needed.
    let (rec, token) = record();
    let broker = start(rec, 1, Some(Duration::from_millis(600))).await;
    let addr = broker.ws_addr();

    let mut stalled = slowloris(addr).await;
    // Broker closes the stalled socket at the deadline.
    let mut chunk = [0u8; 64];
    let closed = timeout(Duration::from_secs(5), async {
        loop {
            match stalled.read(&mut chunk).await {
                Ok(0) | Err(_) => break true,
                Ok(_) => continue,
            }
        }
    })
    .await
    .expect("stalled socket closed at deadline");
    assert!(closed);

    let mut client = Client::connect(addr, &token).await;
    client.hello_ack().await;
    broker.shutdown().await;
}

#[tokio::test]
async fn overall_deadline_covers_upgrade_plus_hello() {
    // The deadline is shared, not per phase: a client that
    // upgrades promptly but then stalls the Hello past the
    // overall deadline (measured from accept) is dropped instead
    // of getting a fresh Hello timeout.
    let (rec, token) = record();
    let broker = start(rec, 4, Some(Duration::from_millis(1200))).await;
    let addr = broker.ws_addr();

    let mut client = Client::connect(addr, &token).await;
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let hello = Hello {
        versions: vec![2],
        capabilities: vec!["http".into()],
        client_name: "handshake-pool-test/0.1.0".into(),
        tunnels: vec![TunnelRequest {
            kind: TunnelKind::Http,
            name: None,
        }],
    };
    let _ = client
        .write
        .send(Message::Binary(
            Frame::json(Opcode::Hello, 0, &hello)
                .unwrap()
                .encode()
                .unwrap()
                .into(),
        ))
        .await;
    // No HelloAck may arrive: the connection is closed (or an
    // error frame at most), never an established session.
    let outcome = timeout(Duration::from_secs(5), async {
        loop {
            match client.read.next().await {
                Some(Ok(Message::Binary(data))) => {
                    let frame = Frame::decode_exact(&data).expect("valid frame");
                    if frame.opcode == Opcode::HelloAck {
                        break "acked";
                    }
                }
                Some(Ok(_)) => continue,
                _ => break "closed",
            }
        }
    })
    .await
    .expect("broker resolves the stalled hello");
    assert_eq!(outcome, "closed");
    assert_eq!(broker.stats().sessions, 0);
    broker.shutdown().await;
}

#[tokio::test]
async fn invalid_pool_refuses_startup() {
    // Library-level fail-closed: 0 (never unlimited) and past the
    // hard cap refuse startup even without the CLI; the shipped
    // default and the hard cap itself are legitimate.
    assert_eq!(DEFAULT_MAX_CONCURRENT_HANDSHAKES, 256);
    assert_eq!(MAX_CONCURRENT_HANDSHAKES, 4096);
    assert_eq!(
        BrokerConfig::default().max_concurrent_handshakes,
        DEFAULT_MAX_CONCURRENT_HANDSHAKES
    );
    let (rec, _token) = record();
    for bad in [0, MAX_CONCURRENT_HANDSHAKES + 1, usize::MAX] {
        let config = BrokerConfig {
            tokens: vec![rec.clone()],
            base_domain: "localhost".to_string(),
            max_concurrent_handshakes: bad,
            ..BrokerConfig::default()
        };
        assert!(
            start_broker(config).await.is_err(),
            "pool {bad} must refuse startup"
        );
    }
    let broker = start(rec, MAX_CONCURRENT_HANDSHAKES, None).await;
    broker.shutdown().await;
}
