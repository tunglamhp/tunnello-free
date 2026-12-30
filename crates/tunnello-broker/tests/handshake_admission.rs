//! Lab.24 lane A: post-Hello admission (quota + slug claim + store
//! lease/freeze persist) must share the overall handshake deadline
//! measured from accept, on a bounded blocking gate — never hold a
//! handshake permit (or an async worker) hostage to a hung store.
//!
//! Before this, TLS + upgrade + Hello shared the 10 s deadline, but
//! everything after Hello ran synchronously on the async task: the
//! store is one `Mutex<Connection>` with a 5 s SQLite busy timeout
//! per statement, so an external writer lock (or a hung disk under
//! `synchronous=FULL`) held the permit for ~5 s per store statement
//! plus unbounded mutex queueing, and the ack send got a fresh
//! 10 s. A reconnect storm against a slow store could therefore
//! drain the whole 256-permit pool into 503s with no metric or
//! doctor check naming the pool as the cause.
//!
//! Real broker on loopback, DEMO token in a temp store only. The
//! store hang is a real external SQLite write lock
//! (`BEGIN IMMEDIATE` from a second connection), not a mock.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::http::Request;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

use tunnello_broker::{
    start_broker, BrokerConfig, BrokerHandle, Limits, NewToken, TokenRecord, TokenStore,
    TunnelKind, DEFAULT_MAX_CONCURRENT_ADMISSIONS, MAX_CONCURRENT_ADMISSIONS,
};
use tunnello_proto::{
    generate_token, hash_token, ErrorPayload, Frame, Hello, HelloAck, Opcode, Token, TunnelRequest,
};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-lab24a-{name}-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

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

struct Client {
    write: futures_util::stream::SplitSink<Ws, Message>,
    read: futures_util::stream::SplitStream<Ws>,
}

enum HelloOutcome {
    Ack(HelloAck),
    Error(String),
    Closed,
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

    /// Send Hello and report the first terminal frame + elapsed.
    async fn hello(&mut self) -> (HelloOutcome, Duration) {
        let started = Instant::now();
        let hello = Hello {
            versions: vec![2],
            capabilities: vec!["http".into()],
            client_name: "handshake-admission-test/0.1.0".into(),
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
        let outcome = timeout(Duration::from_secs(20), async {
            loop {
                match self.read.next().await {
                    Some(Ok(Message::Binary(data))) => {
                        let frame = Frame::decode_exact(&data).expect("valid frame");
                        match frame.opcode {
                            Opcode::HelloAck => {
                                break HelloOutcome::Ack(frame.parse_json().unwrap())
                            }
                            Opcode::Error => {
                                let err: ErrorPayload = frame.parse_json().unwrap();
                                break HelloOutcome::Error(err.code);
                            }
                            _ => continue,
                        }
                    }
                    Some(Ok(_)) => continue,
                    _ => break HelloOutcome::Closed,
                }
            }
        })
        .await
        .expect("broker resolves hello within 20s");
        (outcome, started.elapsed())
    }
}

#[tokio::test]
async fn store_write_lock_admission_times_out_at_deadline_and_rolls_back() {
    // Admission gate defaults to 32 with a hard cap of 128
    // (lab.25 operator flag --ws-max-admissions): the store
    // serialises on one connection mutex, so more concurrent
    // blocking admissions only queue threads.
    assert_eq!(DEFAULT_MAX_CONCURRENT_ADMISSIONS, 32);
    assert_eq!(MAX_CONCURRENT_ADMISSIONS, 128);

    let dir = temp_dir("store-lock");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (_rec, token) = store
        .create_token(NewToken {
            slug: Some("lab24a-store".to_string()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let broker: BrokerHandle = start_broker(BrokerConfig {
        tokens: store.list_tokens(false).unwrap(),
        store: Some(store),
        base_domain: "localhost".to_string(),
        max_concurrent_handshakes: 1,
        handshake_timeout: Duration::from_millis(1500),
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");
    let addr = broker.ws_addr();

    // External writer holds the SQLite write lock: the broker's
    // slug-lease `BEGIN IMMEDIATE` can only wait out its 5 s busy
    // timeout. Admission must instead fail closed at the 1.5 s
    // overall handshake deadline and free the only pool permit.
    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();

    let mut first = Client::connect(addr, &token).await;
    let (outcome, elapsed) = first.hello().await;
    match outcome {
        HelloOutcome::Error(code) => assert_eq!(code, "internal"),
        HelloOutcome::Ack(_) => panic!("hung store must never ack a session"),
        HelloOutcome::Closed => panic!("expected a transient internal error frame"),
    }
    assert!(
        elapsed < Duration::from_millis(3500),
        "admission must resolve at the 1.5s deadline, not after the \
         5s store busy timeout; took {elapsed:?}"
    );
    assert_eq!(broker.stats().sessions, 0);

    // The permit is back even though the blocking admission is
    // still stuck behind the lock: a second peer gets through
    // upgrade + Hello and is likewise refused at its deadline,
    // not 503'd at accept by a permit the hung store still holds.
    let mut second = Client::connect(addr, &token).await;
    let (outcome, elapsed) = second.hello().await;
    match outcome {
        HelloOutcome::Error(code) => assert_eq!(code, "internal"),
        _ => panic!("second admission must also fail closed at its deadline"),
    }
    assert!(elapsed < Duration::from_millis(3500), "took {elapsed:?}");

    // Release the lock. The stuck admissions may now complete
    // late; their claims must be rolled back (lease + registry +
    // quota), never leaked as ghost sessions or a stolen slug.
    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);
    drop(first);
    drop(second);

    // Same fixed slug must be claimable by its token again once
    // rollback lands (bounded wait, condition-based).
    let deadline = Instant::now() + Duration::from_secs(15);
    let ack = loop {
        let mut client = Client::connect(addr, &token).await;
        let (outcome, _) = client.hello().await;
        match outcome {
            HelloOutcome::Ack(ack) => break (client, ack),
            _ if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            _ => panic!("slug never became claimable after late-admission rollback"),
        }
    };
    assert_eq!(ack.1.slug, "lab24a-store");
    assert_eq!(broker.stats().sessions, 1);

    // The timeouts are operator-visible, not silent: metric
    // counter + doctor warn naming the pool/admission path.
    let snap = broker.metrics_snapshot();
    assert_eq!(snap.handshake_pool_capacity, 1);
    assert!(
        snap.handshake_admission_timeouts_total >= 2,
        "both deadline refusals counted: {snap:?}"
    );
    let report = broker.doctor_report();
    let pool = report.check("handshake_pool").expect("pool doctor check");
    assert_eq!(
        format!("{:?}", pool.status),
        "Warn",
        "admission timeouts warn in doctor: {}",
        pool.detail
    );
    assert!(
        pool.detail.contains("admission"),
        "doctor detail names admission: {}",
        pool.detail
    );

    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn pool_storm_is_visible_in_metrics_and_doctor() {
    let (rec, token) = record();
    let broker = start_broker(BrokerConfig {
        tokens: vec![rec],
        base_domain: "localhost".to_string(),
        max_concurrent_handshakes: 1,
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");
    let addr = broker.ws_addr();

    // One slowloris saturates the pool of 1.
    let mut stalled = TcpStream::connect(addr).await.expect("raw connect");
    stalled
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n")
        .await
        .expect("partial head");
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Next peer: uniform 503 at accept (lab.23 behaviour kept).
    let mut refused = TcpStream::connect(addr).await.expect("raw connect");
    refused
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("head");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let _ = timeout(Duration::from_secs(5), async {
        loop {
            match refused.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
    })
    .await;
    let head = String::from_utf8_lossy(&buf).into_owned();
    assert!(head.starts_with("HTTP/1.1 503"), "got: {head:?}");

    // Storm is named, with exact numbers, in metrics + doctor.
    let snap = broker.metrics_snapshot();
    assert_eq!(snap.handshake_pool_capacity, 1);
    assert_eq!(snap.handshake_pool_in_use, 1);
    assert_eq!(snap.handshake_pool_rejected_total, 1);
    assert_eq!(snap.handshake_admission_timeouts_total, 0);
    let report = broker.doctor_report();
    let pool = report.check("handshake_pool").expect("pool doctor check");
    assert_eq!(
        format!("{:?}", pool.status),
        "Fail",
        "saturated pool fails doctor: {}",
        pool.detail
    );

    // Recovery: permit returns, a real client acks, doctor drops
    // from Fail to Warn (the rejection stays on the record).
    drop(stalled);
    drop(refused);
    tokio::time::sleep(Duration::from_millis(250)).await;
    let mut client = Client::connect(addr, &token).await;
    let (outcome, _) = client.hello().await;
    assert!(matches!(outcome, HelloOutcome::Ack(_)));
    let snap = broker.metrics_snapshot();
    assert_eq!(snap.handshake_pool_in_use, 0);
    assert_eq!(snap.handshake_pool_rejected_total, 1);
    let report = broker.doctor_report();
    let pool = report.check("handshake_pool").expect("pool doctor check");
    assert_eq!(format!("{:?}", pool.status), "Warn", "{}", pool.detail);

    broker.shutdown().await;
}
