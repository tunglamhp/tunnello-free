//! Lab.25: the remaining synchronous store paths must not hold a
//! handshake/session permit, an async worker, or a metrics/doctor
//! scrape hostage to a hung store.
//!
//! Lab.24 bounded post-Hello admission. Still synchronous on async
//! tasks afterwards: `cleanup_session` (lease release + freeze
//! persist + quota flush + audit, before the handshake permit was
//! released on the bind/ack-timeout paths), auth reload-on-miss
//! inside the WS upgrade callback, and the quota read behind
//! metrics/doctor. The store is one `Mutex<Connection>` with a 5 s
//! SQLite busy timeout per statement, so one hung statement queues
//! every later store user behind the mutex with no bound at all.
//!
//! Real broker on loopback, DEMO tokens in temp stores only. The
//! store hang is a real external SQLite write lock
//! (`BEGIN IMMEDIATE` from a second connection), not a mock.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio::time::timeout;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::http::Request;
use tokio_tungstenite::tungstenite::Message;

use tunnello_broker::{start_broker, BrokerConfig, BrokerHandle, NewToken, TokenStore, TunnelKind};
use tunnello_proto::{
    generate_token, ErrorPayload, Frame, Hello, HelloAck, Opcode, Token, TunnelRequest,
};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-lab25-{name}-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn ws_request(addr: SocketAddr, token: &Token) -> Request<()> {
    Request::builder()
        .method("GET")
        .uri(format!("ws://{addr}/"))
        .header("Host", addr.to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", generate_key())
        .header("Authorization", format!("Bearer {}", token.as_str()))
        .body(())
        .unwrap()
}

/// WS upgrade status only: 101 = authenticated, 401/429/503 = refused.
async fn upgrade_status(addr: SocketAddr, token: &Token) -> u16 {
    match connect_async(ws_request(addr, token)).await {
        Ok((ws, resp)) => {
            drop(ws);
            resp.status().as_u16()
        }
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => resp.status().as_u16(),
        Err(e) => panic!("connect failed: {e}"),
    }
}

enum HelloOutcome {
    Ack(HelloAck),
    Error(String),
    Closed,
}

/// Connect, send Hello, report the first terminal frame + elapsed.
async fn hello_once(
    addr: SocketAddr,
    token: &Token,
) -> Result<
    (
        HelloOutcome,
        Duration,
        futures_util::stream::SplitSink<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
            Message,
        >,
        futures_util::stream::SplitStream<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
        >,
    ),
    u16,
> {
    let started = Instant::now();
    let (ws, _) = match connect_async(ws_request(addr, token)).await {
        Ok(pair) => pair,
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            return Err(resp.status().as_u16());
        }
        Err(e) => panic!("connect failed: {e}"),
    };
    let (mut write, mut read) = ws.split();
    let hello = Hello {
        versions: vec![2],
        capabilities: vec!["http".into()],
        client_name: "store-hang-test/0.1.0".into(),
        tunnels: vec![TunnelRequest {
            kind: TunnelKind::Http,
            name: None,
        }],
    };
    write
        .send(Message::Binary(
            Frame::json(Opcode::Hello, 0, &hello)
                .unwrap()
                .encode()
                .unwrap()
                .into(),
        ))
        .await
        .expect("send hello");
    let outcome = timeout(Duration::from_secs(25), async {
        loop {
            match read.next().await {
                Some(Ok(Message::Binary(data))) => {
                    let frame = Frame::decode_exact(&data).expect("valid frame");
                    match frame.opcode {
                        Opcode::HelloAck => break HelloOutcome::Ack(frame.parse_json().unwrap()),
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
    .expect("broker resolves hello within 25s");
    Ok((outcome, started.elapsed(), write, read))
}

fn new_token(slug: &str) -> NewToken {
    NewToken {
        slug: Some(slug.to_string()),
        scopes: vec![TunnelKind::Http],
        ..NewToken::default()
    }
}

/// Cleanup lane: with the only session permit taken by a live
/// session and the store write-locked externally, disconnecting
/// that session must free the permit promptly — cleanup's store
/// work (lease/freeze/quota/audit) runs off the async task under
/// the blocking gate. Before lab.25 cleanup ran synchronously on
/// the connection task, so the permit (and a worker) stayed held
/// for whole 5 s busy-timeout rounds and the next peer got 503.
#[tokio::test]
async fn cleanup_store_hang_frees_session_permit_promptly() {
    let dir = temp_dir("cleanup");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (_rec, token) = store.create_token(new_token("lab25-cleanup")).unwrap();
    let broker: BrokerHandle = start_broker(BrokerConfig {
        tokens: store.list_tokens(false).unwrap(),
        store: Some(store),
        base_domain: "localhost".to_string(),
        max_sessions: 1,
        max_concurrent_handshakes: 4,
        handshake_timeout: Duration::from_millis(1500),
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");
    let addr = broker.ws_addr();

    let (outcome, _, write, read) = hello_once(addr, &token).await.expect("connect");
    assert!(
        matches!(outcome, HelloOutcome::Ack(_)),
        "first session acks"
    );
    assert_eq!(broker.stats().sessions, 1);

    // External writer lock: every broker store write now waits out
    // the 5 s busy timeout, queued on the store mutex.
    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();

    // Disconnect: cleanup starts against the hung store.
    drop(write);
    drop(read);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // The session permit must be back: a new peer upgrades (101)
    // instead of 503 at accept. Its admission will still fail
    // closed at the handshake deadline against the hung store —
    // that is lab.24 behaviour and not what this measures.
    let started = Instant::now();
    let status = upgrade_status(addr, &token).await;
    let elapsed = started.elapsed();
    assert_eq!(
        status, 101,
        "cleanup against a hung store must not hold the session permit (got {status})"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "permit must return promptly, not after store busy timeouts; took {elapsed:?}"
    );

    // Release the lock: cleanup completes late, nothing leaks, and
    // the same fixed slug is claimable by its token again.
    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        // A 503 here is the dropped probe connection's permit
        // not yet returned; retry until the deadline.
        let Ok((outcome, _, write, read)) = hello_once(addr, &token).await else {
            assert!(
                Instant::now() < deadline,
                "session permit never returned after late cleanup"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        };
        match outcome {
            HelloOutcome::Ack(ack) => {
                assert_eq!(ack.slug, "lab25-cleanup");
                drop(write);
                drop(read);
                break;
            }
            _ if Instant::now() < deadline => {
                drop(write);
                drop(read);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            HelloOutcome::Error(code) => {
                panic!("slug never became claimable after late cleanup (last error {code})")
            }
            HelloOutcome::Closed => {
                panic!("slug never became claimable after late cleanup (closed)")
            }
        }
    }

    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Auth lane: a token created externally (CLI) while an admission
/// is hung on the writer mutex must not queue the upgrade callback
/// behind that mutex. Before lab.25 the callback reloaded
/// synchronously and waited out the admission's busy timeout
/// (~5 s) holding the handshake permit and an async worker;
/// lab.25 deferred it into one fatal 401. Since lab.26 the
/// reload reads the WAL snapshot, so the token authenticates on
/// the first attempt, promptly, with nothing deferred. (The
/// defer path itself is pinned by the in-memory contention
/// unit test in store.rs.)
#[tokio::test]
async fn auth_reload_under_writer_contention_authenticates_from_snapshot() {
    let dir = temp_dir("auth");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (_rec, token_a) = store.create_token(new_token("lab25-alpha")).unwrap();
    let broker: BrokerHandle = start_broker(BrokerConfig {
        tokens: store.list_tokens(false).unwrap(),
        store: Some(store),
        base_domain: "localhost".to_string(),
        max_concurrent_handshakes: 8,
        handshake_timeout: Duration::from_secs(10),
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");
    let addr = broker.ws_addr();
    assert_eq!(upgrade_status(addr, &token_a).await, 101);

    // CLI creates token B against the running broker's store.
    let cli_store = TokenStore::open(&db).unwrap();
    let (_rec, token_b) = cli_store.create_token(new_token("lab25-beta")).unwrap();
    drop(cli_store);

    // External write lock + a Hello from A: admission blocks on
    // the store mutex inside its lease transaction (busy timeout).
    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let hang = tokio::spawn(async move { hello_once(addr, &token_a).await });
    tokio::time::sleep(Duration::from_millis(600)).await;

    // B's upgrade misses in memory and needs the reload. It must
    // authenticate promptly from the committed snapshot, never
    // queue behind the hung admission and never defer.
    let started = Instant::now();
    let status = upgrade_status(addr, &token_b).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "auth reload must not queue behind a hung store; took {elapsed:?} (status {status})"
    );
    assert_eq!(status, 101, "snapshot reload authenticates first try");
    assert_eq!(
        broker.metrics_snapshot().auth_reload_deferred_total,
        0,
        "nothing deferred while the snapshot is readable"
    );

    // Release the lock; B keeps authenticating.
    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);
    let _ = hang.await;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let status = upgrade_status(addr, &token_b).await;
        if status == 101 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "token B never authenticated after the store recovered (last {status})"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Quota lane: metrics/doctor scrapes must not queue behind a
/// hung store. Before lab.25 `refresh_obs`/`doctor_report` read
/// quota from the store synchronously on the caller's task, so a
/// scrape waited out the hung admission's busy timeout; lab.25
/// served the cached usage stale. Since lab.26 the scrape reads
/// committed usage from the WAL snapshot: fresh, not stale,
/// still prompt. (Stale fallback: in-memory unit test, store.rs.)
#[tokio::test]
async fn quota_metrics_doctor_do_not_hang_on_store() {
    let dir = temp_dir("quota");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (_rec, token) = store.create_token(new_token("lab25-quota")).unwrap();
    let broker: BrokerHandle = start_broker(BrokerConfig {
        tokens: store.list_tokens(false).unwrap(),
        store: Some(store),
        base_domain: "localhost".to_string(),
        max_concurrent_handshakes: 8,
        handshake_timeout: Duration::from_secs(10),
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");
    let addr = broker.ws_addr();

    // Let any quota cache go stale so the scrape below really
    // wants a store refresh.
    tokio::time::sleep(Duration::from_millis(1300)).await;

    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let hang = tokio::spawn(async move { hello_once(addr, &token).await });
    tokio::time::sleep(Duration::from_millis(600)).await;

    // Scrape on a blocking thread so a hang is measurable, not a
    // test-runtime stall.
    let broker2 = std::sync::Arc::new(broker);
    let scrape_broker = broker2.clone();
    let started = Instant::now();
    let snap = tokio::task::spawn_blocking(move || scrape_broker.metrics_snapshot())
        .await
        .expect("scrape task");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "metrics scrape must not queue behind a hung store; took {elapsed:?}"
    );
    assert_eq!(snap.handshake_pool_capacity, 8);
    assert_eq!(
        snap.quota_stale_total, 0,
        "snapshot scrape is fresh while the writer is hung"
    );

    let doctor_broker = broker2.clone();
    let started = Instant::now();
    let report = tokio::task::spawn_blocking(move || doctor_broker.doctor_report())
        .await
        .expect("doctor task");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "doctor must not queue behind a hung store; took {elapsed:?}"
    );
    assert!(report.check("quota").is_some(), "quota check present");
    assert!(
        report.check("handshake_pool").is_some(),
        "pool check present"
    );

    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);
    let _ = hang.await;

    // After recovery the scrape is fresh again (no error, pool
    // capacity still exact).
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let snap = broker2.metrics_snapshot();
    assert_eq!(snap.handshake_pool_capacity, 8);

    broker2.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Guessing flood sanity: unknown tokens against a healthy store
/// still get the uniform 401 and do not reload the store per guess
/// (lab.20 single-flight/version gate kept).
#[tokio::test]
async fn guessing_flood_still_uniform_401_without_reload_storm() {
    let dir = temp_dir("guess");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (_rec, token) = store.create_token(new_token("lab25-guess")).unwrap();
    let broker: BrokerHandle = start_broker(BrokerConfig {
        tokens: store.list_tokens(false).unwrap(),
        store: Some(store),
        base_domain: "localhost".to_string(),
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");
    let addr = broker.ws_addr();
    assert_eq!(upgrade_status(addr, &token).await, 101);
    let loads_before = broker.auth_token_reload_loads();
    for _ in 0..5 {
        assert_eq!(upgrade_status(addr, &generate_token()).await, 401);
    }
    let loads_after = broker.auth_token_reload_loads();
    assert!(
        loads_after - loads_before <= 1,
        "guessing must not reload per guess: {loads_before} -> {loads_after}"
    );
    assert_eq!(upgrade_status(addr, &token).await, 101);
    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Gate lane: the blocking-store gate is operator-configurable
/// within a hard cap (lab.25). The running value is visible in
/// metrics + doctor; 0 and over-cap refuse startup fail-closed.
#[tokio::test]
async fn admission_gate_configurable_with_hard_cap() {
    let dir = temp_dir("gate");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (_rec, _token) = store.create_token(new_token("lab25-gate")).unwrap();
    let tokens = store.list_tokens(false).unwrap();

    for bad in [0usize, 129] {
        let result = start_broker(BrokerConfig {
            tokens: tokens.clone(),
            store: Some(store.clone()),
            base_domain: "localhost".to_string(),
            max_concurrent_admissions: bad,
            ..BrokerConfig::default()
        })
        .await;
        assert!(result.is_err(), "gate {bad} must refuse startup");
    }

    let broker: BrokerHandle = start_broker(BrokerConfig {
        tokens,
        store: Some(store),
        base_domain: "localhost".to_string(),
        max_concurrent_admissions: 3,
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");
    let snap = broker.metrics_snapshot();
    assert_eq!(snap.admission_gate_capacity, 3);
    assert_eq!(snap.admission_gate_in_use, 0);
    let report = broker.doctor_report();
    let pool = report.check("handshake_pool").expect("pool doctor check");
    assert!(
        pool.detail.contains("blocking-store gate 0/3"),
        "doctor names the running gate: {}",
        pool.detail
    );
    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
