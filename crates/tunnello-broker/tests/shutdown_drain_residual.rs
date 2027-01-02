//! Lab.30 lane F residual: F-R7 restart x20 after drain, F-R8
//! store recovers mid-drain, and the cut-task persist cleanup
//! residual (store hung for the whole drain). Real broker on
//! loopback, DEMO tokens in temp stores, external SQLite write
//! lock (`BEGIN IMMEDIATE`) as the store hang. No mocks.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio::time::timeout;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::http::Request;
use tokio_tungstenite::tungstenite::Message;

use tunnello_broker::{
    create_token_record, load_slug_freeze_file, slug_freeze_path_for_store, start_broker,
    BrokerConfig, BrokerHandle, NewToken, TokenRecord, TokenStore, TunnelKind,
};
use tunnello_proto::{ErrorPayload, Frame, Hello, HelloAck, Opcode, Token, TunnelRequest};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-lab30f-{name}-{}-{}",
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

enum HelloOutcome {
    Ack(HelloAck),
    Error(String),
    Closed,
}

type WsWrite = futures_util::stream::SplitSink<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    Message,
>;
type WsRead = futures_util::stream::SplitStream<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
>;

async fn hello_once(
    addr: SocketAddr,
    token: &Token,
) -> Result<(HelloOutcome, WsWrite, WsRead), u16> {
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
        client_name: "lab30f-test/0.1.0".into(),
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
    Ok((outcome, write, read))
}

fn new_token(slug: &str) -> NewToken {
    NewToken {
        slug: Some(slug.to_string()),
        scopes: vec![TunnelKind::Http],
        max_sessions: Some(1),
        ..NewToken::default()
    }
}

async fn start(db: &Path, extra: &[TokenRecord]) -> BrokerHandle {
    let store = TokenStore::open(db).unwrap();
    let mut tokens = store.list_tokens(false).unwrap();
    tokens.extend(extra.iter().cloned());
    start_broker(BrokerConfig {
        tokens,
        store: Some(store),
        slug_freeze_file: Some(slug_freeze_path_for_store(db)),
        base_domain: "localhost".to_string(),
        max_concurrent_handshakes: 8,
        handshake_timeout: Duration::from_secs(10),
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts")
}

/// (session_open, session_close) audit events in row order.
fn audit_session_events(db: &Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(db).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT event FROM audit_log WHERE event IN ('session_open','session_close') \
             ORDER BY id",
        )
        .unwrap();
    let rows = stmt.query_map([], |row| row.get::<_, String>(0)).unwrap();
    rows.map(|r| r.unwrap()).collect()
}

/// F-R7: 20 drain+restart cycles on the same DB. Every cycle the
/// owner session is live when shutdown drains; after restart the
/// other token stays frozen out, the owner reclaims, quota shows
/// exactly one active session, and audit open/close alternate
/// exactly (no leak, no double count, no inversion).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fr7_restart_x20_drain_no_leak_exact_audit_quota() {
    let dir = temp_dir("fr7");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (owner_rec, owner) = store.create_token(new_token("lab30-fr7")).unwrap();
    let (other_rec, other) =
        create_token_record(Some("lab30-fr7".to_string()), vec![TunnelKind::Http]).unwrap();
    drop(store);

    for cycle in 0..20usize {
        let broker = start(&db, std::slice::from_ref(&other_rec)).await;
        let addr = broker.ws_addr();
        if cycle > 0 {
            let (outcome, write, read) = hello_once(addr, &other).await.expect("connect other");
            match outcome {
                HelloOutcome::Error(code) => assert_eq!(code, "slug_unavailable", "cycle {cycle}"),
                _ => panic!("cycle {cycle}: other token must stay frozen out after restart"),
            }
            drop(write);
            drop(read);
        }
        let (outcome, write, read) = hello_once(addr, &owner).await.expect("connect owner");
        match outcome {
            HelloOutcome::Ack(ack) => assert_eq!(ack.slug, "lab30-fr7", "cycle {cycle}"),
            HelloOutcome::Error(code) => panic!("cycle {cycle}: owner refused: {code}"),
            HelloOutcome::Closed => panic!("cycle {cycle}: owner connection closed"),
        }
        assert_eq!(broker.stats().sessions, 1, "cycle {cycle}");
        let quota = broker
            .quota_snapshot(&owner_rec.id)
            .expect("owner quota runtime");
        assert_eq!(quota.active_sessions, 1, "cycle {cycle} quota exact");
        // Drain with the client still connected.
        let started = Instant::now();
        broker.shutdown().await;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "cycle {cycle}: healthy drain must finish inside 5s, took {:?}",
            started.elapsed()
        );
        drop(write);
        drop(read);
        let frozen = load_slug_freeze_file(&slug_freeze_path_for_store(&db)).unwrap();
        assert_eq!(frozen.len(), 1, "cycle {cycle}: exactly one freeze entry");
        assert_eq!(frozen[0].slug, "lab30-fr7");
        let events = audit_session_events(&db);
        assert_eq!(events.len(), 2 * (cycle + 1), "cycle {cycle} audit count");
        for (i, event) in events.iter().enumerate() {
            let expected = if i % 2 == 0 {
                "session_open"
            } else {
                "session_close"
            };
            assert_eq!(event, expected, "cycle {cycle} audit order at {i}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// F-R8: external write lock held, SIGTERM-equivalent shutdown
/// starts, lock released mid-drain. Cleanup must land exactly
/// once: one session_close, drain ends before the phase budget
/// expires, restart keeps the other token frozen out and the
/// owner reclaims with quota exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fr8_store_recovers_mid_drain_cleanup_exactly_once() {
    let dir = temp_dir("fr8");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (owner_rec, owner) = store.create_token(new_token("lab30-fr8")).unwrap();
    let (other_rec, other) =
        create_token_record(Some("lab30-fr8".to_string()), vec![TunnelKind::Http]).unwrap();
    drop(store);

    let broker = start(&db, std::slice::from_ref(&other_rec)).await;
    let addr = broker.ws_addr();
    let (outcome, write, read) = hello_once(addr, &owner).await.expect("connect owner");
    assert!(matches!(outcome, HelloOutcome::Ack(_)), "owner acks");

    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();

    let started = Instant::now();
    let shutdown = tokio::spawn(async move { broker.shutdown().await });
    // Release mid-drain: after the listener phase, inside the
    // conn/relay grace.
    tokio::time::sleep(Duration::from_millis(400)).await;
    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);
    timeout(Duration::from_secs(10), shutdown)
        .await
        .expect("shutdown resolves")
        .expect("shutdown task");
    let elapsed = started.elapsed();
    eprintln!("F-R8 drain elapsed: {elapsed:?}");
    assert!(
        elapsed < Duration::from_secs(5),
        "store recovering mid-drain must end drain inside 5s, took {elapsed:?}"
    );
    drop(write);
    drop(read);

    let events = audit_session_events(&db);
    assert_eq!(
        events,
        vec!["session_open".to_string(), "session_close".to_string()],
        "exactly one open then one close, no duplicate close"
    );

    let broker = start(&db, std::slice::from_ref(&other_rec)).await;
    let addr = broker.ws_addr();
    let (outcome, write, read) = hello_once(addr, &other).await.expect("connect other");
    match outcome {
        HelloOutcome::Error(code) => assert_eq!(code, "slug_unavailable"),
        _ => panic!("other token must stay frozen out after F-R8 restart"),
    }
    drop(write);
    drop(read);
    let (outcome, write, read) = hello_once(addr, &owner).await.expect("connect owner");
    assert!(matches!(outcome, HelloOutcome::Ack(_)), "owner reclaims");
    let quota = broker
        .quota_snapshot(&owner_rec.id)
        .expect("owner quota runtime");
    assert_eq!(quota.active_sessions, 1, "quota exact after F-R8 restart");
    broker.shutdown().await;
    drop(write);
    drop(read);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Cut-task persist cleanup residual + dynamic store-hang drain:
/// the write lock is held for the WHOLE drain, so the conn task
/// is cut at the grace deadline. Shutdown must still return
/// inside the phase budget (listener 1s + conn 3s + audit 0.5s
/// + bounded final persist), the freeze must be persisted to
/// the freeze file by shutdown itself (not by the cut cleanup),
/// and a restart must keep the other token frozen out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn store_hang_whole_drain_cut_task_freeze_still_persisted() {
    let dir = temp_dir("hang");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (_owner_rec, owner) = store.create_token(new_token("lab30-hang")).unwrap();
    let (other_rec, other) =
        create_token_record(Some("lab30-hang".to_string()), vec![TunnelKind::Http]).unwrap();
    drop(store);

    let broker = start(&db, std::slice::from_ref(&other_rec)).await;
    let addr = broker.ws_addr();
    let (outcome, write, read) = hello_once(addr, &owner).await.expect("connect owner");
    assert!(matches!(outcome, HelloOutcome::Ack(_)), "owner acks");
    // Let the session_open audit land before locking.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();

    let started = Instant::now();
    let shutdown = tokio::spawn(async move { broker.shutdown().await });
    let joined = timeout(Duration::from_secs(20), shutdown).await;
    let elapsed = started.elapsed();
    // Release before asserting so a failure cannot wedge cleanup.
    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);
    joined
        .expect("shutdown must resolve under a hung store")
        .expect("shutdown task");
    eprintln!("store-hang whole-drain elapsed: {elapsed:?}");
    assert!(
        elapsed < Duration::from_secs(6),
        "hung-store drain must return inside phase budget + bounded persist, took {elapsed:?}"
    );
    drop(write);
    drop(read);

    let frozen = load_slug_freeze_file(&slug_freeze_path_for_store(&db)).unwrap();
    assert_eq!(
        frozen.len(),
        1,
        "cut cleanup must not lose the freeze persist: {frozen:?}"
    );
    assert_eq!(frozen[0].slug, "lab30-hang");

    // Give detached blocking cleanup a moment to settle, then
    // restart: other token frozen out, no session/slug leak.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let broker = start(&db, std::slice::from_ref(&other_rec)).await;
    let addr = broker.ws_addr();
    let (outcome, write, read) = hello_once(addr, &other).await.expect("connect other");
    match outcome {
        HelloOutcome::Error(code) => assert_eq!(code, "slug_unavailable"),
        _ => panic!("other token must stay frozen out after hung-store drain restart"),
    }
    drop(write);
    drop(read);
    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
