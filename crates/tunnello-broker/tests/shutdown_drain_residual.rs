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
    create_token_record, load_slug_freeze_file, now_unix_secs, slug_freeze_path_for_store,
    start_broker, utc_period, BrokerConfig, BrokerHandle, Limits, NewToken, TokenRecord,
    TokenStore, TunnelKind,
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

async fn start_gate1(db: &Path, extra: &[TokenRecord]) -> BrokerHandle {
    let store = TokenStore::open(db).unwrap();
    let mut tokens = store.list_tokens(false).unwrap();
    tokens.extend(extra.iter().cloned());
    start_broker(BrokerConfig {
        tokens,
        store: Some(store),
        slug_freeze_file: Some(slug_freeze_path_for_store(db)),
        base_domain: "localhost".to_string(),
        max_concurrent_handshakes: 8,
        max_concurrent_admissions: 1,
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

/// Monthly-capped token: every hello is a quota refusal that
/// emits one `quota_refused` refusal-audit event.
fn capped_token(slug: &str) -> NewToken {
    NewToken {
        slug: Some(slug.to_string()),
        scopes: vec![TunnelKind::Http],
        limits: Limits {
            monthly_bytes: Some(100),
            ..Limits::default()
        },
        max_sessions: Some(1),
        ..NewToken::default()
    }
}

fn audit_rows(db: &Path, event: &str) -> Vec<String> {
    let conn = rusqlite::Connection::open(db).unwrap();
    let mut stmt = conn
        .prepare("SELECT detail FROM audit_log WHERE event = ?1 ORDER BY id")
        .unwrap();
    let rows = stmt
        .query_map([event], |row| row.get::<_, String>(0))
        .unwrap();
    rows.map(|r| r.unwrap()).collect()
}

fn lease_count(db: &Path, slug: &str) -> i64 {
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.query_row(
        "SELECT COUNT(*) FROM ha_slug_leases WHERE slug = ?1",
        [slug],
        |row| row.get(0),
    )
    .unwrap()
}

/// Lab.31 lane F residual, dynamic: flood of quota refusals
/// while an external write lock hangs the audit worker inside
/// its blocking write, then shutdown. Reconciliation at
/// quiescence must be exact against the DB itself:
/// emitted == DB rows + coalesced + dropped. The one entry
/// already inside its blocking write at close may land after
/// shutdown returns, but it must not be counted dropped as
/// well (that double-counts it: rows+coalesced+dropped would
/// exceed emitted by exactly that entry).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flood_refusal_shutdown_db_rows_reconcile_exact() {
    let dir = temp_dir("flood");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (rec, token) = store.create_token(capped_token("lab31-flood")).unwrap();
    store
        .record_usage(&rec.id, &utc_period(now_unix_secs()), 100, 0)
        .unwrap();
    drop(store);

    let broker = start(&db, &[]).await;
    let addr = broker.ws_addr();

    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();

    // Flood: 40 refusals, same coalesce key. The worker takes
    // the first entry and blocks inside its DB write on the
    // external lock; the rest coalesce into one queued entry.
    let emitted: u64 = 40;
    for i in 0..emitted {
        let (outcome, write, read) = hello_once(addr, &token).await.expect("connect flood");
        match outcome {
            HelloOutcome::Error(code) => {
                assert_eq!(code, "quota_exceeded", "flood {i}")
            }
            _ => panic!("flood {i}: capped token must be refused"),
        }
        drop(write);
        drop(read);
    }
    // Let the worker settle inside its blocking write.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let started = Instant::now();
    broker.shutdown().await;
    let elapsed = started.elapsed();
    eprintln!("flood-refusal shutdown elapsed: {elapsed:?}");
    assert!(
        elapsed < Duration::from_secs(5),
        "shutdown must stay inside the 5s phase budget, took {elapsed:?}"
    );
    let snap_at_return = broker.metrics_snapshot();
    let rows_at_return = audit_rows(&db, "quota_refused").len() as u64;
    eprintln!(
        "at shutdown return: rows={rows_at_return} coalesced={} dropped={}",
        snap_at_return.refusal_audit_coalesced_total, snap_at_return.refusal_audit_dropped_total
    );
    // Lab.32 lane F: accounting must already be exact at
    // shutdown return, including the at most one row still
    // pending inside its blocking write. If the process
    // exited here that row would be lost, so it must be
    // inside the dropped term at return; a late landing
    // transfers it to written+coalesced exactly once.
    assert_eq!(
        emitted,
        rows_at_return
            + snap_at_return.refusal_audit_coalesced_total
            + snap_at_return.refusal_audit_dropped_total,
        "emitted must equal DB rows + coalesced + dropped at shutdown return, pending included"
    );

    // Release the lock well inside the audit write busy
    // timeout: the in-flight entry lands now, after shutdown
    // already counted the remainder dropped.
    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);

    // Quiescence: poll until the late row lands (or 3s pass).
    for _ in 0..300 {
        if !audit_rows(&db, "quota_refused").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Settle: no further row may appear (queued entry was
    // counted dropped and must never land).
    tokio::time::sleep(Duration::from_millis(500)).await;
    let rows = audit_rows(&db, "quota_refused");
    let snap = broker.metrics_snapshot();
    eprintln!(
        "quiescence: emitted={emitted} db_rows={} details={rows:?} coalesced={} dropped={}",
        rows.len(),
        snap.refusal_audit_coalesced_total,
        snap.refusal_audit_dropped_total
    );
    assert_eq!(
        emitted,
        rows.len() as u64 + snap.refusal_audit_coalesced_total + snap.refusal_audit_dropped_total,
        "emitted must equal DB rows + coalesced + dropped exactly"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Lab.31 lane F residual, dynamic: an admission whose
/// blocking claim is queued behind a hung audit write (store
/// mutex) when shutdown sweeps. The claim must never land
/// after the sweep: no live lease, no freeze entry for a slug
/// that was never served, quota released, and after restart a
/// different token can claim the slug cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_claim_after_sweep_never_lands() {
    let dir = temp_dir("adm");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (cap_rec, cap_token) = store.create_token(capped_token("lab31-cap")).unwrap();
    store
        .record_usage(&cap_rec.id, &utc_period(now_unix_secs()), 100, 0)
        .unwrap();
    let (adm_rec, adm_token) = store.create_token(new_token("lab31-adm")).unwrap();
    let (other_rec, other) =
        create_token_record(Some("lab31-adm".to_string()), vec![TunnelKind::Http]).unwrap();
    drop(store);

    let broker = start(&db, std::slice::from_ref(&other_rec)).await;
    let addr = broker.ws_addr();

    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();

    // One refusal: the audit worker blocks inside its write,
    // holding the store connection mutex.
    let (outcome, write, read) = hello_once(addr, &cap_token).await.expect("connect cap");
    assert!(matches!(outcome, HelloOutcome::Error(ref c) if c == "quota_exceeded"));
    drop(write);
    drop(read);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Admission for lab31-adm queues behind the hung store.
    let adm_hello = tokio::spawn(async move { hello_once(addr, &adm_token).await });
    tokio::time::sleep(Duration::from_millis(300)).await;

    let started = Instant::now();
    broker.shutdown().await;
    let elapsed = started.elapsed();
    eprintln!("admission-after-sweep shutdown elapsed: {elapsed:?}");
    assert!(
        elapsed < Duration::from_secs(5),
        "shutdown must stay inside the 5s phase budget, took {elapsed:?}"
    );
    // The handshaking client was refused fail-closed.
    let (outcome, write, read) = timeout(Duration::from_secs(10), adm_hello)
        .await
        .expect("adm hello resolves")
        .expect("adm hello task")
        .expect("connect adm");
    match outcome {
        HelloOutcome::Error(code) => {
            assert_eq!(code, "internal", "shutdown refusal is transient/internal")
        }
        _ => panic!("admission during shutdown must not ack"),
    }
    drop(write);
    drop(read);

    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);

    // Poll for a late lease landing after the sweep.
    let mut max_leases = 0i64;
    for _ in 0..200 {
        max_leases = max_leases.max(lease_count(&db, "lab31-adm"));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    eprintln!("max late leases observed after sweep: {max_leases}");
    assert_eq!(
        max_leases, 0,
        "no slug lease may land after the shutdown sweep"
    );
    let frozen = load_slug_freeze_file(&slug_freeze_path_for_store(&db)).unwrap();
    assert!(
        frozen.iter().all(|f| f.slug != "lab31-adm"),
        "a slug never served must not be frozen by a late claim: {frozen:?}"
    );
    if let Some(quota) = broker.quota_snapshot(&adm_rec.id) {
        assert_eq!(quota.active_sessions, 0, "quota slot released");
    }

    // Restart: a different token claims the never-served slug
    // cleanly (no ghost claim, no freeze, no lease residue).
    let broker = start(&db, std::slice::from_ref(&other_rec)).await;
    let addr = broker.ws_addr();
    let (outcome, write, read) = hello_once(addr, &other).await.expect("connect other");
    match outcome {
        HelloOutcome::Ack(ack) => assert_eq!(ack.slug, "lab31-adm"),
        HelloOutcome::Error(code) => {
            panic!("other token must claim never-served slug after restart, got {code}")
        }
        HelloOutcome::Closed => panic!("other connection closed"),
    }
    broker.shutdown().await;
    drop(write);
    drop(read);
    let _ = std::fs::remove_dir_all(&dir);
}

fn lease_count_all(db: &Path) -> i64 {
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.query_row("SELECT COUNT(*) FROM ha_slug_leases", [], |row| row.get(0))
        .unwrap()
}

/// Lab.34 lane F residual, dynamic: an admission that already
/// claimed its slug locally BEFORE the shutdown sweep, but whose
/// store lease can only land AFTER the sweep. Deterministic
/// fixture: a random-slug token skips the pre-claim store freeze
/// check, claims locally, then blocks in the post-claim freeze
/// check behind the refusal-audit worker holding the store
/// mutex on an external write lock. The sweep freezes the live
/// claim (proven by the freeze file gaining a second slug);
/// once the lock releases, no lease may land after the sweep:
/// the client was already refused, so a late lease would be a
/// ghost row only the reaper/TTL removes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_claimed_before_sweep_lease_never_lands_after() {
    let dir = temp_dir("adm34");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (cap_rec, cap_token) = store.create_token(capped_token("lab34-cap")).unwrap();
    store
        .record_usage(&cap_rec.id, &utc_period(now_unix_secs()), 100, 0)
        .unwrap();
    let (adm_rec, adm_token) = store
        .create_token(NewToken {
            slug: None,
            scopes: vec![TunnelKind::Http],
            max_sessions: Some(1),
            ..NewToken::default()
        })
        .unwrap();
    drop(store);

    let broker = start(&db, &[]).await;
    let addr = broker.ws_addr();

    // Warm admission: loads the quota month so the measured
    // admission reaches the local claim without touching the
    // store first, and proves the token admits cleanly.
    let (outcome, write, read) = hello_once(addr, &adm_token).await.expect("connect warm");
    let warm_slug = match outcome {
        HelloOutcome::Ack(ack) => ack.slug,
        _ => panic!("warm admission must ack"),
    };
    drop(write);
    drop(read);
    for _ in 0..300 {
        let active = broker
            .quota_snapshot(&adm_rec.id)
            .map(|q| q.active_sessions)
            .unwrap_or(0);
        if active == 0 && lease_count_all(&db) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(lease_count_all(&db), 0, "warm lease released");

    // Deterministic landing recorder: a lease that lands after
    // the sweep and is rolled back milliseconds later would
    // slip a polling window, so the test DB itself records
    // every lease insert from here on.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE lease_landings (slug TEXT); \
             CREATE TRIGGER record_lease_landing AFTER INSERT ON ha_slug_leases \
             BEGIN INSERT INTO lease_landings VALUES (NEW.slug); END;",
        )
        .unwrap();
    }

    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();

    // One refusal: the audit worker blocks inside its write,
    // holding the store connection mutex.
    let (outcome, write, read) = hello_once(addr, &cap_token).await.expect("connect cap");
    assert!(matches!(outcome, HelloOutcome::Error(ref c) if c == "quota_exceeded"));
    drop(write);
    drop(read);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Measured admission: quota (already loaded) + local random
    // claim land, then the post-claim store freeze check queues
    // behind the hung audit write. Lease has not landed.
    let adm_hello = tokio::spawn(async move { hello_once(addr, &adm_token).await });
    for _ in 0..300 {
        let active = broker
            .quota_snapshot(&adm_rec.id)
            .map(|q| q.active_sessions)
            .unwrap_or(0);
        if active == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        broker.quota_snapshot(&adm_rec.id).unwrap().active_sessions,
        1,
        "measured admission acquired its quota slot"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(lease_count_all(&db), 0, "lease not landed before sweep");

    let started = Instant::now();
    broker.shutdown().await;
    let elapsed = started.elapsed();
    eprintln!("claimed-before-sweep shutdown elapsed: {elapsed:?}");
    assert!(
        elapsed < Duration::from_secs(5),
        "shutdown must stay inside the 5s phase budget, took {elapsed:?}"
    );
    let (outcome, write, read) = timeout(Duration::from_secs(10), adm_hello)
        .await
        .expect("adm hello resolves")
        .expect("adm hello task")
        .expect("connect adm");
    match outcome {
        HelloOutcome::Error(code) => assert_eq!(code, "internal"),
        _ => panic!("admission during shutdown must not ack"),
    }
    drop(write);
    drop(read);

    // The sweep saw the live local claim: freeze file holds the
    // warm slug plus exactly one swept slug.
    let frozen = load_slug_freeze_file(&slug_freeze_path_for_store(&db)).unwrap();
    let swept: Vec<&str> = frozen
        .iter()
        .map(|f| f.slug.as_str())
        .filter(|s| *s != warm_slug)
        .collect();
    eprintln!("freeze entries at shutdown return: {frozen:?}");
    assert_eq!(
        swept.len(),
        1,
        "sweep must freeze the claim landed before it: {frozen:?}"
    );
    let swept_slug = swept[0].to_string();

    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);

    // Wait for the late admission to resolve completely (quota
    // slot released is the last rollback step), bounded.
    let resolve_started = Instant::now();
    for _ in 0..1000 {
        let active = broker
            .quota_snapshot(&adm_rec.id)
            .map(|q| q.active_sessions)
            .unwrap_or(0);
        if active == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let landings: i64 = {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.query_row("SELECT COUNT(*) FROM lease_landings", [], |row| row.get(0))
            .unwrap()
    };
    eprintln!(
        "late admission resolved in {:?}; lease landings after sweep: {landings}",
        resolve_started.elapsed()
    );
    assert_eq!(
        landings, 0,
        "no slug lease may land after the shutdown sweep froze the claim"
    );
    assert_eq!(lease_count_all(&db), 0, "no lease residue at quiescence");
    if let Some(quota) = broker.quota_snapshot(&adm_rec.id) {
        assert_eq!(quota.active_sessions, 0, "quota slot released");
    }
    let frozen = load_slug_freeze_file(&slug_freeze_path_for_store(&db)).unwrap();
    assert!(
        frozen.iter().any(|f| f.slug == swept_slug),
        "swept slug stays frozen after late admission resolves: {frozen:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Lab.35 lane F residual, dynamic: a session cleanup queued
/// behind the single admission-gate permit (held by the
/// refusal-audit worker inside a hung store write) is cut at
/// the conn-drain deadline. The cleanup future is aborted
/// while awaiting the gate, so its blocking half (lease
/// release, quota flush, `session_close` audit) must not be
/// lost forever: when the store recovers inside the shutdown
/// rescue window, shutdown itself lands it exactly once
/// before returning. Baseline: lease row remains, no
/// `session_close`, quota slot stays active at return and at
/// quiescence (only lease TTL bounds the residue).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cleanup_cut_behind_gate_lands_exactly_once_on_store_recovery() {
    let dir = temp_dir("cleanup35");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (owner_rec, owner) = store.create_token(new_token("lab35-cleanup")).unwrap();
    let (cap_rec, cap_token) = store.create_token(capped_token("lab35-cap")).unwrap();
    store
        .record_usage(&cap_rec.id, &utc_period(now_unix_secs()), 100, 0)
        .unwrap();
    drop(store);

    let broker = std::sync::Arc::new(start_gate1(&db, &[]).await);
    let addr = broker.ws_addr();
    let (outcome, write, read) = hello_once(addr, &owner).await.expect("connect owner");
    assert!(matches!(outcome, HelloOutcome::Ack(_)), "owner acks");
    // Let session_open land before locking the store.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(audit_session_events(&db), vec!["session_open".to_string()]);
    assert_eq!(lease_count(&db, "lab35-cleanup"), 1, "lease landed");

    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();

    // One refusal: the audit worker takes the only gate permit
    // and blocks inside its DB write on the external lock.
    let (outcome, cwrite, cread) = hello_once(addr, &cap_token).await.expect("connect cap");
    assert!(matches!(outcome, HelloOutcome::Error(ref c) if c == "quota_exceeded"));
    drop(cwrite);
    drop(cread);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Shutdown: owner cleanup queues behind the gate permit,
    // conn task is cut at the 3s grace deadline.
    let started = Instant::now();
    let shutdown_broker = broker.clone();
    let shutdown = tokio::spawn(async move { shutdown_broker.shutdown().await });
    let mut cut_seen = false;
    for _ in 0..1000 {
        if broker.metrics_snapshot().shutdown_drain_cut_total >= 1 {
            cut_seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(cut_seen, "conn task must be cut at the drain deadline");
    // Let the abort actually drop the cleanup future, then let
    // the store recover inside the rescue window.
    tokio::time::sleep(Duration::from_millis(100)).await;
    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);
    timeout(Duration::from_secs(10), shutdown)
        .await
        .expect("shutdown resolves")
        .expect("shutdown task");
    let elapsed = started.elapsed();
    eprintln!("cleanup-cut shutdown elapsed: {elapsed:?}");
    assert!(
        elapsed < Duration::from_secs(6),
        "shutdown must stay inside phase budget + bounded rescue/persist, took {elapsed:?}"
    );
    drop(write);
    drop(read);

    let leases = lease_count(&db, "lab35-cleanup");
    let events = audit_session_events(&db);
    let active = broker
        .quota_snapshot(&owner_rec.id)
        .map(|q| q.active_sessions)
        .unwrap_or(0);
    eprintln!("at shutdown return: leases={leases} events={events:?} quota_active={active}");
    assert_eq!(
        leases, 0,
        "cut cleanup lease release must land before shutdown return"
    );
    assert_eq!(
        events,
        vec!["session_open".to_string(), "session_close".to_string()],
        "cut cleanup session_close must land exactly once before shutdown return"
    );
    assert_eq!(active, 0, "cut cleanup quota slot must be released");
    let frozen = load_slug_freeze_file(&slug_freeze_path_for_store(&db)).unwrap();
    assert!(
        frozen.iter().any(|f| f.slug == "lab35-cleanup"),
        "slug stays frozen: {frozen:?}"
    );
    // Exactly once at quiescence: no duplicate close lands late.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        audit_session_events(&db),
        vec!["session_open".to_string(), "session_close".to_string()],
        "no duplicate session_close at quiescence"
    );
    assert_eq!(lease_count(&db, "lab35-cleanup"), 0, "no lease residue");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Gate = 1 permit with a long handshake deadline (lab.36
/// lane F): the measured admission queues behind a hung
/// audit write and then busy-waits inside its freeze-persist
/// merge, which together can exceed the default 10s
/// handshake deadline under load and refuse the owner
/// before the fixture even starts.
async fn start_gate1_long_handshake(db: &Path, extra: &[TokenRecord]) -> BrokerHandle {
    let store = TokenStore::open(db).unwrap();
    let mut tokens = store.list_tokens(false).unwrap();
    tokens.extend(extra.iter().cloned());
    start_broker(BrokerConfig {
        tokens,
        store: Some(store),
        slug_freeze_file: Some(slug_freeze_path_for_store(db)),
        base_domain: "localhost".to_string(),
        max_concurrent_handshakes: 8,
        max_concurrent_admissions: 1,
        handshake_timeout: Duration::from_secs(30),
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts")
}

/// Lab.36 lane F residual, dynamic: a session cleanup cut
/// while still waiting for the `session_open` audit ordering
/// signal (lab.28) — the open audit itself is queued behind
/// the single admission-gate permit / blocked in its store
/// write, so cleanup never reaches the lab.35 ready point
/// and shutdown rescue skips it. Lease release, quota flush
/// and `session_close` must not be lost forever: when the
/// store recovers inside the shutdown rescue window, the
/// open row lands first and rescue then lands the blocking
/// half exactly once (open < close) — before shutdown
/// returns when the fsync chain fits the 500ms rescue
/// deadline, otherwise detached just after return while the
/// process stays alive (lab.35 semantics; immediate exit
/// still loses it, counted/logged). Baseline: lease row
/// remains, events=[session_open] only, quota slot stays
/// active at return and at quiescence — nothing ever lands
/// the blocking half.
///
/// Deterministic fixture (gate = 1 permit): a quota refusal
/// audit worker holds the gate inside a hung store write and
/// the owner admission queues FIFO behind it. Releasing the
/// external lock lets the owner lease land; a relocker
/// thread polling the lease row re-locks the store before
/// the owner's `session_open` audit can write (the admission
/// freeze-persist merge busy-waits on the re-lock first,
/// holding the gate, then the open audit queues behind the
/// gate and blocks in its insert) — `session_open` has not
/// landed when cleanup starts waiting on it, which the test
/// asserts as a precondition before shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cleanup_cut_before_open_lands_exactly_once_on_store_recovery() {
    let dir = temp_dir("cleanup36");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (owner_rec, owner) = store.create_token(new_token("lab36-cleanup")).unwrap();
    let (cap_rec, cap_token) = store.create_token(capped_token("lab36-cap")).unwrap();
    store
        .record_usage(&cap_rec.id, &utc_period(now_unix_secs()), 100, 0)
        .unwrap();
    drop(store);

    let t0 = Instant::now();
    let broker = std::sync::Arc::new(start_gate1_long_handshake(&db, &[]).await);
    let addr = broker.ws_addr();

    // Warm refusal: loads the capped token's quota month so
    // later refusals resolve in memory while the store is
    // locked, and proves the refusal path end to end.
    let (outcome, write, read) = hello_once(addr, &cap_token)
        .await
        .expect("connect warm cap");
    assert!(matches!(outcome, HelloOutcome::Error(ref c) if c == "quota_exceeded"));
    drop(write);
    drop(read);
    tokio::time::sleep(Duration::from_millis(300)).await;

    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();

    // Refusal #1: the audit worker takes the only gate permit
    // and blocks inside its DB write on the external lock.
    let (outcome, write, read) = hello_once(addr, &cap_token).await.expect("connect cap1");
    assert!(matches!(outcome, HelloOutcome::Error(ref c) if c == "quota_exceeded"));
    drop(write);
    drop(read);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Owner admission queues FIFO behind the gate.
    let owner_hello = tokio::spawn(async move { hello_once(addr, &owner).await });
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Relocker: the moment the owner lease row is visible,
    // re-lock the store so `session_open` cannot write.
    // Holds the lock until the test signals store recovery
    // inside the rescue window.
    let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let relock_db = db.clone();
    let relocker = std::thread::spawn(move || {
        let conn = rusqlite::Connection::open(&relock_db).unwrap();
        conn.busy_timeout(Duration::from_secs(5)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let leases: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM ha_slug_leases WHERE slug = 'lab36-cleanup'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            if leases == 1 {
                break;
            }
            assert!(Instant::now() < deadline, "owner lease must land");
            std::thread::sleep(Duration::from_micros(200));
        }
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        let _ = locked_tx.send(());
        let _ = release_rx.recv_timeout(Duration::from_secs(15));
        conn.execute_batch("ROLLBACK").unwrap();
    });

    // Store recovers briefly: refusal #1 lands, owner
    // admission lands its lease, relocker re-locks.
    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);
    locked_rx
        .recv_timeout(Duration::from_secs(20))
        .expect("relocker re-locks after lease lands");
    eprintln!("phase relocked at {:?}", t0.elapsed());

    let (outcome, write, read) = timeout(Duration::from_secs(10), owner_hello)
        .await
        .expect("owner hello resolves")
        .expect("owner hello task")
        .expect("connect owner");
    assert!(matches!(outcome, HelloOutcome::Ack(_)), "owner acks");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Precondition: session live, lease landed, but
    // `session_open` has NOT landed (queued behind the gate
    // or blocked in its write), so cleanup will wait on the
    // ordering signal and never reach the lab.35 ready point.
    eprintln!("phase ack resolved at {:?}", t0.elapsed());
    assert_eq!(lease_count(&db, "lab36-cleanup"), 1, "lease landed");
    assert_eq!(
        audit_session_events(&db),
        Vec::<String>::new(),
        "session_open must not have landed before shutdown"
    );
    assert_eq!(
        broker
            .quota_snapshot(&owner_rec.id)
            .unwrap()
            .active_sessions,
        1,
        "owner quota slot active"
    );

    // Shutdown: owner cleanup registers pending, then waits
    // on the open ordering signal; conn task is cut at the
    // 3s grace deadline before cleanup becomes ready.
    let started = Instant::now();
    let shutdown_broker = broker.clone();
    let shutdown = tokio::spawn(async move { shutdown_broker.shutdown().await });
    let mut cut_seen = false;
    for _ in 0..5000 {
        if broker.metrics_snapshot().shutdown_drain_cut_total >= 1 {
            cut_seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(cut_seen, "conn task must be cut at the drain deadline");
    eprintln!("phase cut seen at {:?}", t0.elapsed());
    // The abort is already issued; let the store recover
    // inside the rescue window: `session_open` lands and
    // rescue must then land the blocking half. (No settle
    // sleep: the exactly-once claim arbitrates against a
    // cleanup future whose drop is still in flight, and the
    // open insert chain cannot settle before the abort is
    // delivered to the waiting cleanup.)
    let _ = release_tx.send(());
    timeout(Duration::from_secs(10), shutdown)
        .await
        .expect("shutdown resolves")
        .expect("shutdown task");
    relocker.join().expect("relocker thread");
    let elapsed = started.elapsed();
    eprintln!("cleanup-cut-before-open shutdown elapsed: {elapsed:?}");
    assert!(
        elapsed < Duration::from_secs(6),
        "shutdown must stay inside phase budget + bounded rescue/persist, took {elapsed:?}"
    );
    drop(write);
    drop(read);

    let leases = lease_count(&db, "lab36-cleanup");
    let events = audit_session_events(&db);
    let active = broker
        .quota_snapshot(&owner_rec.id)
        .map(|q| q.active_sessions)
        .unwrap_or(0);
    eprintln!("at shutdown return: leases={leases} events={events:?} quota_active={active}");
    // The rescue deadline bounds how long shutdown waits, not
    // whether the blocking half lands: an fsync chain slower
    // than 500ms lands detached just after return. Poll to
    // quiescence (bounded) — baseline never lands at all.
    let mut landed = false;
    for _ in 0..300 {
        let leases = lease_count(&db, "lab36-cleanup");
        let events = audit_session_events(&db);
        let active = broker
            .quota_snapshot(&owner_rec.id)
            .map(|q| q.active_sessions)
            .unwrap_or(0);
        if leases == 0
            && events == vec!["session_open".to_string(), "session_close".to_string()]
            && active == 0
        {
            landed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        landed,
        "cut cleanup blocking half must land exactly once on store recovery          (leases={} events={:?} quota_active={})",
        lease_count(&db, "lab36-cleanup"),
        audit_session_events(&db),
        broker
            .quota_snapshot(&owner_rec.id)
            .map(|q| q.active_sessions)
            .unwrap_or(0)
    );
    let frozen = load_slug_freeze_file(&slug_freeze_path_for_store(&db)).unwrap();
    assert!(
        frozen.iter().any(|f| f.slug == "lab36-cleanup"),
        "slug stays frozen: {frozen:?}"
    );
    // Exactly once at quiescence: no duplicate close lands late.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        audit_session_events(&db),
        vec!["session_open".to_string(), "session_close".to_string()],
        "no duplicate session_close at quiescence"
    );
    assert_eq!(lease_count(&db, "lab36-cleanup"), 0, "no lease residue");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Lab.37 lane F residual, dynamic: a session whose cleanup
/// never started — the connection task is cut while the
/// session is still in the map (here deterministically via
/// the force/second-signal path on a current-thread runtime:
/// shutdown aborts the conn task before it is polled again,
/// so `cleanup_session` never runs and nothing registers in
/// `pending_cleanups`). The sweep must hand the session to
/// the same rescue phase as a cut cleanup: lease release,
/// quota flush and `session_close` land exactly once, after
/// `session_open`, inside the existing rescue deadline
/// semantics (force = detached, lands while the process
/// stays alive; immediate exit still loses it, counted/
/// logged). Baseline: sweep only freezes the slug — lease
/// row remains (TTL-bound), quota slot stays active and
/// `session_close` never lands, at return and quiescence.
#[tokio::test(flavor = "current_thread")]
async fn cleanup_never_started_lands_exactly_once_via_sweep_rescue() {
    let dir = temp_dir("cleanup37");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (owner_rec, owner) = store.create_token(new_token("lab37-cleanup")).unwrap();
    drop(store);

    let broker = start(&db, &[]).await;
    let addr = broker.ws_addr();
    let (outcome, write, read) = hello_once(addr, &owner).await.expect("connect owner");
    assert!(matches!(outcome, HelloOutcome::Ack(_)), "owner acks");

    // Precondition: session live in the map, lease landed,
    // `session_open` landed, quota slot active — cleanup has
    // not started and, once force-cut, never will.
    let mut ready = false;
    for _ in 0..300 {
        if lease_count(&db, "lab37-cleanup") == 1
            && audit_session_events(&db) == vec!["session_open".to_string()]
            && broker.session_count() == 1
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(ready, "session live with lease+open landed before shutdown");
    assert_eq!(
        broker
            .quota_snapshot(&owner_rec.id)
            .unwrap()
            .active_sessions,
        1,
        "owner quota slot active"
    );

    // Force (second signal) then shutdown, awaited inline on
    // the current-thread runtime: from request_close to the
    // conn-task abort shutdown never yields, so the conn
    // task cannot start cleanup before the cut — the session
    // is still in the map at the sweep, deterministically.
    broker.force_shutdown();
    let started = Instant::now();
    timeout(Duration::from_secs(10), broker.shutdown())
        .await
        .expect("shutdown resolves");
    let elapsed = started.elapsed();
    eprintln!("cleanup-never-started shutdown elapsed: {elapsed:?}");
    assert!(
        broker.metrics_snapshot().shutdown_drain_cut_total >= 1,
        "conn task must be cut, not drained"
    );
    drop(write);
    drop(read);

    let leases = lease_count(&db, "lab37-cleanup");
    let events = audit_session_events(&db);
    let active = broker
        .quota_snapshot(&owner_rec.id)
        .map(|q| q.active_sessions)
        .unwrap_or(0);
    eprintln!("at shutdown return: leases={leases} events={events:?} quota_active={active}");
    // Force rescue is detached (deadline zero): poll to
    // quiescence — baseline never lands at all.
    let mut landed = false;
    for _ in 0..300 {
        let leases = lease_count(&db, "lab37-cleanup");
        let events = audit_session_events(&db);
        let active = broker
            .quota_snapshot(&owner_rec.id)
            .map(|q| q.active_sessions)
            .unwrap_or(0);
        if leases == 0
            && events == vec!["session_open".to_string(), "session_close".to_string()]
            && active == 0
        {
            landed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        landed,
        "never-started cleanup must land exactly once via sweep rescue \
         (leases={} events={:?} quota_active={})",
        lease_count(&db, "lab37-cleanup"),
        audit_session_events(&db),
        broker
            .quota_snapshot(&owner_rec.id)
            .map(|q| q.active_sessions)
            .unwrap_or(0)
    );
    let frozen = load_slug_freeze_file(&slug_freeze_path_for_store(&db)).unwrap();
    assert!(
        frozen.iter().any(|f| f.slug == "lab37-cleanup"),
        "slug stays frozen: {frozen:?}"
    );
    // Exactly once at quiescence: no duplicate close lands late.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        audit_session_events(&db),
        vec!["session_open".to_string(), "session_close".to_string()],
        "no duplicate session_close at quiescence"
    );
    assert_eq!(lease_count(&db, "lab37-cleanup"), 0, "no lease residue");
    let _ = std::fs::remove_dir_all(&dir);
}
