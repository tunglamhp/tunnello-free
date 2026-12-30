//! Lab.26 lane A: the two lab.25 residuals that hurt most —
//! (1) a token created while the store is contended got one
//! fatal 401, and (2) a quota scrape served stale counts that
//! hid a newly exhausted account until the background refresh.
//!
//! Root cause of both: every store read serialised through the
//! one writer connection mutex, so a hung admission/cleanup
//! (external writer lock vs the 5 s busy timeout) made even
//! pure reads queue or defer. The store file is WAL, so a
//! dedicated read-only snapshot connection can read the last
//! committed state without touching that mutex. These tests
//! pin the stronger contract: auth reload and quota scrape
//! read the committed snapshot promptly under writer
//! contention — no deferred 401, no stale quota — while still
//! failing closed (uniform 401 / stale-counted) when even the
//! snapshot cannot be read (pinned at store level: in-memory
//! stores and snapshot contention still return `None`).
//!
//! Real broker on loopback, DEMO tokens in temp stores only.
//! The store hang is a real external SQLite write lock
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

use tunnello_broker::{
    now_unix_secs, start_broker, utc_period, BrokerConfig, BrokerHandle, Limits, NewToken,
    TokenStore, TunnelKind,
};
use tunnello_proto::{Frame, Hello, HelloAck, Opcode, Token, TunnelRequest};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-lab26-{name}-{}-{}",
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

/// Connect + Hello; resolves with the ack, or the refusal status.
/// Used to park an admission on the hung store.
async fn hello_once(addr: SocketAddr, token: &Token) -> Result<HelloAck, u16> {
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
        client_name: "store-reader-test/0.1.0".into(),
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
    timeout(Duration::from_secs(25), async {
        loop {
            match read.next().await {
                Some(Ok(Message::Binary(data))) => {
                    let frame = Frame::decode_exact(&data).expect("valid frame");
                    match frame.opcode {
                        Opcode::HelloAck => break Ok(frame.parse_json().unwrap()),
                        Opcode::Error => break Err(0),
                        _ => continue,
                    }
                }
                Some(Ok(_)) => continue,
                _ => break Err(0),
            }
        }
    })
    .await
    .expect("broker resolves hello within 25s")
}

fn new_token(slug: &str) -> NewToken {
    NewToken {
        slug: Some(slug.to_string()),
        scopes: vec![TunnelKind::Http],
        ..NewToken::default()
    }
}

/// Residual 1: a token created externally (CLI) while an
/// admission is hung on the writer mutex must authenticate on
/// the first attempt — the reload reads the committed WAL
/// snapshot, so there is no deferred fatal 401 and no queueing
/// behind the hung admission either.
#[tokio::test]
async fn just_created_token_authenticates_under_writer_contention() {
    let dir = temp_dir("auth");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (_rec, token_a) = store.create_token(new_token("lab26-alpha")).unwrap();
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
    let (_rec, token_b) = cli_store.create_token(new_token("lab26-beta")).unwrap();
    drop(cli_store);

    // External write lock + a Hello from A: admission blocks on
    // the writer mutex inside its lease transaction (busy timeout).
    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let hang = tokio::spawn(async move { hello_once(addr, &token_a).await });
    tokio::time::sleep(Duration::from_millis(600)).await;

    // B's upgrade misses in memory and needs the reload. It must
    // authenticate promptly from the committed snapshot: not a
    // deferred 401 (lab.25 residual), not queued (pre-lab.25).
    let started = Instant::now();
    let status = upgrade_status(addr, &token_b).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "auth reload must not queue behind a hung store; took {elapsed:?} (status {status})"
    );
    assert_eq!(
        status, 101,
        "just-created token must not get a fatal 401 while the writer is contended"
    );
    assert_eq!(
        broker.metrics_snapshot().auth_reload_deferred_total,
        0,
        "snapshot reload succeeds, so nothing is deferred"
    );

    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);
    let _ = hang.await;
    assert_eq!(upgrade_status(addr, &token_b).await, 101);

    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Residual 2: quota counts must not hide a newly exhausted
/// account behind the stale cache while the writer is hung.
/// Usage committed externally after the cache filled is read
/// from the WAL snapshot on the next scrape: exhausted shows
/// immediately, counted fresh, not stale.
#[tokio::test]
async fn quota_scrape_sees_newly_exhausted_under_writer_contention() {
    let dir = temp_dir("quota");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (quota_rec, _quota_token) = store
        .create_token(NewToken {
            limits: Limits {
                monthly_bytes: Some(100),
                ..NewToken::default().limits
            },
            ..new_token("lab26-quota")
        })
        .unwrap();
    let (_rec, hang_token) = store.create_token(new_token("lab26-hang")).unwrap();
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

    // Fill the quota cache: nobody exhausted yet.
    let snap = broker.metrics_snapshot();
    assert_eq!(snap.quota_accounts_exhausted, 0);
    assert_eq!(snap.quota_stale_total, 0);

    // Let the cache expire, then commit usage past the cap
    // externally (peer broker / CLI accounting).
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let cli_store = TokenStore::open(&db).unwrap();
    cli_store
        .record_usage(&quota_rec.id, &utc_period(now_unix_secs()), 150, 0)
        .unwrap();
    drop(cli_store);

    // Hang an admission on the writer mutex.
    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let hang = tokio::spawn(async move { hello_once(addr, &hang_token).await });
    tokio::time::sleep(Duration::from_millis(600)).await;

    // Scrape on a blocking thread so a hang is measurable.
    let broker = std::sync::Arc::new(broker);
    let scrape_broker = broker.clone();
    let started = Instant::now();
    let snap = tokio::task::spawn_blocking(move || scrape_broker.metrics_snapshot())
        .await
        .expect("scrape task");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "metrics scrape must not queue behind a hung store; took {elapsed:?}"
    );
    assert_eq!(
        snap.quota_accounts_exhausted, 1,
        "newly exhausted account must show on the scrape, not hide behind stale cache"
    );
    assert_eq!(
        snap.quota_stale_total, 0,
        "snapshot read succeeds, so the scrape is fresh, not stale"
    );

    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);
    let _ = hang.await;

    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
