//! Lab.28 lane B: the HA heartbeat/lease-renew loop and the
//! session audit pair must stay bounded when the store hangs or
//! the session is shorter than the audit task's scheduling delay.
//!
//! Residuals from lab.26 lane B (items 4/6) and lab.27:
//! - the HA heartbeat + per-session lease renewal ran
//!   synchronously on an async worker: one external writer lock
//!   (5 s SQLite busy timeout per statement, queued on the one
//!   store connection mutex) occupied the worker for whole
//!   busy-timeout rounds exactly when fencing mattered, and
//!   shutdown's abort cannot preempt synchronous code;
//! - `session_open` audit is a detached gated task while
//!   `session_close` is written by gated cleanup: a client that
//!   pipelines Hello+Close can reach cleanup and take the gate
//!   before the open task is ever polled, so the close row can
//!   land before the open row.
//!
//! Real broker on loopback, DEMO tokens in temp stores only. The
//! store hang is a real external SQLite write lock
//! (`BEGIN IMMEDIATE` from a second connection), not a mock.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::http::Request;
use tokio_tungstenite::tungstenite::Message;

use tunnello_broker::{start_broker, BrokerConfig, HaConfig, NewToken, TokenStore, TunnelKind};
use tunnello_proto::{Frame, Hello, Opcode, Token, TunnelRequest};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-lab28-{name}-{}-{}",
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

/// HA lane: with the store write-locked externally, the 1 s
/// heartbeat tick must not occupy the async worker. The runtime
/// is the default current-thread one, so a synchronous heartbeat
/// starves every other future on it deterministically: a 50 ms
/// ticker measures the worst scheduling gap across one tick.
/// Before lab.28 the gap was a whole 5 s busy timeout.
#[tokio::test]
async fn ha_heartbeat_store_hang_does_not_block_async_worker() {
    let dir = temp_dir("ha-hang");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let broker = start_broker(BrokerConfig {
        tokens: Vec::new(),
        store: Some(store),
        base_domain: "localhost".to_string(),
        domain_reverify_enabled: false,
        ha: HaConfig {
            heartbeat: Duration::from_secs(1),
            stale_after: Duration::from_secs(3),
            lease_ttl: Duration::from_secs(10),
        },
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");

    // External writer lock: the next heartbeat write waits out
    // the 5 s busy timeout queued on the store mutex.
    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();

    // Ticker across at least one heartbeat tick (1 s) plus the
    // busy-timeout round it used to block for.
    let started = Instant::now();
    let mut last = Instant::now();
    let mut max_gap = Duration::ZERO;
    while started.elapsed() < Duration::from_millis(6_500) {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let now = Instant::now();
        max_gap = max_gap.max(now.duration_since(last));
        last = now;
    }
    eprintln!("ha heartbeat hang: worst ticker gap {max_gap:?}");
    assert!(
        max_gap < Duration::from_secs(1),
        "heartbeat against a hung store must not block the async \
         worker; worst ticker gap was {max_gap:?}"
    );

    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);
    broker.shutdown().await;
}

/// Audit-order lane: a client that pipelines Hello+Close reaches
/// cleanup before the detached `session_open` audit task is
/// polled. The close row must still never land before the open
/// row for the same token. Repeated with distinct tokens so a
/// scheduling coincidence on one session cannot hide it.
#[tokio::test]
async fn session_open_audit_lands_before_session_close_for_pipelined_close() {
    let dir = temp_dir("audit-order");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let mut cases = Vec::new();
    for i in 0..5 {
        let (record, token) = store
            .create_token(NewToken {
                slug: Some(format!("lab28-audit-{i}")),
                scopes: vec![TunnelKind::Http],
                ..NewToken::default()
            })
            .unwrap();
        cases.push((record, token));
    }
    let broker = start_broker(BrokerConfig {
        tokens: store.list_tokens(false).unwrap(),
        store: Some(store.clone()),
        base_domain: "localhost".to_string(),
        domain_reverify_enabled: false,
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");
    let addr = broker.ws_addr();

    for (record, token) in &cases {
        let (ws, _) = connect_async(ws_request(addr, token))
            .await
            .expect("ws upgrade");
        let (mut write, _read) = ws.split();
        let hello = Hello {
            versions: vec![2],
            capabilities: vec!["http".into()],
            client_name: "lab28-audit-order/0.1.0".into(),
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
        // Pipeline the close before reading the ack: the session
        // is over as soon as the broker's session loop starts.
        write.send(Message::Close(None)).await.expect("send close");
        drop(write);

        // Both audit rows must land, open first.
        let deadline = Instant::now() + Duration::from_secs(10);
        let (open_id, close_id) = loop {
            let audit = store.list_audit(200).unwrap();
            let open = audit
                .iter()
                .find(|a| a.event == "session_open" && a.token_id.as_deref() == Some(&record.id))
                .map(|a| a.id);
            let close = audit
                .iter()
                .find(|a| a.event == "session_close" && a.token_id.as_deref() == Some(&record.id))
                .map(|a| a.id);
            if let (Some(open), Some(close)) = (open, close) {
                break (open, close);
            }
            assert!(
                Instant::now() < deadline,
                "session audit rows must both land (open={open:?} close={close:?})"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        eprintln!(
            "audit order {}: open id={open_id} close id={close_id}",
            record.id
        );
        assert!(
            open_id < close_id,
            "session_open (id {open_id}) must land before \
             session_close (id {close_id})"
        );
    }

    broker.shutdown().await;
}
