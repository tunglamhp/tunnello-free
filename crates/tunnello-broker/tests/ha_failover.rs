//! Wave 6 Track A HA integration: two real `tunnello-broker`
//! processes sharing one SQLite store file, a real client library
//! session, and a SIGKILL of the primary mid-session (chaos).
//! Measurements are printed with `--nocapture` for the wave report;
//! assertions use generous bounds so CI jitter cannot flake them,
//! while still proving failover, slug/token/quota consistency and
//! the split-brain guard.

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

use tunnello_broker::{utc_period, Limits, NewToken, TokenStore};
use tunnello_client::{run_client_with_events, CancellationToken, ClientConfig, ClientEvent};
use tunnello_proto::{Token, TunnelKind};

struct BrokerProc {
    child: Child,
    ws_addr: SocketAddr,
    http_addr: SocketAddr,
}

impl Drop for BrokerProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-ha-it-{tag}-{}-{}",
        std::process::id(),
        tunnello_broker::now_unix_secs()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Spawn a broker process on ephemeral loopback ports with fast HA
/// timing (heartbeat 1s, stale 3s, ttl 10s) and parse its bind line.
#[allow(clippy::zombie_processes)] // BrokerProc::drop kills and waits the child
fn spawn_broker(db: &Path, broker_id: &str) -> BrokerProc {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tunnello-broker"))
        .args([
            "serve",
            "--db",
            db.to_str().unwrap(),
            "--broker-id",
            broker_id,
            "--ws-bind",
            "127.0.0.1:0",
            "--http-bind",
            "127.0.0.1:0",
            "--base-domain",
            "localhost",
            "--ha-heartbeat-secs",
            "1",
            "--ha-stale-secs",
            "3",
            "--ha-lease-ttl-secs",
            "10",
            "--slug-freeze-days",
            "1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn broker");
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            match line {
                Ok(l) => {
                    let _ = tx.send(l);
                }
                Err(_) => break,
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let line = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("broker prints bind line");
        if line.contains("ws=") {
            // tunnello-broker: ws=127.0.0.1:N http=127.0.0.1:M admin=off ...
            let mut ws = None;
            let mut http = None;
            for part in line.split_whitespace() {
                if let Some(v) = part.strip_prefix("ws=") {
                    ws = v.parse().ok();
                }
                if let Some(v) = part.strip_prefix("http=") {
                    http = v.parse().ok();
                }
            }
            return BrokerProc {
                child,
                ws_addr: ws.expect("ws addr"),
                http_addr: http.expect("http addr"),
            };
        }
        assert!(Instant::now() < deadline, "broker did not start: {line}");
    }
}

/// Minimal HTTP target: fixed body, connection close.
async fn spawn_target() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = "ha-ok";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

async fn http_get(http_addr: SocketAddr, slug: &str) -> String {
    let mut sock = TcpStream::connect(http_addr).await.expect("connect http");
    let req = format!("GET / HTTP/1.1\r\nhost: {slug}.localhost\r\nconnection: close\r\n\r\n");
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    timeout(Duration::from_secs(10), sock.read_to_string(&mut out))
        .await
        .expect("http read timeout")
        .expect("http read");
    out
}

fn make_token(db: &Path) -> (String, Token) {
    let store = TokenStore::open(db).unwrap();
    let (record, raw) = store
        .create_token(NewToken {
            slug: Some("ha-demo-shop".to_string()),
            scopes: vec![TunnelKind::Http],
            limits: Limits {
                monthly_bytes: Some(10_000_000),
                ..NewToken::default().limits
            },
            max_sessions: Some(2),
            ..NewToken::default()
        })
        .unwrap();
    (record.id, raw)
}

async fn wait_connected(
    events: &mut mpsc::UnboundedReceiver<ClientEvent>,
    want_url_part: &str,
    within: Duration,
) -> tunnello_client::SessionInfo {
    let deadline = Instant::now() + within;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "timed out waiting for Connected");
        match timeout(left, events.recv()).await {
            Ok(Some(ClientEvent::Connected(info))) => {
                if info.server_url.contains(want_url_part) {
                    return info;
                }
            }
            Ok(Some(_)) => continue,
            _ => panic!("client event stream ended waiting for Connected"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_kill_primary_client_fails_over_same_slug_and_quota() {
    let dir = temp_dir("chaos");
    let db = dir.join("store.db");
    let (token_id, raw) = make_token(&db);
    let target = spawn_target().await;
    let mut primary = spawn_broker(&db, "broker-a");
    let standby = spawn_broker(&db, "broker-b");
    let primary_url = format!("ws://{}/", primary.ws_addr);
    let standby_url = format!("ws://{}/", standby.ws_addr);

    let mut config = ClientConfig::new(primary_url.clone(), raw);
    config.fallback_server_urls = vec![standby_url.clone()];
    config.http_target = Some(target);
    config.ping_interval = Duration::from_secs(2);
    config.silence_timeout = Duration::from_secs(10);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let shutdown = CancellationToken::new();
    let client = tokio::spawn(run_client_with_events(config, shutdown.clone(), Some(tx)));

    let info = wait_connected(
        &mut rx,
        &primary.ws_addr.to_string(),
        Duration::from_secs(20),
    )
    .await;
    assert_eq!(info.slug, "ha-demo-shop");
    let resp = http_get(primary.http_addr, "ha-demo-shop").await;
    assert!(
        resp.contains("200") && resp.contains("ha-ok"),
        "primary serves: {resp}"
    );

    // Usage is write-through (capped token): already in shared store.
    let store = TokenStore::open(&db).unwrap();
    let period = utc_period(tunnello_broker::now_unix_secs());
    let usage_before = store.usage(&token_id, &period).unwrap().total();
    assert!(usage_before > 0, "usage persisted before kill");

    // CHAOS: SIGKILL the primary mid-session, no cleanup at all.
    let killed_at = Instant::now();
    primary.child.kill().expect("kill primary");
    let _ = primary.child.wait();

    let info2 = wait_connected(
        &mut rx,
        &standby.ws_addr.to_string(),
        Duration::from_secs(30),
    )
    .await;
    let failover = killed_at.elapsed();
    eprintln!(
        "HA-MEASURE failover_kill_to_connected_ms={} usage_before_kill={}",
        failover.as_millis(),
        usage_before
    );
    assert_eq!(info2.slug, "ha-demo-shop", "same slug after failover");
    assert!(
        failover < Duration::from_secs(20),
        "failover bounded by stale_after + retry cycle, took {failover:?}"
    );

    // Standby serves the same hostname; quota keeps counting in the
    // same store row (no reset, no double-count of pre-kill bytes).
    let resp = http_get(standby.http_addr, "ha-demo-shop").await;
    assert!(
        resp.contains("200") && resp.contains("ha-ok"),
        "standby serves: {resp}"
    );
    // Give the charge a moment to flush (write-through is sync per
    // charge, but the response may complete before the last frame).
    tokio::time::sleep(Duration::from_millis(300)).await;
    let usage_after = store.usage(&token_id, &period).unwrap().total();
    eprintln!("HA-MEASURE usage_after_failover={usage_after}");
    assert!(
        usage_after > usage_before,
        "quota meter continued, not reset"
    );

    // ha status data: standby heartbeat fresh, lease held by standby.
    let brokers = store.list_broker_heartbeats().unwrap();
    assert_eq!(brokers.len(), 2);
    let leases = store.list_slug_leases().unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].broker_id, "broker-b");

    shutdown.cancel();
    let _ = timeout(Duration::from_secs(5), client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn split_brain_duplicate_client_refused_while_primary_alive() {
    let dir = temp_dir("split");
    let db = dir.join("store.db");
    let (_token_id, raw) = make_token(&db);
    let target = spawn_target().await;
    let primary = spawn_broker(&db, "broker-a");
    let standby = spawn_broker(&db, "broker-b");

    // Client 1 on primary.
    let mut config1 = ClientConfig::new(format!("ws://{}/", primary.ws_addr), raw.clone());
    config1.http_target = Some(target);
    config1.ping_interval = Duration::from_secs(2);
    config1.silence_timeout = Duration::from_secs(10);
    let (tx1, mut rx1) = mpsc::unbounded_channel();
    let shutdown1 = CancellationToken::new();
    let client1 = tokio::spawn(run_client_with_events(
        config1,
        shutdown1.clone(),
        Some(tx1),
    ));
    let info = wait_connected(
        &mut rx1,
        &primary.ws_addr.to_string(),
        Duration::from_secs(20),
    )
    .await;
    assert_eq!(info.slug, "ha-demo-shop");

    // Client 2, same token, pointed at the standby: while the
    // primary heartbeat is fresh it must NOT get the slug (no
    // split-brain, no takeover flap), and the primary keeps serving.
    let mut config2 = ClientConfig::new(format!("ws://{}/", standby.ws_addr), raw);
    config2.http_target = Some(target);
    config2.ping_interval = Duration::from_secs(2);
    config2.silence_timeout = Duration::from_secs(10);
    let (tx2, mut rx2) = mpsc::unbounded_channel();
    let shutdown2 = CancellationToken::new();
    let client2 = tokio::spawn(run_client_with_events(
        config2,
        shutdown2.clone(),
        Some(tx2),
    ));

    let dup_deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < dup_deadline {
        match timeout(Duration::from_millis(500), rx2.recv()).await {
            Ok(Some(ClientEvent::Connected(info))) => {
                panic!("duplicate client got slug on standby: {info:?}")
            }
            _ => continue,
        }
    }
    let resp = http_get(primary.http_addr, "ha-demo-shop").await;
    assert!(resp.contains("ha-ok"), "primary still serving: {resp}");
    let store = TokenStore::open(&db).unwrap();
    let leases = store.list_slug_leases().unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].broker_id, "broker-a", "lease never moved");

    shutdown2.cancel();
    shutdown1.cancel();
    let _ = timeout(Duration::from_secs(5), client2).await;
    let _ = timeout(Duration::from_secs(5), client1).await;
}
