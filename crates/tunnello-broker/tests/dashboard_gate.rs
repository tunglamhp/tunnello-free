//! Lab.27 lane A: dashboard/portal handlers must not run
//! synchronous store work on async workers without a bound.
//!
//! Before this lane `serve_conn` awaited `handle()` inline: every
//! dashboard page and every portal request (session revalidation
//! alone is three synchronous store reads) queued on the one
//! store connection mutex on an async worker, with no concurrency
//! cap, no queue bound and no deadline. One writer holding the
//! mutex through a 5 s SQLite busy timeout plus a flood of portal
//! requests could occupy every worker and starve `/healthz`, the
//! WS handshake and the public relay on the same runtime.
//!
//! Real broker on loopback, DEMO data in a temp file store. The
//! store hang is a real external SQLite write lock
//! (`BEGIN IMMEDIATE` from a second connection) plus one portal
//! token-create POST whose write holds the store mutex through
//! the busy timeout — the same shape as the lab.25/26 red tests.
//! The runtime is pinned to 2 workers so worker exhaustion is
//! deterministic, not host-core dependent.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use tunnello_broker::{
    hash_admin_password, start_broker, BrokerConfig, BrokerHandle, DashboardConfig, TokenStore,
};

const ADMIN_PASSWORD: &str = "DEMO-admin-password-lab27";
const PORTAL_PASSWORD: &str = "DEMO-portal-password-lab27";

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-lab27-{name}-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    headers: HashMap<String, Vec<String>>,
    body: String,
}

impl HttpResponse {
    fn cookie(&self, name: &str) -> Option<String> {
        self.headers.get("set-cookie")?.iter().find_map(|c| {
            let first = c.split(';').next()?;
            let (k, v) = first.split_once('=')?;
            (k.trim() == name).then(|| v.trim().to_string())
        })
    }
}

async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    form: Option<&str>,
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect admin");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(cookie) = cookie {
        req.push_str(&format!("Cookie: {cookie}\r\n"));
    }
    if let Some(form) = form {
        req.push_str(&format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            form.len()
        ));
    }
    req.push_str("\r\n");
    if let Some(form) = form {
        req.push_str(form);
    }
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(20), stream.read_to_end(&mut raw))
        .await
        .expect("response in time")
        .expect("read response");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("http response shape");
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status code");
    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers
                .entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_string());
        }
    }
    HttpResponse {
        status,
        headers,
        body: body.to_string(),
    }
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| {
            let mut enc = String::new();
            for b in v.bytes() {
                match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                        enc.push(b as char)
                    }
                    _ => enc.push_str(&format!("%{b:02X}")),
                }
            }
            format!("{k}={enc}")
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn csrf_from(body: &str) -> String {
    let marker = "name=\"csrf\" value=\"";
    let start = body.find(marker).expect("csrf field") + marker.len();
    let end = body[start..].find('"').expect("csrf end") + start;
    body[start..end].to_string()
}

/// Register + log in a portal customer; returns (cookie, csrf).
async fn portal_login(admin: SocketAddr) -> (String, String) {
    let page = http(admin, "GET", "/portal/register", None, None).await;
    assert_eq!(page.status, 200, "register page");
    let anon = page.cookie("tunnello_portal_csrf").expect("anon csrf");
    let csrf = csrf_from(&page.body);
    let resp = http(
        admin,
        "POST",
        "/portal/register",
        Some(&format!("tunnello_portal_csrf={anon}")),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("username", "lab27-customer"),
            ("email", "lab27-customer@example.test"),
            ("password", PORTAL_PASSWORD),
        ])),
    )
    .await;
    assert!(
        matches!(resp.status, 200 | 303),
        "register: {} {}",
        resp.status,
        resp.body
    );
    let page = http(admin, "GET", "/portal/login", None, None).await;
    assert_eq!(page.status, 200, "portal login page");
    let anon = page.cookie("tunnello_portal_csrf").expect("anon csrf");
    let csrf = csrf_from(&page.body);
    let resp = http(
        admin,
        "POST",
        "/portal/login",
        Some(&format!("tunnello_portal_csrf={anon}")),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("username", "lab27-customer"),
            ("password", PORTAL_PASSWORD),
        ])),
    )
    .await;
    assert_eq!(resp.status, 303, "portal login: {}", resp.body);
    let session = resp.cookie("tunnello_portal").expect("portal cookie");
    let cookie = format!("tunnello_portal={session}");
    let overview = http(admin, "GET", "/portal/overview", Some(&cookie), None).await;
    assert_eq!(overview.status, 200, "portal overview after login");
    (cookie, csrf_from(&overview.body))
}

/// Log in the bootstrap admin; returns (cookie, csrf).
async fn admin_login(admin: SocketAddr) -> (String, String) {
    let page = http(admin, "GET", "/login", None, None).await;
    assert_eq!(page.status, 200, "admin login page");
    let anon = page.cookie("tunnello_login_csrf").expect("anon csrf");
    let csrf = csrf_from(&page.body);
    let resp = http(
        admin,
        "POST",
        "/login",
        Some(&format!("tunnello_login_csrf={anon}")),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("password", ADMIN_PASSWORD),
        ])),
    )
    .await;
    assert_eq!(resp.status, 303, "admin login: {}", resp.body);
    let session = resp.cookie("tunnello_admin").expect("admin cookie");
    let cookie = format!("tunnello_admin={session}");
    let overview = http(admin, "GET", "/overview", Some(&cookie), None).await;
    assert_eq!(overview.status, 200, "admin overview after login");
    (cookie, csrf_from(&overview.body))
}

/// Store hang + portal flood: `/healthz` must stay prompt, the
/// excess must fail closed with a counted 503 instead of queueing
/// unbounded on async workers, and the surface must recover —
/// with auth/CSRF exactly as strict as before — once the store
/// lock is released. Before lab.27 the two workers block on the
/// store mutex (writer POST + first queued overview), so healthz
/// waits out the writer's ~5 s busy timeout and no request is
/// ever refused: both assertions below fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn portal_flood_under_store_hang_keeps_healthz_and_fails_closed() {
    let dir = temp_dir("gate");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let mut dashboard = DashboardConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        hash_admin_password(ADMIN_PASSWORD).unwrap(),
    );
    dashboard.demo_label = true;
    dashboard.portal_enabled = true;
    let broker: BrokerHandle = start_broker(BrokerConfig {
        tokens: vec![],
        store: Some(store),
        dashboard: Some(dashboard),
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");
    let admin = broker.admin_addr().expect("admin listener");
    let (portal_cookie, portal_csrf) = portal_login(admin).await;
    let (admin_cookie, _admin_csrf) = admin_login(admin).await;

    // External writer lock: the next broker store write waits out
    // the 5 s busy timeout holding the connection mutex.
    let locker = rusqlite::Connection::open(&db).unwrap();
    locker.execute_batch("BEGIN IMMEDIATE").unwrap();

    // One portal token-create POST: its write occupies the store
    // mutex. Everything behind it queues on that mutex.
    let writer = {
        let cookie = portal_cookie.clone();
        let form = form_encode(&[("csrf", &portal_csrf), ("scope_http", "on")]);
        tokio::spawn(async move {
            http(
                admin,
                "POST",
                "/portal/tokens/create",
                Some(&cookie),
                Some(&form),
            )
            .await
            .status
        })
    };
    tokio::time::sleep(Duration::from_millis(400)).await;

    // Flood: 48 authenticated portal overviews. Each one
    // revalidates the session against the store before rendering.
    let mut flood = Vec::new();
    for _ in 0..48 {
        let cookie = portal_cookie.clone();
        flood.push(tokio::spawn(async move {
            http(admin, "GET", "/portal/overview", Some(&cookie), None)
                .await
                .status
        }));
    }
    // Let the flood arrive and fill whatever bound exists.
    tokio::time::sleep(Duration::from_millis(700)).await;

    // Health must not queue behind the hung store / flood.
    let started = Instant::now();
    let health = http(admin, "GET", "/healthz", None, None).await;
    let health_elapsed = started.elapsed();
    let health_status = health.status;

    // Release the store and drain everything before asserting, so
    // a red run still cleans up deterministically.
    locker.execute_batch("ROLLBACK").unwrap();
    drop(locker);
    let writer_status = writer.await.expect("writer task");
    let mut flood_statuses = Vec::new();
    for task in flood {
        flood_statuses.push(task.await.expect("flood task"));
    }
    let refused = flood_statuses.iter().filter(|s| **s == 503).count();
    let served = flood_statuses.iter().filter(|s| **s == 200).count();

    assert_eq!(health_status, 200, "healthz during store hang");
    assert!(
        health_elapsed < Duration::from_secs(2),
        "healthz must not queue behind a hung store / portal flood; took {health_elapsed:?}"
    );
    assert!(
        refused >= 1,
        "excess portal requests must fail closed 503, not queue unbounded; \
         statuses: {flood_statuses:?}"
    );
    assert!(
        served >= 1,
        "admitted portal requests must still serve; statuses: {flood_statuses:?}"
    );
    assert!(
        matches!(writer_status, 200 | 400),
        "writer resolves after lock release, got {writer_status}"
    );

    // The refusals are counted, aggregate-only, on /metrics.
    let metrics = http(admin, "GET", "/metrics", None, None).await;
    assert_eq!(metrics.status, 200, "metrics scrape");
    let rejected: u64 = metrics
        .body
        .lines()
        .find_map(|line| {
            line.strip_prefix("tunnello_admin_gate_rejected_total ")
                .and_then(|v| v.trim().parse().ok())
        })
        .expect("admin gate rejected counter present on /metrics");
    assert!(rejected >= 1, "gate refusals counted, got {rejected}");

    // Recovery + no loosening: sessions still work, anonymous and
    // bad-CSRF requests are refused exactly as before the gate.
    let overview = http(admin, "GET", "/portal/overview", Some(&portal_cookie), None).await;
    assert_eq!(overview.status, 200, "portal recovers after store hang");
    let anon = http(admin, "GET", "/portal/overview", None, None).await;
    assert_eq!(anon.status, 303, "anonymous portal still redirected");
    let bad_csrf = http(
        admin,
        "POST",
        "/portal/tokens/create",
        Some(&portal_cookie),
        Some(&form_encode(&[("csrf", "wrong"), ("scope_http", "on")])),
    )
    .await;
    assert_eq!(bad_csrf.status, 403, "portal CSRF still enforced");
    let tokens = http(admin, "GET", "/tokens", Some(&admin_cookie), None).await;
    assert_eq!(tokens.status, 200, "dashboard recovers after store hang");
    let anon_tokens = http(admin, "GET", "/tokens", None, None).await;
    assert_eq!(
        anon_tokens.status, 303,
        "anonymous dashboard still redirected"
    );
    let bad_admin_csrf = http(
        admin,
        "POST",
        "/tokens/create",
        Some(&admin_cookie),
        Some(&form_encode(&[("csrf", "wrong")])),
    )
    .await;
    assert_eq!(bad_admin_csrf.status, 403, "dashboard CSRF still enforced");

    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
