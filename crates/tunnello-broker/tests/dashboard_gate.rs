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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use tunnello_broker::{
    hash_admin_password, start_broker, BrokerConfig, BrokerHandle, DashboardConfig, DnsError,
    DnsResolver, NewToken, TokenStore, TunnelKind, VerificationMethod,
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
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .and_then(|v| v.first())
            .map(|s| s.as_str())
    }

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

/// Resolver that hangs inside the domain task until released
/// (lab.30 D5/D6): every lookup parks on a condvar with a hard
/// self-release so a failing test cannot hang the suite.
struct HangingResolver {
    entered: AtomicUsize,
    exited: AtomicUsize,
    released: Mutex<bool>,
    cvar: Condvar,
}

impl HangingResolver {
    fn wait(&self) {
        self.entered.fetch_add(1, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut released = self.released.lock().unwrap();
        while !*released {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let (guard, _) = self.cvar.wait_timeout(released, left).unwrap();
            released = guard;
        }
        drop(released);
        self.exited.fetch_add(1, Ordering::SeqCst);
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.cvar.notify_all();
    }
}

impl DnsResolver for HangingResolver {
    fn txt(&self, _name: &str) -> Result<Vec<String>, DnsError> {
        self.wait();
        Ok(Vec::new())
    }

    fn cname(&self, _name: &str) -> Result<Vec<String>, DnsError> {
        self.wait();
        Ok(Vec::new())
    }
}

fn metric_value(body: &str, name: &str) -> u64 {
    body.lines()
        .find_map(|line| line.strip_prefix(name).and_then(|v| v.trim().parse().ok()))
        .unwrap_or_else(|| panic!("metric {name} present on /metrics"))
}

/// Lab.30 D5/D6: with all 4 domain-task gate slots parked in a
/// hanging resolver, `/healthz` stays prompt, the 5th verify is
/// refused fast with 503 + Retry-After 5 (not queued, not the
/// portal guard 429), the gate-rejected counter records exactly
/// that refusal, and after the resolver recovers a new verify
/// completes while the counter keeps its value (no silent
/// reset on recovery).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn healthz_and_counters_survive_saturated_domain_gate_then_recover() {
    let store = TokenStore::open_in_memory().expect("store");
    let (token, _raw) = store
        .create_token(NewToken {
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .expect("token");
    store
        .register_domain(
            &token.id,
            "shop.example.com",
            VerificationMethod::Txt,
            "tunnels.example.net",
        )
        .expect("register domain");
    let resolver = Arc::new(HangingResolver {
        entered: AtomicUsize::new(0),
        exited: AtomicUsize::new(0),
        released: Mutex::new(false),
        cvar: Condvar::new(),
    });
    let mut dashboard = DashboardConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        hash_admin_password(ADMIN_PASSWORD).unwrap(),
    );
    dashboard.demo_label = true;
    let broker: BrokerHandle = start_broker(BrokerConfig {
        tokens: vec![token.clone()],
        store: Some(store),
        dashboard: Some(dashboard),
        base_domain: "tunnels.example.net".to_string(),
        dns_resolver: Some(resolver.clone()),
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");
    let admin = broker.admin_addr().expect("admin listener");
    let (cookie, csrf) = admin_login(admin).await;
    let form = form_encode(&[
        ("csrf", &csrf),
        ("token_id", &token.id),
        ("domain", "shop.example.com"),
    ]);

    // Saturate the domain gate: 4 verifies park in the resolver.
    let mut hanging = Vec::new();
    for _ in 0..4 {
        let cookie = cookie.clone();
        let form = form.clone();
        hanging.push(tokio::spawn(async move {
            http(admin, "POST", "/domains/verify", Some(&cookie), Some(&form))
                .await
                .status
        }));
    }
    let wait_deadline = Instant::now() + Duration::from_secs(10);
    while resolver.entered.load(Ordering::SeqCst) < 4 {
        assert!(
            Instant::now() < wait_deadline,
            "4 domain tasks entered resolver"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // D5: healthz does not queue behind the saturated gate.
    let started = Instant::now();
    let health = http(admin, "GET", "/healthz", None, None).await;
    let health_elapsed = started.elapsed();

    // 5th verify: fast 503 + Retry-After 5, never queued.
    let started = Instant::now();
    let fifth = http(admin, "POST", "/domains/verify", Some(&cookie), Some(&form)).await;
    let fifth_elapsed = started.elapsed();

    let metrics = http(admin, "GET", "/metrics", None, None).await;
    let rejected_while_hung =
        metric_value(&metrics.body, "tunnello_domain_task_gate_rejected_total ");
    let timeouts_while_hung = metric_value(&metrics.body, "tunnello_domain_task_timeout_total ");

    // Recover: release the resolver, drain, verify again.
    resolver.release();
    let mut hanging_statuses = Vec::new();
    for task in hanging {
        hanging_statuses.push(task.await.expect("hanging verify task"));
    }
    let recovery = http(admin, "POST", "/domains/verify", Some(&cookie), Some(&form)).await;
    let metrics = http(admin, "GET", "/metrics", None, None).await;
    let rejected_after = metric_value(&metrics.body, "tunnello_domain_task_gate_rejected_total ");
    let timeouts_after = metric_value(&metrics.body, "tunnello_domain_task_timeout_total ");
    let health_after = http(admin, "GET", "/healthz", None, None).await;

    assert_eq!(health.status, 200, "healthz while domain gate saturated");
    assert!(
        health_elapsed < Duration::from_secs(2),
        "healthz must stay prompt behind a saturated domain gate; took {health_elapsed:?}"
    );
    assert_eq!(fifth.status, 503, "5th verify refused by gate, not queued");
    assert_eq!(fifth.header("retry-after"), Some("5"));
    assert!(
        fifth_elapsed < Duration::from_secs(2),
        "gate refusal must be fast; took {fifth_elapsed:?}"
    );
    assert_eq!(rejected_while_hung, 1, "exactly the 5th refusal counted");
    assert_eq!(timeouts_while_hung, 0, "no deadline hit while parked <10s");
    assert_eq!(
        hanging_statuses,
        vec![400, 400, 400, 400],
        "parked verifies complete as DNS mismatch after release"
    );
    assert_eq!(
        recovery.status, 400,
        "verify completes again after recovery"
    );
    // D6: counters survive recovery unchanged (no silent reset).
    assert_eq!(
        rejected_after, 1,
        "gate-rejected counter not reset by recovery"
    );
    assert_eq!(timeouts_after, 0, "timeout counter unchanged by recovery");
    assert_eq!(health_after.status, 200, "healthz after recovery");
    broker.shutdown().await;
}

/// Lab.31 D residual (a): the production 10 s domain-task
/// deadline over real HTTP. One verify parks in a hanging
/// resolver past the deadline: the caller must get 503 +
/// Retry-After 5 at ~10 s (not earlier, not queued forever),
/// `/healthz` stays prompt while parked, the timeout counter
/// increments exactly once (gate-rejected stays 0), and after
/// the resolver recovers a new verify completes with the
/// counter unchanged. This measures the real production
/// deadline; no shortened test deadline is injected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn domain_task_production_deadline_times_out_over_http_then_recovers() {
    let store = TokenStore::open_in_memory().expect("store");
    let (token, _raw) = store
        .create_token(NewToken {
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .expect("token");
    store
        .register_domain(
            &token.id,
            "shop.example.com",
            VerificationMethod::Txt,
            "tunnels.example.net",
        )
        .expect("register domain");
    let resolver = Arc::new(HangingResolver {
        entered: AtomicUsize::new(0),
        exited: AtomicUsize::new(0),
        released: Mutex::new(false),
        cvar: Condvar::new(),
    });
    let mut dashboard = DashboardConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        hash_admin_password(ADMIN_PASSWORD).unwrap(),
    );
    dashboard.demo_label = true;
    let broker: BrokerHandle = start_broker(BrokerConfig {
        tokens: vec![token.clone()],
        store: Some(store),
        dashboard: Some(dashboard),
        base_domain: "tunnels.example.net".to_string(),
        dns_resolver: Some(resolver.clone()),
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");
    let admin = broker.admin_addr().expect("admin listener");
    let (cookie, csrf) = admin_login(admin).await;
    let form = form_encode(&[
        ("csrf", &csrf),
        ("token_id", &token.id),
        ("domain", "shop.example.com"),
    ]);

    // One verify parks in the hanging resolver.
    let started = Instant::now();
    let hanging = {
        let cookie = cookie.clone();
        let form = form.clone();
        tokio::spawn(async move {
            http(admin, "POST", "/domains/verify", Some(&cookie), Some(&form)).await
        })
    };
    let wait_deadline = Instant::now() + Duration::from_secs(10);
    while resolver.entered.load(Ordering::SeqCst) < 1 {
        assert!(
            Instant::now() < wait_deadline,
            "domain task entered resolver"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Health stays prompt while the task is parked.
    let health_started = Instant::now();
    let health = http(admin, "GET", "/healthz", None, None).await;
    let health_elapsed = health_started.elapsed();
    assert_eq!(health.status, 200, "healthz while domain task parked");
    assert!(
        health_elapsed < Duration::from_secs(2),
        "healthz must stay prompt; took {health_elapsed:?}"
    );

    // The parked verify answers at the production deadline.
    let timed_out = hanging.await.expect("hanging verify task");
    let elapsed = started.elapsed();
    assert_eq!(timed_out.status, 503, "deadline answers 503");
    assert_eq!(timed_out.header("retry-after"), Some("5"));
    assert!(
        elapsed >= Duration::from_millis(9_500),
        "must wait for the 10 s production deadline; took {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(15),
        "must answer at the deadline, not hang; took {elapsed:?}"
    );

    let metrics = http(admin, "GET", "/metrics", None, None).await;
    assert_eq!(
        metric_value(&metrics.body, "tunnello_domain_task_timeout_total "),
        1,
        "timeout counter increments exactly once over real HTTP"
    );
    assert_eq!(
        metric_value(&metrics.body, "tunnello_domain_task_gate_rejected_total "),
        0,
        "deadline is not a gate rejection"
    );

    // Recover: release the resolver, wait for the blocking task
    // to truly finish (permit freed), then verify again.
    resolver.release();
    let wait_deadline = Instant::now() + Duration::from_secs(10);
    while resolver.exited.load(Ordering::SeqCst) < 1 {
        assert!(
            Instant::now() < wait_deadline,
            "blocking task finished after release"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // The mismatch path may consult the resolver again after the
    // first lookup returns; give the blocking task a bounded
    // moment to drop its gate permit before the recovery call.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let recovery = http(admin, "POST", "/domains/verify", Some(&cookie), Some(&form)).await;
    assert_eq!(
        recovery.status, 400,
        "verify completes as DNS mismatch after recovery"
    );
    let metrics = http(admin, "GET", "/metrics", None, None).await;
    assert_eq!(
        metric_value(&metrics.body, "tunnello_domain_task_timeout_total "),
        1,
        "timeout counter not reset by recovery"
    );
    assert_eq!(
        metric_value(&metrics.body, "tunnello_domain_task_gate_rejected_total "),
        0,
        "recovery verify was not gate-rejected"
    );
    let health_after = http(admin, "GET", "/healthz", None, None).await;
    assert_eq!(health_after.status, 200, "healthz after recovery");
    broker.shutdown().await;
}
