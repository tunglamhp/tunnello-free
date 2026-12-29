//! Wave 3 Track B integration tests: embedded dashboard auth/CSRF/
//! session security, token shown once, revoke closing a live session,
//! metrics/health without identity, XSS escaping, UI checks.
//! Real broker + real dashboard listener on loopback, DEMO data only.

use std::collections::HashMap;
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
    hash_admin_password, start_broker, BrokerConfig, BrokerHandle, DashboardConfig, Limits,
    LoginPolicy, NewToken, TokenRecord, TokenStore, TunnelKind, DEFAULT_ADMIN_CONNECTIONS,
    MAX_ADMIN_CONNECTIONS,
};
use tunnello_proto::{
    generate_token, hash_token, Frame, Hello, HelloAck, Opcode, Token, TunnelRequest,
};

const ADMIN_PASSWORD: &str = "demo-admin-password-1";

struct Fixture {
    broker: BrokerHandle,
    admin: SocketAddr,
    store: TokenStore,
}

async fn start() -> Fixture {
    start_with(|_| {}).await
}

async fn start_with(tune: impl FnOnce(&mut DashboardConfig)) -> Fixture {
    let store = TokenStore::open_in_memory().expect("store");
    let (record, _token) = store
        .create_token(NewToken {
            tenant: Some("DEMO khách A".into()),
            slug: Some("demo-shop".into()),
            ..NewToken::default()
        })
        .expect("seed token");
    let mut dashboard = DashboardConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        hash_admin_password(ADMIN_PASSWORD).unwrap(),
    );
    dashboard.demo_label = true;
    tune(&mut dashboard);
    let config = BrokerConfig {
        tokens: vec![record],
        store: Some(store.clone()),
        dashboard: Some(dashboard),
        ..BrokerConfig::default()
    };
    let broker = start_broker(config).await.expect("broker starts");
    let admin = broker.admin_addr().expect("admin listener");
    Fixture {
        broker,
        admin,
        store,
    }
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
    timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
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

/// Full login dance; returns (cookie header value, session csrf).
async fn login(fx: &Fixture) -> (String, String) {
    login_with(fx, ADMIN_PASSWORD).await.expect("login ok")
}

async fn login_with(fx: &Fixture, password: &str) -> Result<(String, String), HttpResponse> {
    let page = http(fx.admin, "GET", "/login", None, None).await;
    assert_eq!(page.status, 200);
    let anon = page
        .cookie("tunnello_login_csrf")
        .expect("anon csrf cookie");
    let csrf = csrf_from(&page.body);
    let resp = http(
        fx.admin,
        "POST",
        "/login",
        Some(&format!("tunnello_login_csrf={anon}")),
        Some(&form_encode(&[("csrf", &csrf), ("password", password)])),
    )
    .await;
    if resp.status != 303 {
        return Err(resp);
    }
    let session = resp.cookie("tunnello_admin").expect("session cookie");
    let cookie = format!("tunnello_admin={session}");
    let overview = http(fx.admin, "GET", "/overview", Some(&cookie), None).await;
    assert_eq!(overview.status, 200, "overview after login");
    Ok((cookie, csrf_from(&overview.body)))
}

fn token_from(body: &str) -> String {
    let start = body.find("tnl_").expect("token shown");
    body[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect()
}

#[tokio::test]
async fn unauthenticated_pages_and_posts_redirect_to_login() {
    let fx = start().await;
    for path in ["/", "/overview", "/tunnels", "/tokens", "/quota", "/logs"] {
        let resp = http(fx.admin, "GET", path, None, None).await;
        assert_eq!(resp.status, 303, "{path}");
        assert_eq!(resp.header("location"), Some("/login"), "{path}");
        assert!(!resp.body.contains("demo-shop"), "{path} leaks slug");
    }
    // Forged session cookie is not a bypass.
    let resp = http(
        fx.admin,
        "GET",
        "/tokens",
        Some("tunnello_admin=deadbeefdeadbeef"),
        None,
    )
    .await;
    assert_eq!(resp.status, 303);
    // Unauthenticated POST cannot create a token.
    let resp = http(
        fx.admin,
        "POST",
        "/tokens/create",
        None,
        Some("scope_http=on"),
    )
    .await;
    assert_eq!(resp.status, 303);
    assert_eq!(fx.store.list_tokens(true).unwrap().len(), 1);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn login_page_cookie_and_security_headers() {
    let fx = start().await;
    let page = http(fx.admin, "GET", "/login", None, None).await;
    assert_eq!(page.status, 200);
    let cookie = page
        .headers
        .get("set-cookie")
        .and_then(|v| v.first())
        .expect("set-cookie")
        .clone();
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(cookie.contains("SameSite=Strict"), "{cookie}");
    assert!(!cookie.contains("Secure"), "plain loopback: {cookie}");
    assert_eq!(page.header("cache-control"), Some("no-store"));
    assert_eq!(page.header("x-content-type-options"), Some("nosniff"));
    assert!(page
        .header("content-security-policy")
        .unwrap()
        .contains("default-src 'none'"));
    assert!(page.body.contains("Đăng nhập quản trị"));
    assert!(page.body.contains("DEMO"), "demo label visible");
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn wrong_password_is_uniform_and_creates_no_session() {
    let fx = start().await;
    let err = login_with(&fx, "wrong-password-entirely")
        .await
        .unwrap_err();
    assert_eq!(err.status, 401);
    assert!(err.cookie("tunnello_admin").is_none());
    assert!(err.body.contains("Mật khẩu chưa đúng"));
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn login_success_opens_all_five_screens() {
    let fx = start().await;
    let (cookie, _csrf) = login(&fx).await;
    for (path, title) in [
        ("/overview", "Tổng quan"),
        ("/tunnels", "Tunnel"),
        ("/tokens", "Token"),
        ("/quota", "Quota"),
        ("/logs", "Nhật ký"),
    ] {
        let resp = http(fx.admin, "GET", path, Some(&cookie), None).await;
        assert_eq!(resp.status, 200, "{path}");
        assert!(resp.body.contains(title), "{path} title");
    }
    let tokens = http(fx.admin, "GET", "/tokens", Some(&cookie), None).await;
    assert!(tokens.body.contains("demo-shop"));
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn session_fixation_planted_cookie_is_replaced() {
    let fx = start().await;
    let planted = "a".repeat(64);
    let page = http(fx.admin, "GET", "/login", None, None).await;
    let anon = page.cookie("tunnello_login_csrf").unwrap();
    let csrf = csrf_from(&page.body);
    let resp = http(
        fx.admin,
        "POST",
        "/login",
        Some(&format!(
            "tunnello_login_csrf={anon}; tunnello_admin={planted}"
        )),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("password", ADMIN_PASSWORD),
        ])),
    )
    .await;
    assert_eq!(resp.status, 303);
    let issued = resp.cookie("tunnello_admin").unwrap();
    assert_ne!(issued, planted, "login must mint a fresh session id");
    // The planted id never becomes valid.
    let resp = http(
        fx.admin,
        "GET",
        "/overview",
        Some(&format!("tunnello_admin={planted}")),
        None,
    )
    .await;
    assert_eq!(resp.status, 303);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn csrf_missing_or_wrong_blocks_posts() {
    let fx = start().await;
    let (cookie, csrf) = login(&fx).await;
    for form in [
        form_encode(&[("scope_http", "on")]),
        form_encode(&[("csrf", "wrong"), ("scope_http", "on")]),
        form_encode(&[("csrf", ""), ("scope_http", "on")]),
    ] {
        let resp = http(
            fx.admin,
            "POST",
            "/tokens/create",
            Some(&cookie),
            Some(&form),
        )
        .await;
        assert_eq!(resp.status, 403, "form {form}");
    }
    assert_eq!(
        fx.store.list_tokens(true).unwrap().len(),
        1,
        "no token created"
    );
    // Correct CSRF passes the gate (validation error is fine, not 403).
    let resp = http(
        fx.admin,
        "POST",
        "/tokens/create",
        Some(&cookie),
        Some(&form_encode(&[("csrf", &csrf)])),
    )
    .await;
    assert_eq!(resp.status, 400, "no scope selected");
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn login_post_without_csrf_is_blocked() {
    let fx = start().await;
    let resp = http(
        fx.admin,
        "POST",
        "/login",
        None,
        Some(&form_encode(&[("password", ADMIN_PASSWORD)])),
    )
    .await;
    assert_eq!(resp.status, 403);
    assert!(resp.cookie("tunnello_admin").is_none());
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn logout_needs_csrf_and_invalidates_session() {
    let fx = start().await;
    let (cookie, csrf) = login(&fx).await;
    let resp = http(fx.admin, "POST", "/logout", Some(&cookie), Some("")).await;
    assert_eq!(resp.status, 403, "logout without csrf blocked");
    let resp = http(
        fx.admin,
        "POST",
        "/logout",
        Some(&cookie),
        Some(&form_encode(&[("csrf", &csrf)])),
    )
    .await;
    assert_eq!(resp.status, 303);
    let resp = http(fx.admin, "GET", "/overview", Some(&cookie), None).await;
    assert_eq!(resp.status, 303, "session dead after logout");
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn session_expires_after_ttl() {
    // Wide margin on purpose (QC Wave 3 flake): session expiry is stored
    // in whole Unix seconds, so a 1s TTL can leave well under 1s of real
    // validity and the "still valid" assert raced the clock under
    // parallel test load. A 5s TTL leaves >=4s for that assert, and the
    // expiry assert polls until refused (deadline 12s) instead of
    // assuming one fixed sleep lands past the boundary. The expiry
    // assert itself is unchanged: after the TTL the session is refused.
    let fx = start_with(|d| d.session_ttl = Duration::from_secs(5)).await;
    let (cookie, _csrf) = login(&fx).await;
    let resp = http(fx.admin, "GET", "/overview", Some(&cookie), None).await;
    assert_eq!(resp.status, 200, "session valid inside its TTL");
    let started = std::time::Instant::now();
    let mut status = 200;
    while started.elapsed() < Duration::from_secs(12) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let resp = http(fx.admin, "GET", "/overview", Some(&cookie), None).await;
        status = resp.status;
        if status == 303 {
            break;
        }
        assert_eq!(status, 200, "session either valid or expired, nothing else");
    }
    assert_eq!(status, 303, "expired session refused");
    assert!(
        started.elapsed() >= Duration::from_secs(3),
        "session must not expire long before its 5s TTL (took {:?})",
        started.elapsed()
    );
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn login_brute_force_locks_even_correct_password() {
    let fx = start_with(|d| {
        d.login_policy = LoginPolicy {
            max_failures: 3,
            window: Duration::from_secs(60),
            lock_base: Duration::from_secs(30),
            lock_max: Duration::from_secs(30),
        }
    })
    .await;
    for _ in 0..3 {
        let err = login_with(&fx, "wrong-password-entirely")
            .await
            .unwrap_err();
        assert_eq!(err.status, 401);
    }
    let err = login_with(&fx, ADMIN_PASSWORD).await.unwrap_err();
    assert_eq!(err.status, 429, "locked after repeated failures");
    assert!(err.cookie("tunnello_admin").is_none());
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn concurrent_login_flood_is_bounded_and_recovers() {
    // Lab.4 Argon2 gate: 2 concurrent + 4 queued, excess fails
    // closed with 429 + Retry-After instead of allocating another
    // ~19 MiB Argon2 working set. Exact busy count depends on
    // arrival stagger, so assert the invariant: every attempt is
    // 303 or 429 (never 5xx), at least the 6 admitted succeed,
    // and a normal login right after still works — a busy
    // rejection must not count as a password failure (6 busy
    // would otherwise trip the 5-failure lockout) nor wedge
    // the gate.
    let fx = start().await;
    let mut attempts = Vec::new();
    for _ in 0..12 {
        let page = http(fx.admin, "GET", "/login", None, None).await;
        assert_eq!(page.status, 200);
        let anon = page.cookie("tunnello_login_csrf").expect("anon csrf");
        attempts.push((anon, csrf_from(&page.body)));
    }
    let mut tasks = Vec::new();
    for (anon, csrf) in attempts {
        let admin = fx.admin;
        tasks.push(tokio::spawn(async move {
            http(
                admin,
                "POST",
                "/login",
                Some(&format!("tunnello_login_csrf={anon}")),
                Some(&form_encode(&[
                    ("csrf", &csrf),
                    ("password", ADMIN_PASSWORD),
                ])),
            )
            .await
        }));
    }
    let (mut ok, mut busy) = (0, 0);
    for task in tasks {
        let resp = task.await.unwrap();
        match resp.status {
            303 => {
                assert!(resp.cookie("tunnello_admin").is_some());
                ok += 1;
            }
            429 => {
                assert_eq!(resp.header("retry-after"), Some("2"));
                assert!(resp.cookie("tunnello_admin").is_none());
                busy += 1;
            }
            other => panic!("unexpected login flood status {other}: {}", resp.body),
        }
    }
    assert_eq!(ok + busy, 12);
    assert!(ok >= 6, "admitted logins succeed: ok={ok} busy={busy}");
    let (_cookie, _csrf) = login(&fx).await;
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn password_in_url_never_authenticates() {
    let fx = start().await;
    let resp = http(
        fx.admin,
        "GET",
        &format!("/overview?password={ADMIN_PASSWORD}"),
        None,
        None,
    )
    .await;
    assert_eq!(resp.status, 303);
    let resp = http(
        fx.admin,
        "GET",
        &format!("/login?password={ADMIN_PASSWORD}"),
        None,
        None,
    )
    .await;
    assert_eq!(resp.status, 200);
    assert!(resp.cookie("tunnello_admin").is_none());
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn token_created_in_dashboard_shown_exactly_once() {
    let fx = start().await;
    let (cookie, csrf) = login(&fx).await;
    let resp = http(
        fx.admin,
        "POST",
        "/tokens/create",
        Some(&cookie),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("tenant", "DEMO khách B"),
            ("slug", "demo-blog"),
            ("scope_http", "on"),
            ("monthly_mb", "100"),
        ])),
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.body);
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    let token = token_from(&resp.body);
    assert!(resp.body.contains("một lần duy nhất"));
    // Never again: list, overview, logs, audit, metrics.
    for path in ["/tokens", "/overview", "/logs", "/quota", "/metrics"] {
        let page = http(fx.admin, "GET", path, Some(&cookie), None).await;
        assert!(!page.body.contains(&token), "{path} re-shows token");
    }
    for entry in fx.store.list_audit(50).unwrap() {
        assert!(!entry.detail.contains(&token), "audit leaks token");
    }
    // And it works immediately against the broker.
    let parsed = tunnello_proto::parse_token(&token).unwrap();
    let mut client = connect_hello(fx.broker.ws_addr(), &parsed).await;
    assert_eq!(client.ack.slug, "demo-blog");
    client.close().await;
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn token_create_validation_error_has_next_step() {
    let fx = start().await;
    let (cookie, csrf) = login(&fx).await;
    let resp = http(
        fx.admin,
        "POST",
        "/tokens/create",
        Some(&cookie),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("slug", "admin"),
            ("scope_http", "on"),
        ])),
    )
    .await;
    assert_eq!(resp.status, 400);
    assert!(resp.body.contains("Chưa tạo được token"));
    assert!(resp.body.contains("thử lại"), "next step present");
    assert_eq!(fx.store.list_tokens(true).unwrap().len(), 1);
    fx.broker.shutdown().await;
}

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Client {
    write: futures_util::stream::SplitSink<Ws, Message>,
    read: futures_util::stream::SplitStream<Ws>,
    ack: HelloAck,
}

impl Client {
    async fn close(&mut self) {
        let _ = self.write.send(Message::Close(None)).await;
    }

    async fn wait_closed(&mut self) {
        loop {
            match timeout(Duration::from_secs(5), self.read.next()).await {
                Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => return,
                Ok(Some(Ok(_))) => continue,
                Err(_) => panic!("session did not close in time"),
            }
        }
    }
}

async fn connect_hello(addr: SocketAddr, token: &Token) -> Client {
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
    let (ws, _) = connect_async(request).await.expect("ws upgrade");
    let (mut write, mut read) = ws.split();
    let hello = Hello {
        versions: vec![tunnello_proto::PROTOCOL_VERSION],
        tunnels: vec![TunnelRequest {
            name: Some("web".into()),
            kind: TunnelKind::Http,
        }],
        capabilities: vec![],
        client_name: "dashboard-test".into(),
    };
    let frame = Frame::json(Opcode::Hello, 0, &hello).unwrap();
    write
        .send(Message::Binary(frame.encode().unwrap().into()))
        .await
        .unwrap();
    let ack = loop {
        let msg = timeout(Duration::from_secs(5), read.next())
            .await
            .expect("ack in time")
            .expect("ws open")
            .expect("ws message");
        if let Message::Binary(data) = msg {
            let frame = Frame::decode_exact(&data).unwrap();
            if frame.opcode == Opcode::HelloAck {
                break frame.parse_json::<HelloAck>().unwrap();
            }
        }
    };
    Client { write, read, ack }
}

async fn ws_upgrade_status(addr: SocketAddr, token: &Token) -> u16 {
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
    match connect_async(request).await {
        Ok(_) => 101,
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => resp.status().as_u16(),
        Err(e) => panic!("connect failed: {e}"),
    }
}

#[tokio::test]
async fn revoke_from_dashboard_closes_live_session() {
    let fx = start().await;
    let (cookie, csrf) = login(&fx).await;
    // Create a token in the dashboard, connect a live tunnel with it.
    let resp = http(
        fx.admin,
        "POST",
        "/tokens/create",
        Some(&cookie),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("slug", "demo-live"),
            ("scope_http", "on"),
        ])),
    )
    .await;
    let token = tunnello_proto::parse_token(&token_from(&resp.body)).unwrap();
    let mut client = connect_hello(fx.broker.ws_addr(), &token).await;
    assert_eq!(fx.broker.session_count(), 1);
    let tunnels = http(fx.admin, "GET", "/tunnels", Some(&cookie), None).await;
    assert!(tunnels.body.contains("demo-live"), "live tunnel listed");

    let record = fx
        .store
        .list_tokens(false)
        .unwrap()
        .into_iter()
        .find(|r| r.slug.as_deref() == Some("demo-live"))
        .unwrap();
    let resp = http(
        fx.admin,
        "POST",
        "/tokens/revoke",
        Some(&cookie),
        Some(&form_encode(&[("csrf", &csrf), ("token_id", &record.id)])),
    )
    .await;
    assert_eq!(resp.status, 200);
    client.wait_closed().await;
    assert_eq!(fx.broker.session_count(), 0);
    assert_eq!(ws_upgrade_status(fx.broker.ws_addr(), &token).await, 401);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn rotate_from_dashboard_shown_once_old_token_dead() {
    let fx = start().await;
    let (cookie, csrf) = login(&fx).await;
    let record = fx.store.list_tokens(false).unwrap()[0].clone();
    let resp = http(
        fx.admin,
        "POST",
        "/tokens/rotate",
        Some(&cookie),
        Some(&form_encode(&[("csrf", &csrf), ("token_id", &record.id)])),
    )
    .await;
    assert_eq!(resp.status, 200);
    let new_token = token_from(&resp.body);
    let page = http(fx.admin, "GET", "/tokens", Some(&cookie), None).await;
    assert!(!page.body.contains(&new_token), "rotated token shown once");
    let parsed = tunnello_proto::parse_token(&new_token).unwrap();
    assert_eq!(ws_upgrade_status(fx.broker.ws_addr(), &parsed).await, 101);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn quota_update_from_dashboard_applies() {
    let fx = start().await;
    let (cookie, csrf) = login(&fx).await;
    let record = fx.store.list_tokens(false).unwrap()[0].clone();
    let resp = http(
        fx.admin,
        "POST",
        "/quota/set",
        Some(&cookie),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("token_id", &record.id),
            ("monthly_mb", "50"),
            ("bandwidth_mbps", "10"),
            ("max_sessions", "3"),
        ])),
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.body);
    let updated = fx.store.get_token(&record.id).unwrap().unwrap();
    assert_eq!(updated.limits.monthly_bytes, Some(50 * 1024 * 1024));
    assert_eq!(updated.limits.bandwidth_bps, Some(10_000_000));
    assert_eq!(updated.max_sessions, Some(3));
    let page = http(fx.admin, "GET", "/quota", Some(&cookie), None).await;
    assert!(page.body.contains("50.0 MiB"), "quota page shows new cap");
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn metrics_and_health_leak_no_identity() {
    let fx = start().await;
    let (cookie, csrf) = login(&fx).await;
    // Plant identity-shaped data: a token with a known slug + tenant.
    let resp = http(
        fx.admin,
        "POST",
        "/tokens/create",
        Some(&cookie),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("tenant", "khach-bi-mat"),
            ("slug", "slug-bi-mat"),
            ("scope_http", "on"),
        ])),
    )
    .await;
    let token = token_from(&resp.body);
    let record = fx
        .store
        .list_tokens(false)
        .unwrap()
        .into_iter()
        .find(|r| r.slug.as_deref() == Some("slug-bi-mat"))
        .unwrap();

    let metrics = http(fx.admin, "GET", "/metrics", None, None).await;
    assert_eq!(metrics.status, 200, "loopback scrape allowed");
    assert!(metrics.body.contains("tunnello_"), "exposition present");
    for secret in [
        &token,
        "slug-bi-mat",
        "khach-bi-mat",
        &record.token_hash,
        &record.id,
    ] {
        assert!(!metrics.body.contains(secret), "metrics leak {secret}");
    }
    for path in ["/healthz", "/readyz"] {
        let health = http(fx.admin, "GET", path, None, None).await;
        assert_eq!(health.status, 200, "{path}");
        assert!(
            health.body.contains("\"ready\":true"),
            "{path}: {}",
            health.body
        );
        for secret in [&token, "slug-bi-mat", &record.token_hash] {
            assert!(!health.body.contains(secret), "{path} leaks {secret}");
        }
    }
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn xss_in_tenant_and_audit_is_escaped() {
    let fx = start().await;
    let payload = "<script>alert(1)</script>";
    fx.store
        .create_token(NewToken {
            tenant: Some(payload.into()),
            slug: Some("demo-xss".into()),
            ..NewToken::default()
        })
        .unwrap();
    fx.store
        .audit("test_event", None, &format!("detail={payload}"))
        .unwrap();
    let (cookie, _csrf) = login(&fx).await;
    for path in ["/tokens", "/logs", "/overview"] {
        let page = http(fx.admin, "GET", path, Some(&cookie), None).await;
        assert!(!page.body.contains(payload), "{path} reflects raw markup");
    }
    let tokens = http(fx.admin, "GET", "/tokens", Some(&cookie), None).await;
    assert!(
        tokens.body.contains("&lt;script&gt;"),
        "escaped tenant shown"
    );
    let logs = http(fx.admin, "GET", "/logs", Some(&cookie), None).await;
    assert!(logs.body.contains("&lt;script&gt;"), "escaped audit shown");
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn change_password_evicts_sessions_and_rotates_credential() {
    let fx = start().await;
    let (cookie_a, csrf_a) = login(&fx).await;
    let (cookie_b, _csrf_b) = login(&fx).await;

    // Wrong current password: no change.
    let resp = http(
        fx.admin,
        "POST",
        "/password/change",
        Some(&cookie_a),
        Some(&form_encode(&[
            ("csrf", &csrf_a),
            ("current_password", "not-the-password"),
            ("new_password", "new-demo-password-2"),
            ("confirm_password", "new-demo-password-2"),
        ])),
    )
    .await;
    assert_eq!(resp.status, 401);

    let resp = http(
        fx.admin,
        "POST",
        "/password/change",
        Some(&cookie_a),
        Some(&form_encode(&[
            ("csrf", &csrf_a),
            ("current_password", ADMIN_PASSWORD),
            ("new_password", "new-demo-password-2"),
            ("confirm_password", "new-demo-password-2"),
        ])),
    )
    .await;
    assert_eq!(resp.status, 303);
    // Both sessions evicted, old password dead, new password works.
    for cookie in [&cookie_a, &cookie_b] {
        let page = http(fx.admin, "GET", "/overview", Some(cookie), None).await;
        assert_eq!(page.status, 303);
    }
    assert!(login_with(&fx, ADMIN_PASSWORD).await.is_err());
    assert!(login_with(&fx, "new-demo-password-2").await.is_ok());
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn secure_cookie_flag_when_declared() {
    let fx = start_with(|d| d.secure_cookie = true).await;
    let page = http(fx.admin, "GET", "/login", None, None).await;
    let cookie = page.headers.get("set-cookie").unwrap()[0].clone();
    assert!(cookie.contains("; Secure"), "{cookie}");
    let (cookie_header, _csrf) = login(&fx).await;
    assert!(cookie_header.starts_with("tunnello_admin="));
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn plain_dashboard_on_non_loopback_is_refused() {
    let store = TokenStore::open_in_memory().unwrap();
    let (record, _t) = store.create_token(NewToken::default()).unwrap();
    let config = BrokerConfig {
        tokens: vec![record],
        store: Some(store),
        dashboard: Some(DashboardConfig::new(
            "0.0.0.0:0".parse().unwrap(),
            hash_admin_password(ADMIN_PASSWORD).unwrap(),
        )),
        ..BrokerConfig::default()
    };
    assert!(start_broker(config).await.is_err(), "fail-closed bind");
}

#[test]
fn admin_password_hash_is_argon2id_phc() {
    let hash = hash_admin_password(ADMIN_PASSWORD).unwrap();
    assert!(hash.starts_with("$argon2id$"), "{hash}");
    assert!(!hash.contains(ADMIN_PASSWORD));
    assert!(hash_admin_password("short").is_err(), "min length enforced");
}

#[tokio::test]
async fn dashboard_without_store_shows_honest_error_state() {
    // Legacy JSON mode: no SQLite store attached.
    let token = generate_token();
    let record = TokenRecord {
        id: "tok-legacy".into(),
        token_hash: hash_token(&token),
        slug: Some("demo-legacy".into()),
        scopes: vec![TunnelKind::Http],
        limits: Limits {
            max_streams: 128,
            max_tunnels: 2,
            bandwidth_bps: None,
            monthly_bytes: None,
            initial_window: tunnello_proto::INITIAL_WINDOW,
        },
        ..TokenRecord::default()
    };
    let config = BrokerConfig {
        tokens: vec![record],
        dashboard: Some(DashboardConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            hash_admin_password(ADMIN_PASSWORD).unwrap(),
        )),
        ..BrokerConfig::default()
    };
    let broker = start_broker(config).await.unwrap();
    let admin = broker.admin_addr().unwrap();
    let fx = Fixture {
        broker,
        admin,
        store: TokenStore::open_in_memory().unwrap(),
    };
    let (cookie, csrf) = login(&fx).await;
    let resp = http(
        fx.admin,
        "POST",
        "/tokens/create",
        Some(&cookie),
        Some(&form_encode(&[("csrf", &csrf), ("scope_http", "on")])),
    )
    .await;
    assert_eq!(resp.status, 400);
    assert!(resp.body.contains("--db"), "tells operator the next step");
    let logs = http(fx.admin, "GET", "/logs", Some(&cookie), None).await;
    assert_eq!(logs.status, 200);
    assert!(
        logs.body.contains("Chưa có sự kiện"),
        "empty state with guidance"
    );
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn ui_checks_one_primary_action_targets_and_tokens() {
    let fx = start().await;
    let (cookie, _csrf) = login(&fx).await;
    for path in ["/overview", "/tunnels", "/tokens", "/quota", "/logs"] {
        let page = http(fx.admin, "GET", path, Some(&cookie), None).await;
        assert_eq!(page.status, 200, "{path}");
        let primaries = page.body.matches("btn primary").count();
        assert_eq!(primaries, 1, "{path} has exactly one primary action");
        assert!(page.body.contains("lang=\"vi\""), "{path} lang");
        assert!(page.body.contains("name=\"viewport\""), "{path} viewport");
        assert!(page.body.contains("min-height:44px"), "{path} 44px targets");
        assert!(page.body.contains("tabular-nums"), "{path} tabular numbers");
        assert!(
            page.body.contains("prefers-color-scheme:dark"),
            "{path} dark theme"
        );
        assert!(
            !page.body.to_lowercase().contains("lorem"),
            "{path} no filler"
        );
        assert!(
            !page.body.contains("placeholder="),
            "{path} no placeholder attrs"
        );
    }
    // Empty tunnels screen explains the next step instead of a blank.
    let tunnels = http(fx.admin, "GET", "/tunnels", Some(&cookie), None).await;
    assert!(tunnels.body.contains("Chưa có tunnel nào"));
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn unknown_route_404_with_next_step() {
    let fx = start().await;
    let (cookie, _csrf) = login(&fx).await;
    let resp = http(fx.admin, "GET", "/khong-ton-tai", Some(&cookie), None).await;
    assert_eq!(resp.status, 404);
    assert!(resp.body.contains("Về Tổng quan"));
    fx.broker.shutdown().await;
}

// ---------------------------------------------------------------------------
// Lab.22 lane B: admin/portal connection ceiling
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_connection_ceiling_drops_excess_and_recovers() {
    // Ceiling of 1: a held slowloris-style connection (partial
    // head, never completed) occupies the only permit; the next
    // connection is dropped at accept time instead of spawning
    // unbounded work, and the listener recovers once the held
    // connection goes away.
    let fx = start_with(|d| d.max_connections = 1).await;
    let mut held = TcpStream::connect(fx.admin).await.expect("connect held");
    held.write_all(b"GET /login HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap();
    // Let the accept loop take the permit before probing excess.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let mut excess = TcpStream::connect(fx.admin).await.expect("connect excess");
    excess
        .write_all(b"GET /login HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    let read = timeout(Duration::from_secs(3), excess.read(&mut buf))
        .await
        .expect("excess connection must be dropped promptly, not queued");
    // Dropped at accept with the request still unread, the
    // kernel may answer FIN or RST; both prove no response was
    // served. Any response bytes would be the failure.
    match read {
        Ok(0) => {}
        Ok(n) => panic!("excess connection got {n} response byte(s), must be dropped"),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(e) => panic!("read excess: {e}"),
    }
    drop(excess);
    drop(held);

    // Recovery: a normal request succeeds again (retry briefly
    // while the held connection's permit drains).
    let mut last_status = 0;
    for _ in 0..20 {
        let resp = http(fx.admin, "GET", "/login", None, None).await;
        last_status = resp.status;
        if last_status == 200 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(last_status, 200, "listener recovers after permit release");
}

#[tokio::test]
async fn start_broker_rejects_admin_connection_ceiling_out_of_range() {
    assert_eq!(DEFAULT_ADMIN_CONNECTIONS, 256);
    assert_eq!(MAX_ADMIN_CONNECTIONS, 4096);
    for bad in [0, MAX_ADMIN_CONNECTIONS + 1] {
        let mut dashboard = DashboardConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            hash_admin_password(ADMIN_PASSWORD).unwrap(),
        );
        dashboard.max_connections = bad;
        let config = BrokerConfig {
            dashboard: Some(dashboard),
            ..BrokerConfig::default()
        };
        let err = match start_broker(config).await {
            Ok(_) => panic!("max_connections={bad} must refuse startup"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("max_connections"), "{err}");
    }
}
