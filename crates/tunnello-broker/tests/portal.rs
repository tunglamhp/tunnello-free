//! Lab.5 customer portal integration tests: registration
//! anti-enumeration, login/session/CSRF, own scoped tokens, quota,
//! custom domains, abuse intake, and absolute tenant isolation
//! (another tenant's ids are indistinguishable from nonexistent).
//! Real broker + real dashboard listener on loopback, DEMO data.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use tunnello_broker::{
    hash_admin_password, start_broker, utc_period, AccountStatus, BrokerConfig, BrokerHandle,
    DashboardConfig, NewToken, TokenStore,
};

const ADMIN_PASSWORD: &str = "admin-password-1234";
const PORTAL_PASSWORD: &str = "portal-password-1234";

struct Fixture {
    broker: BrokerHandle,
    admin: SocketAddr,
    store: TokenStore,
}

async fn start(portal_enabled: bool) -> Fixture {
    let store = TokenStore::open_in_memory().expect("store");
    let mut dashboard = DashboardConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        hash_admin_password(ADMIN_PASSWORD).unwrap(),
    );
    dashboard.demo_label = true;
    dashboard.portal_enabled = portal_enabled;
    let config = BrokerConfig {
        tokens: vec![],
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

    fn set_cookie_line(&self, name: &str) -> Option<String> {
        self.headers
            .get("set-cookie")?
            .iter()
            .find(|c| c.starts_with(&format!("{name}=")))
            .cloned()
    }
}

async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    form: Option<&str>,
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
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
    let (head, body) = text.split_once("\r\n\r\n").expect("http shape");
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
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

async fn register(fx: &Fixture, username: &str, password: &str) -> HttpResponse {
    let page = http(fx.admin, "GET", "/portal/register", None, None).await;
    assert_eq!(page.status, 200, "register page");
    let anon = page.cookie("tunnello_portal_csrf").expect("anon csrf");
    let csrf = csrf_from(&page.body);
    let email = format!("{username}@example.test");
    http(
        fx.admin,
        "POST",
        "/portal/register",
        Some(&format!("tunnello_portal_csrf={anon}")),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("username", username),
            // Lab.6: registration requires an email (mock verify).
            ("email", &email),
            ("password", password),
        ])),
    )
    .await
}

/// Returns (cookie header, session csrf) on success.
async fn portal_login(
    fx: &Fixture,
    username: &str,
    password: &str,
) -> Result<(String, String), HttpResponse> {
    let page = http(fx.admin, "GET", "/portal/login", None, None).await;
    assert_eq!(page.status, 200, "login page");
    let anon = page.cookie("tunnello_portal_csrf").expect("anon csrf");
    let csrf = csrf_from(&page.body);
    let resp = http(
        fx.admin,
        "POST",
        "/portal/login",
        Some(&format!("tunnello_portal_csrf={anon}")),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("username", username),
            ("password", password),
        ])),
    )
    .await;
    if resp.status != 303 {
        return Err(resp);
    }
    let session = resp.cookie("tunnello_portal").expect("portal cookie");
    let line = resp
        .set_cookie_line("tunnello_portal")
        .expect("cookie line");
    assert!(line.contains("HttpOnly"), "{line}");
    assert!(line.contains("SameSite=Strict"), "{line}");
    assert!(line.contains("Path=/portal"), "{line}");
    let cookie = format!("tunnello_portal={session}");
    let overview = http(fx.admin, "GET", "/portal/overview", Some(&cookie), None).await;
    assert_eq!(overview.status, 200, "overview after login");
    Ok((cookie, csrf_from(&overview.body)))
}

async fn signup(fx: &Fixture, username: &str) -> (String, String) {
    let resp = register(fx, username, PORTAL_PASSWORD).await;
    assert_eq!(resp.status, 200, "register {username}: {}", resp.body);
    portal_login(fx, username, PORTAL_PASSWORD)
        .await
        .expect("login after register")
}

async fn create_token(
    fx: &Fixture,
    cookie: &str,
    csrf: &str,
    slug: &str,
    scope_http: bool,
    scope_tcp: bool,
) -> HttpResponse {
    let mut pairs: Vec<(&str, &str)> = vec![("csrf", csrf), ("slug", slug)];
    if scope_http {
        pairs.push(("scope_http", "on"));
    }
    if scope_tcp {
        pairs.push(("scope_tcp", "on"));
    }
    http(
        fx.admin,
        "POST",
        "/portal/tokens/create",
        Some(cookie),
        Some(&form_encode(&pairs)),
    )
    .await
}

fn token_id_from(body: &str) -> String {
    let marker = "Mã token: ";
    let start = body.find(marker).expect("token id shown") + marker.len();
    body[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect()
}

#[tokio::test]
async fn portal_is_off_by_default() {
    let fx = start(false).await;
    for path in [
        "/portal",
        "/portal/login",
        "/portal/register",
        "/portal/overview",
    ] {
        let resp = http(fx.admin, "GET", path, None, None).await;
        assert_eq!(resp.status, 404, "{path}");
    }
    // Admin surface unaffected.
    let resp = http(fx.admin, "GET", "/login", None, None).await;
    assert_eq!(resp.status, 200);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn register_duplicate_is_indistinguishable_and_login_is_generic() {
    let fx = start(true).await;
    let first = register(&fx, "khach-a", PORTAL_PASSWORD).await;
    assert_eq!(first.status, 200);
    assert!(
        first.body.contains("Nếu thông tin hợp lệ"),
        "{}",
        first.body
    );
    // Duplicate with a DIFFERENT password: same status, same notice,
    // and the original password still wins.
    let dup = register(&fx, "khach-a", "another-password-99").await;
    assert_eq!(dup.status, first.status);
    assert!(dup.body.contains("Nếu thông tin hợp lệ"), "{}", dup.body);
    assert_eq!(fx.store.list_accounts().unwrap().len(), 1, "one account");
    // Wrong password and unknown user: identical generic 401.
    let wrong = portal_login(&fx, "khach-a", "wrong-password-123")
        .await
        .expect_err("wrong password refused");
    let unknown = portal_login(&fx, "khach-khong-co", "wrong-password-123")
        .await
        .expect_err("unknown user refused");
    assert_eq!(wrong.status, 401);
    assert_eq!(unknown.status, 401);
    assert!(wrong.body.contains("Mật khẩu chưa đúng"));
    assert!(unknown.body.contains("Mật khẩu chưa đúng"));
    // Original password still works; the duplicate's does not.
    portal_login(&fx, "khach-a", PORTAL_PASSWORD)
        .await
        .expect("original password");
    assert!(portal_login(&fx, "khach-a", "another-password-99")
        .await
        .is_err());
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn token_lifecycle_scoped_to_customer() {
    let fx = start(true).await;
    let (cookie, csrf) = signup(&fx, "khach-a").await;
    // No scope chosen -> 400, nothing created.
    let resp = create_token(&fx, &cookie, &csrf, "shop-a", false, false).await;
    assert_eq!(resp.status, 400);
    assert_eq!(fx.store.list_tokens(true).unwrap().len(), 0);
    // HTTP-only token, shown once.
    let resp = create_token(&fx, &cookie, &csrf, "shop-a", true, false).await;
    assert_eq!(resp.status, 200, "{}", resp.body);
    assert!(resp.body.contains("một lần duy nhất"));
    assert!(resp.body.contains("tnl_"), "raw token shown once");
    let token_id = token_id_from(&resp.body);
    let record = fx.store.get_token(&token_id).unwrap().expect("stored");
    let customer = fx.store.get_portal_customer("khach-a").unwrap().unwrap();
    assert_eq!(
        record.account_id.as_deref(),
        Some(customer.account_id.as_str())
    );
    assert_eq!(record.scopes.len(), 1);
    // List shows it; raw token never reappears.
    let list = http(fx.admin, "GET", "/portal/tokens", Some(&cookie), None).await;
    assert_eq!(list.status, 200);
    assert!(list.body.contains("shop-a"));
    assert!(!list.body.contains("tnl_"), "raw token must not reappear");
    // Revoke own token.
    let resp = http(
        fx.admin,
        "POST",
        "/portal/tokens/revoke",
        Some(&cookie),
        Some(&form_encode(&[("csrf", &csrf), ("token_id", &token_id)])),
    )
    .await;
    assert_eq!(resp.status, 200);
    assert!(fx.store.get_token(&token_id).unwrap().unwrap().is_revoked());
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn tenant_isolation_is_absolute() {
    let fx = start(true).await;
    let (cookie_a, csrf_a) = signup(&fx, "khach-a").await;
    let (cookie_b, csrf_b) = signup(&fx, "khach-b").await;
    let resp = create_token(&fx, &cookie_a, &csrf_a, "shop-a", true, false).await;
    assert_eq!(resp.status, 200);
    let token_a = token_id_from(&resp.body);
    // A registers a custom domain on its token.
    let resp = http(
        fx.admin,
        "POST",
        "/portal/domains/create",
        Some(&cookie_a),
        Some(&form_encode(&[
            ("csrf", &csrf_a),
            ("token_id", &token_a),
            ("domain", "shop.example.com"),
            ("method", "txt"),
        ])),
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.body);
    assert!(resp.body.contains("Chờ xác minh"), "{}", resp.body);
    assert!(resp.body.contains("_tunnello-verify.shop.example.com"));

    // B sees none of A's data anywhere.
    for path in [
        "/portal/tokens",
        "/portal/domains",
        "/portal/quota",
        "/portal/overview",
    ] {
        let resp = http(fx.admin, "GET", path, Some(&cookie_b), None).await;
        assert_eq!(resp.status, 200, "{path}");
        assert!(!resp.body.contains("shop-a"), "{path} leaks slug");
        assert!(!resp.body.contains(&token_a), "{path} leaks token id");
        assert!(
            !resp.body.contains("shop.example.com"),
            "{path} leaks domain"
        );
    }
    // B cannot revoke A's token: uniform 404, token stays active.
    let resp = http(
        fx.admin,
        "POST",
        "/portal/tokens/revoke",
        Some(&cookie_b),
        Some(&form_encode(&[("csrf", &csrf_b), ("token_id", &token_a)])),
    )
    .await;
    assert_eq!(resp.status, 404);
    assert!(!fx.store.get_token(&token_a).unwrap().unwrap().is_revoked());
    // Nonexistent id: identical outcome (no existence oracle).
    let resp = http(
        fx.admin,
        "POST",
        "/portal/tokens/revoke",
        Some(&cookie_b),
        Some(&form_encode(&[
            ("csrf", &csrf_b),
            ("token_id", "tok-khong-co"),
        ])),
    )
    .await;
    assert_eq!(resp.status, 404);
    // B cannot attach/verify/revoke domains on A's token.
    for path in [
        "/portal/domains/create",
        "/portal/domains/verify",
        "/portal/domains/revoke",
    ] {
        let resp = http(
            fx.admin,
            "POST",
            path,
            Some(&cookie_b),
            Some(&form_encode(&[
                ("csrf", &csrf_b),
                ("token_id", &token_a),
                ("domain", "shop.example.com"),
                ("method", "txt"),
            ])),
        )
        .await;
        assert_eq!(resp.status, 404, "{path}");
    }
    let domain = fx.store.get_domain("shop.example.com").unwrap().unwrap();
    assert!(!domain.is_revoked(), "A domain untouched");
    assert_eq!(domain.token_id, token_a);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn portal_and_admin_sessions_do_not_cross() {
    let fx = start(true).await;
    let (portal_cookie, _csrf) = signup(&fx, "khach-a").await;
    // Portal session on admin routes -> admin login redirect.
    for path in ["/overview", "/tokens", "/quota", "/logs"] {
        let resp = http(fx.admin, "GET", path, Some(&portal_cookie), None).await;
        assert_eq!(resp.status, 303, "{path}");
        assert_eq!(resp.header("location"), Some("/login"), "{path}");
    }
    // Portal session id presented under the admin cookie name.
    let session_id = portal_cookie.trim_start_matches("tunnello_portal=");
    let forged = format!("tunnello_admin={session_id}");
    let resp = http(fx.admin, "GET", "/overview", Some(&forged), None).await;
    assert_eq!(resp.status, 303);
    // Admin login, then admin cookie on portal pages -> portal login.
    let page = http(fx.admin, "GET", "/login", None, None).await;
    let anon = page.cookie("tunnello_login_csrf").unwrap();
    let csrf = csrf_from(&page.body);
    let resp = http(
        fx.admin,
        "POST",
        "/login",
        Some(&format!("tunnello_login_csrf={anon}")),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("password", ADMIN_PASSWORD),
        ])),
    )
    .await;
    assert_eq!(resp.status, 303);
    let admin_cookie = format!("tunnello_admin={}", resp.cookie("tunnello_admin").unwrap());
    let resp = http(
        fx.admin,
        "GET",
        "/portal/overview",
        Some(&admin_cookie),
        None,
    )
    .await;
    assert_eq!(resp.status, 303);
    assert_eq!(resp.header("location"), Some("/portal/login"));
    // Portal credentials do not open the admin dashboard either:
    // khach-a is not a dashboard user.
    let page = http(fx.admin, "GET", "/login", None, None).await;
    let anon = page.cookie("tunnello_login_csrf").unwrap();
    let csrf = csrf_from(&page.body);
    let resp = http(
        fx.admin,
        "POST",
        "/login",
        Some(&format!("tunnello_login_csrf={anon}")),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("username", "khach-a"),
            ("password", PORTAL_PASSWORD),
        ])),
    )
    .await;
    assert_eq!(resp.status, 401, "portal creds must not open admin");
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn csrf_required_on_every_portal_post() {
    let fx = start(true).await;
    // Register/login without the double-submit cookie+field.
    let resp = http(
        fx.admin,
        "POST",
        "/portal/register",
        None,
        Some(&form_encode(&[
            ("username", "khach-a"),
            ("password", PORTAL_PASSWORD),
        ])),
    )
    .await;
    assert_eq!(resp.status, 403);
    assert!(fx.store.get_portal_customer("khach-a").unwrap().is_none());
    let (cookie, csrf) = signup(&fx, "khach-a").await;
    // Authenticated POST without session CSRF: 403, nothing created.
    let resp = http(
        fx.admin,
        "POST",
        "/portal/tokens/create",
        Some(&cookie),
        Some("slug=shop-a&scope_http=on"),
    )
    .await;
    assert_eq!(resp.status, 403);
    assert_eq!(fx.store.list_tokens(true).unwrap().len(), 0);
    // Wrong CSRF value is also refused.
    let resp = create_token(&fx, &cookie, "deadbeef", "shop-a", true, false).await;
    assert_eq!(resp.status, 403);
    // Correct CSRF works (control).
    let resp = create_token(&fx, &cookie, &csrf, "shop-a", true, false).await;
    assert_eq!(resp.status, 200);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn register_rate_limit_and_login_lockout() {
    let fx = start(true).await;
    // 5 signups/hour/IP admitted, the 6th is 429.
    for i in 0..5 {
        let resp = register(&fx, &format!("khach-{i}"), PORTAL_PASSWORD).await;
        assert_eq!(resp.status, 200, "signup {i}");
    }
    let resp = register(&fx, "khach-5", PORTAL_PASSWORD).await;
    assert_eq!(resp.status, 429);
    assert!(fx.store.get_portal_customer("khach-5").unwrap().is_none());
    fx.broker.shutdown().await;

    // Login lockout: 5 failures lock the address, even the correct
    // password is then refused with 429.
    let fx = start(true).await;
    signup(&fx, "khach-a").await;
    for _ in 0..5 {
        let err = portal_login(&fx, "khach-a", "wrong-password-123")
            .await
            .expect_err("failure");
        assert_eq!(err.status, 401);
    }
    let err = portal_login(&fx, "khach-a", PORTAL_PASSWORD)
        .await
        .expect_err("locked out");
    assert_eq!(err.status, 429);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn active_token_cap_is_enforced() {
    let fx = start(true).await;
    let (cookie, csrf) = signup(&fx, "khach-a").await;
    for i in 0..10 {
        let resp = create_token(&fx, &cookie, &csrf, &format!("shop-{i}"), true, false).await;
        assert_eq!(resp.status, 200, "token {i}");
    }
    let resp = create_token(&fx, &cookie, &csrf, "shop-10", true, false).await;
    assert_eq!(resp.status, 409);
    assert_eq!(fx.store.list_tokens(false).unwrap().len(), 10);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn suspended_account_views_but_cannot_create() {
    let fx = start(true).await;
    let (cookie, csrf) = signup(&fx, "khach-a").await;
    let customer = fx.store.get_portal_customer("khach-a").unwrap().unwrap();
    fx.store
        .set_account_status(
            &customer.account_id,
            AccountStatus::Suspended,
            Some("abuse"),
        )
        .unwrap();
    let overview = http(fx.admin, "GET", "/portal/overview", Some(&cookie), None).await;
    assert_eq!(overview.status, 200);
    assert!(overview.body.contains("đang bị khoá"), "{}", overview.body);
    let resp = create_token(&fx, &cookie, &csrf, "shop-a", true, false).await;
    assert_eq!(resp.status, 403);
    assert_eq!(fx.store.list_tokens(true).unwrap().len(), 0);
    let quota = http(fx.admin, "GET", "/portal/quota", Some(&cookie), None).await;
    assert_eq!(quota.status, 200);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn disabled_customer_session_dies_immediately() {
    let fx = start(true).await;
    let (cookie, _csrf) = signup(&fx, "khach-a").await;
    assert!(fx
        .store
        .set_portal_customer_disabled("khach-a", true)
        .unwrap());
    let resp = http(fx.admin, "GET", "/portal/overview", Some(&cookie), None).await;
    assert_eq!(resp.status, 303);
    assert_eq!(resp.header("location"), Some("/portal/login"));
    // And a fresh login is refused generically.
    let err = portal_login(&fx, "khach-a", PORTAL_PASSWORD)
        .await
        .expect_err("disabled cannot login");
    assert_eq!(err.status, 401);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn abuse_report_flow_validation_and_daily_cap() {
    let fx = start(true).await;
    let (cookie, csrf) = signup(&fx, "khach-a").await;
    let submit = |target: &'static str| {
        let fx_ref = &fx;
        let cookie = cookie.clone();
        let csrf = csrf.clone();
        async move {
            http(
                fx_ref.admin,
                "POST",
                "/portal/abuse/report",
                Some(&cookie),
                Some(&form_encode(&[
                    ("csrf", &csrf),
                    ("target_kind", "slug"),
                    ("target_ref", target),
                    ("category", "phishing"),
                    ("detail", "trang gia mao"),
                ])),
            )
            .await
        }
    };
    // Invalid target shape: 400, nothing stored. (Consumes one of
    // the day's admissions by design: flood protection first.)
    let resp = submit("khong hop le!!").await;
    assert_eq!(resp.status, 400);
    assert_eq!(fx.store.open_abuse_report_count().unwrap(), 0);
    for i in 0..4 {
        let resp = submit("slug-xau").await;
        assert_eq!(resp.status, 200, "report {i}: {}", resp.body);
        assert!(resp.body.contains("Đã nhận báo cáo rep-"));
    }
    assert_eq!(fx.store.open_abuse_report_count().unwrap(), 4);
    // 6th admission of the day: 429.
    let resp = submit("slug-xau").await;
    assert_eq!(resp.status, 429);
    assert_eq!(fx.store.open_abuse_report_count().unwrap(), 4);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn quota_page_shows_only_own_usage() {
    let fx = start(true).await;
    let (cookie_a, csrf_a) = signup(&fx, "khach-a").await;
    let (cookie_b, _csrf_b) = signup(&fx, "khach-b").await;
    let resp = create_token(&fx, &cookie_a, &csrf_a, "shop-a", true, false).await;
    let token_a = token_id_from(&resp.body);
    let period = utc_period(tunnello_broker::now_unix_secs());
    fx.store
        .record_usage(&token_a, &period, 1024 * 1024, 2 * 1024 * 1024)
        .unwrap();
    let quota_a = http(fx.admin, "GET", "/portal/quota", Some(&cookie_a), None).await;
    assert_eq!(quota_a.status, 200);
    assert!(quota_a.body.contains("shop-a"));
    assert!(quota_a.body.contains("3.0 MiB"), "{}", quota_a.body);
    assert!(quota_a.body.contains("10.0 GiB"), "staging cap shown");
    let quota_b = http(fx.admin, "GET", "/portal/quota", Some(&cookie_b), None).await;
    assert!(!quota_b.body.contains("shop-a"));
    assert!(quota_b.body.contains("0 B"), "{}", quota_b.body);
    fx.broker.shutdown().await;
}

#[test]
fn store_portal_customer_atomic_and_scoped() {
    let store = TokenStore::open_in_memory().unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        tunnello_broker::SCHEMA_VERSION
    );
    let hash = hash_admin_password(PORTAL_PASSWORD).unwrap();
    let customer = store
        .create_portal_customer("khach-a", &hash, Some(1024), Some(8))
        .unwrap()
        .expect("created");
    // Duplicate: Ok(None), no second account, original untouched.
    assert!(store
        .create_portal_customer("khach-a", &hash, Some(2048), Some(8))
        .unwrap()
        .is_none());
    assert_eq!(store.list_accounts().unwrap().len(), 1);
    // Reserved/invalid usernames and non-Argon2 hashes refused.
    assert!(store
        .create_portal_customer("owner", &hash, None, None)
        .is_err());
    assert!(store
        .create_portal_customer("Khach A", &hash, None, None)
        .is_err());
    assert!(store
        .create_portal_customer("khach-b", "plaintext", None, None)
        .is_err());
    // Account-scoped listing sees only its own tokens.
    let (record, _raw) = store
        .create_token(NewToken {
            account_id: Some(customer.account_id.clone()),
            ..NewToken::default()
        })
        .unwrap();
    let (_other, _raw2) = store.create_token(NewToken::default()).unwrap();
    let mine = store
        .list_tokens_for_account(&customer.account_id, true)
        .unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].id, record.id);
    assert_eq!(
        store
            .count_active_tokens_for_account(&customer.account_id)
            .unwrap(),
        1
    );
    assert!(store
        .list_domains_for_account(&customer.account_id, true)
        .unwrap()
        .is_empty());
}
