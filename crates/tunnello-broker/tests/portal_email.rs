//! Lab.6 portal email verification + password reset tests
//! (staging, MOCK mail only): single-use hashed tokens, short
//! expiry, supersede-on-reissue, anti-enumeration forgot/register,
//! rate limits, session revocation on reset, audit without token
//! or full email, and the schema v7→v8 migration. Real broker +
//! real dashboard listener on loopback, DEMO data, `.test` mail.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use tunnello_broker::{
    hash_admin_password, normalize_portal_email, start_broker, BrokerConfig, BrokerHandle,
    DashboardConfig, MockSmtpTransport, PortalEmailTokenKind, TokenStore, SCHEMA_VERSION,
};

const ADMIN_PASSWORD: &str = "admin-password-123";
const PORTAL_PASSWORD: &str = "portal-password-123";
const NEW_PASSWORD: &str = "new-portal-password-456";

struct Fixture {
    broker: BrokerHandle,
    admin: SocketAddr,
    store: TokenStore,
    mailer: Arc<MockSmtpTransport>,
}

async fn start(portal_enabled: bool) -> Fixture {
    let store = TokenStore::open_in_memory().expect("store");
    let mailer = Arc::new(MockSmtpTransport::in_memory());
    let mut dashboard = DashboardConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        hash_admin_password(ADMIN_PASSWORD).unwrap(),
    );
    dashboard.demo_label = true;
    dashboard.portal_enabled = portal_enabled;
    dashboard.portal_mock_mailer = Some(mailer.clone());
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
        mailer,
    }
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

/// GET a public form page and POST it back with the anon CSRF pair.
async fn public_post(fx: &Fixture, path: &str, fields: &[(&str, &str)]) -> HttpResponse {
    let page = http(fx.admin, "GET", path, None, None).await;
    assert_eq!(page.status, 200, "GET {path}");
    let anon = page.cookie("tunnello_portal_csrf").expect("anon csrf");
    let csrf = csrf_from(&page.body);
    let mut pairs: Vec<(&str, &str)> = vec![("csrf", &csrf)];
    pairs.extend_from_slice(fields);
    http(
        fx.admin,
        "POST",
        path,
        Some(&format!("tunnello_portal_csrf={anon}")),
        Some(&form_encode(&pairs)),
    )
    .await
}

async fn register(fx: &Fixture, username: &str, email: &str, password: &str) -> HttpResponse {
    public_post(
        fx,
        "/portal/register",
        &[
            ("username", username),
            ("email", email),
            ("password", password),
        ],
    )
    .await
}

/// Mail is handed to the mock detached; poll briefly for capture.
async fn wait_mail(fx: &Fixture, count: usize) -> Vec<tunnello_broker::OutboundMail> {
    for _ in 0..100 {
        let captured = fx.mailer.captured();
        if captured.len() >= count {
            return captured;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "expected {count} mock mails, got {}",
        fx.mailer.captured().len()
    );
}

fn token_from_mail(body: &str, kind: &str) -> String {
    let marker = format!("/portal/{kind}?token=");
    let start = body.find(&marker).expect("token link in mail") + marker.len();
    let token: String = body[start..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    assert_eq!(token.len(), 64, "256-bit hex token");
    token
}

/// POST a mailed link the way a browser would: GET the confirm
/// page (must not consume), then POST with its CSRF pair.
async fn submit_link(
    fx: &Fixture,
    kind: &str,
    token: &str,
    password: Option<&str>,
) -> HttpResponse {
    let page = http(
        fx.admin,
        "GET",
        &format!("/portal/{kind}?token={token}"),
        None,
        None,
    )
    .await;
    assert_eq!(page.status, 200, "GET /portal/{kind}");
    let anon = page.cookie("tunnello_portal_csrf").expect("anon csrf");
    let csrf = csrf_from(&page.body);
    let mut pairs: Vec<(&str, &str)> = vec![("csrf", &csrf), ("token", token)];
    if let Some(password) = password {
        pairs.push(("password", password));
    }
    http(
        fx.admin,
        "POST",
        &format!("/portal/{kind}"),
        Some(&format!("tunnello_portal_csrf={anon}")),
        Some(&form_encode(&pairs)),
    )
    .await
}

async fn portal_login(
    fx: &Fixture,
    username: &str,
    password: &str,
) -> Result<String, HttpResponse> {
    let resp = public_post(
        fx,
        "/portal/login",
        &[("username", username), ("password", password)],
    )
    .await;
    if resp.status == 303 {
        let session = resp.cookie("tunnello_portal").expect("session cookie");
        Ok(format!("tunnello_portal={session}"))
    } else {
        Err(resp)
    }
}

async fn register_and_verify(fx: &Fixture, username: &str, email: &str) {
    let before = fx.mailer.captured().len();
    let resp = register(fx, username, email, PORTAL_PASSWORD).await;
    assert_eq!(resp.status, 200, "register {username}");
    let mails = wait_mail(fx, before + 1).await;
    let token = token_from_mail(&mails.last().unwrap().body, "verify");
    let resp = submit_link(fx, "verify", &token, None).await;
    assert_eq!(resp.status, 200, "verify {username}");
    assert!(
        fx.store
            .get_portal_customer(username)
            .unwrap()
            .unwrap()
            .email_verified_at
            .is_some(),
        "{username} verified"
    );
}

fn assert_audit_clean(fx: &Fixture, secrets: &[&str]) {
    for entry in fx.store.list_audit(200).unwrap() {
        for secret in secrets {
            assert!(
                !entry.detail.contains(secret) && !entry.event.contains(secret),
                "audit {} leaks {secret:?}: {}",
                entry.event,
                entry.detail
            );
        }
    }
}

#[tokio::test]
async fn verify_mail_single_use_and_get_never_consumes() {
    let fx = start(true).await;
    let resp = register(&fx, "khach-a", "Khach-A@Example.Test", PORTAL_PASSWORD).await;
    assert_eq!(resp.status, 200);
    let mails = wait_mail(&fx, 1).await;
    assert_eq!(mails[0].to, "khach-a@example.test", "normalized recipient");
    let token = token_from_mail(&mails[0].body, "verify");
    let customer = fx.store.get_portal_customer("khach-a").unwrap().unwrap();
    assert_eq!(customer.email.as_deref(), Some("khach-a@example.test"));
    assert!(customer.email_verified_at.is_none());

    // Scanner-style prefetch: GET renders the confirm page and
    // must not consume or verify anything.
    let page = http(
        fx.admin,
        "GET",
        &format!("/portal/verify?token={token}"),
        None,
        None,
    )
    .await;
    assert_eq!(page.status, 200);
    assert!(fx
        .store
        .get_portal_customer("khach-a")
        .unwrap()
        .unwrap()
        .email_verified_at
        .is_none());

    // POST without CSRF is refused and does not consume.
    let resp = http(
        fx.admin,
        "POST",
        "/portal/verify",
        None,
        Some(&form_encode(&[("token", &token)])),
    )
    .await;
    assert_eq!(resp.status, 403);
    assert!(fx
        .store
        .get_portal_customer("khach-a")
        .unwrap()
        .unwrap()
        .email_verified_at
        .is_none());

    let resp = submit_link(&fx, "verify", &token, None).await;
    assert_eq!(resp.status, 200);
    assert!(
        resp.body.contains("Email đã được xác minh"),
        "{}",
        resp.body
    );
    assert!(fx
        .store
        .get_portal_customer("khach-a")
        .unwrap()
        .unwrap()
        .email_verified_at
        .is_some());

    // Replay: same generic failure as an unknown token.
    let replay = submit_link(&fx, "verify", &token, None).await;
    let unknown = submit_link(&fx, "verify", &"0".repeat(64), None).await;
    assert_eq!(replay.status, 400);
    assert_eq!(unknown.status, 400);
    assert!(replay.body.contains("không còn hiệu lực"));
    assert!(unknown.body.contains("không còn hiệu lực"));

    assert_audit_clean(
        &fx,
        &[&token, "khach-a@example.test", "Khach-A@Example.Test"],
    );
    assert!(fx
        .store
        .list_audit(200)
        .unwrap()
        .iter()
        .any(|e| e.event == "portal_email_verified"));
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn duplicate_registration_identical_and_sends_no_mail() {
    let fx = start(true).await;
    let first = register(&fx, "khach-a", "a@example.test", PORTAL_PASSWORD).await;
    assert_eq!(first.status, 200);
    wait_mail(&fx, 1).await;

    // Duplicate username (new email) and duplicate email (new
    // username): identical status/notice, no account, no mail.
    let dup_user = register(&fx, "khach-a", "other@example.test", NEW_PASSWORD).await;
    let dup_email = register(&fx, "khach-b", "a@example.test", NEW_PASSWORD).await;
    for dup in [&dup_user, &dup_email] {
        assert_eq!(dup.status, first.status);
        assert!(dup.body.contains("Nếu thông tin hợp lệ"), "{}", dup.body);
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(fx.mailer.captured().len(), 1, "duplicates send no mail");
    assert!(fx.store.get_portal_customer("khach-b").unwrap().is_none());
    assert_eq!(fx.store.list_accounts().unwrap().len(), 1);

    // Malformed email: format error, no account, no mail.
    let bad = register(&fx, "khach-c", "not-an-email", PORTAL_PASSWORD).await;
    assert_eq!(bad.status, 400);
    assert!(fx.store.get_portal_customer("khach-c").unwrap().is_none());
    assert_eq!(fx.mailer.captured().len(), 1);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn forgot_indistinguishable_and_reset_revokes_sessions() {
    let fx = start(true).await;
    register_and_verify(&fx, "khach-a", "a@example.test").await;
    // An unverified account whose mailbox must never get reset mail.
    let resp = register(&fx, "khach-b", "b@example.test", PORTAL_PASSWORD).await;
    assert_eq!(resp.status, 200);
    wait_mail(&fx, 2).await;

    let session = portal_login(&fx, "khach-a", PORTAL_PASSWORD)
        .await
        .expect("login before reset");
    let overview = http(fx.admin, "GET", "/portal/overview", Some(&session), None).await;
    assert_eq!(overview.status, 200);

    let known = public_post(&fx, "/portal/forgot", &[("email", "a@example.test")]).await;
    let mails = wait_mail(&fx, 3).await;
    let reset_token = token_from_mail(&mails[2].body, "reset");
    assert_eq!(mails[2].to, "a@example.test");

    // Unknown, unverified and malformed: identical response, no mail.
    for email in ["nobody@example.test", "b@example.test", "not-an-email"] {
        let resp = public_post(&fx, "/portal/forgot", &[("email", email)]).await;
        assert_eq!(resp.status, known.status, "{email}");
        assert!(
            resp.body
                .contains("Nếu email này gắn với một tài khoản đã xác minh"),
            "{email}: {}",
            resp.body
        );
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        fx.mailer.captured().len(),
        3,
        "only the verified mailbox got mail"
    );

    // A too-short password does not burn the token.
    let resp = submit_link(&fx, "reset", &reset_token, Some("short")).await;
    assert_eq!(resp.status, 400);

    let resp = submit_link(&fx, "reset", &reset_token, Some(NEW_PASSWORD)).await;
    assert_eq!(resp.status, 200);
    assert!(
        resp.body.contains("Mật khẩu đã được đặt lại"),
        "{}",
        resp.body
    );

    // Every live session is revoked; old password is dead.
    let overview = http(fx.admin, "GET", "/portal/overview", Some(&session), None).await;
    assert_eq!(overview.status, 303, "old session revoked");
    assert!(portal_login(&fx, "khach-a", PORTAL_PASSWORD).await.is_err());
    assert!(portal_login(&fx, "khach-a", NEW_PASSWORD).await.is_ok());

    // Replay of the reset link: generic failure, password unchanged.
    let replay = submit_link(&fx, "reset", &reset_token, Some(PORTAL_PASSWORD)).await;
    assert_eq!(replay.status, 400);
    assert!(replay.body.contains("không còn hiệu lực"));
    assert!(portal_login(&fx, "khach-a", NEW_PASSWORD).await.is_ok());

    assert_audit_clean(&fx, &[&reset_token, "a@example.test", NEW_PASSWORD]);
    assert!(fx
        .store
        .list_audit(200)
        .unwrap()
        .iter()
        .any(|e| e.event == "portal_password_reset"));
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn forgot_rate_limited_per_mailbox_without_changing_response() {
    let fx = start(true).await;
    register_and_verify(&fx, "khach-a", "a@example.test").await;
    // 3 mails per mailbox per hour in total: the registration
    // verify mail already used one slot (lab.6 pentest), so only
    // 2 reset mails issue; later requests answer identically but
    // issue nothing.
    let mut last_status = 0;
    for i in 0..4 {
        let resp = public_post(&fx, "/portal/forgot", &[("email", "a@example.test")]).await;
        assert_eq!(resp.status, 200, "forgot {i}");
        assert!(resp.body.contains("Nếu email này gắn với"));
        last_status = resp.status;
    }
    assert_eq!(last_status, 200);
    tokio::time::sleep(Duration::from_millis(200)).await;
    // 1 verify + exactly 2 reset mails = the 3/hour mailbox cap.
    assert_eq!(fx.mailer.captured().len(), 3);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn resend_supersedes_and_email_change_reverifies() {
    let fx = start(true).await;
    let resp = register(&fx, "khach-a", "a@example.test", PORTAL_PASSWORD).await;
    assert_eq!(resp.status, 200);
    let mails = wait_mail(&fx, 1).await;
    let first_token = token_from_mail(&mails[0].body, "verify");
    register(&fx, "khach-b", "b@example.test", PORTAL_PASSWORD).await;
    wait_mail(&fx, 2).await;

    let session = portal_login(&fx, "khach-a", PORTAL_PASSWORD)
        .await
        .expect("login unverified (staging, mock mail)");
    let overview = http(fx.admin, "GET", "/portal/overview", Some(&session), None).await;
    assert_eq!(overview.status, 200);
    assert!(overview.body.contains("Chưa xác minh"), "{}", overview.body);
    let csrf = csrf_from(&overview.body);

    // Resend: new link supersedes the first.
    let resp = http(
        fx.admin,
        "POST",
        "/portal/email/resend",
        Some(&session),
        Some(&form_encode(&[("csrf", &csrf)])),
    )
    .await;
    assert_eq!(resp.status, 200);
    let mails = wait_mail(&fx, 3).await;
    let second_token = token_from_mail(&mails[2].body, "verify");
    assert_ne!(first_token, second_token);
    let stale = submit_link(&fx, "verify", &first_token, None).await;
    assert_eq!(stale.status, 400, "superseded link is dead");
    let resp = submit_link(&fx, "verify", &second_token, None).await;
    assert_eq!(resp.status, 200);

    // Changing to another customer's email: generic refusal.
    let overview = http(fx.admin, "GET", "/portal/overview", Some(&session), None).await;
    let csrf = csrf_from(&overview.body);
    let resp = http(
        fx.admin,
        "POST",
        "/portal/email",
        Some(&session),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("email", "b@example.test"),
        ])),
    )
    .await;
    assert_eq!(resp.status, 400);
    assert!(resp.body.contains("chưa dùng được"), "{}", resp.body);

    // Changing to a fresh email resets verification and mails it.
    let overview = http(fx.admin, "GET", "/portal/overview", Some(&session), None).await;
    let csrf = csrf_from(&overview.body);
    let resp = http(
        fx.admin,
        "POST",
        "/portal/email",
        Some(&session),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("email", "a2@example.test"),
        ])),
    )
    .await;
    assert_eq!(resp.status, 200);
    let mails = wait_mail(&fx, 4).await;
    assert_eq!(mails[3].to, "a2@example.test");
    let customer = fx.store.get_portal_customer("khach-a").unwrap().unwrap();
    assert_eq!(customer.email.as_deref(), Some("a2@example.test"));
    assert!(customer.email_verified_at.is_none(), "change unverifies");
    // The old mailbox no longer resolves to the account.
    assert!(fx
        .store
        .get_portal_customer_by_email("a@example.test")
        .unwrap()
        .is_none());
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn email_routes_are_404_when_portal_off() {
    let fx = start(false).await;
    for path in ["/portal/forgot", "/portal/verify", "/portal/reset"] {
        let resp = http(fx.admin, "GET", path, None, None).await;
        assert_eq!(resp.status, 404, "{path}");
    }
    fx.broker.shutdown().await;
}

// -- Store-level token contract ------------------------------------

fn fake_hash(n: u64) -> String {
    format!("{n:064x}")
}

fn store_with_customer(email: Option<&str>) -> TokenStore {
    let store = TokenStore::open_in_memory().unwrap();
    let hash = hash_admin_password(PORTAL_PASSWORD).unwrap();
    store
        .create_portal_customer_with_email("khach-a", &hash, email, None, None)
        .unwrap()
        .expect("created");
    store
}

#[test]
fn store_token_expiry_kind_and_supersede() {
    let store = store_with_customer(Some("a@example.test"));
    let now = 1_800_000_000;

    // Reset issuance refuses an unverified mailbox.
    assert!(!store
        .issue_portal_email_token(
            "khach-a",
            PortalEmailTokenKind::Reset,
            &fake_hash(1),
            1800,
            now
        )
        .unwrap());

    // Expired verify token fails; a live one supersedes it anyway.
    assert!(store
        .issue_portal_email_token(
            "khach-a",
            PortalEmailTokenKind::Verify,
            &fake_hash(2),
            60,
            now
        )
        .unwrap());
    assert!(!store
        .consume_portal_email_verify(&fake_hash(2), now + 61)
        .unwrap());
    assert!(store
        .issue_portal_email_token(
            "khach-a",
            PortalEmailTokenKind::Verify,
            &fake_hash(3),
            3600,
            now
        )
        .unwrap());
    assert!(store
        .issue_portal_email_token(
            "khach-a",
            PortalEmailTokenKind::Verify,
            &fake_hash(4),
            3600,
            now
        )
        .unwrap());
    assert!(
        !store
            .consume_portal_email_verify(&fake_hash(3), now)
            .unwrap(),
        "superseded"
    );
    // Wrong kind: a verify token cannot reset the password.
    let new_hash = hash_admin_password(NEW_PASSWORD).unwrap();
    assert!(!store
        .consume_portal_password_reset(&fake_hash(4), &new_hash, now)
        .unwrap());
    assert!(store
        .consume_portal_email_verify(&fake_hash(4), now)
        .unwrap());
    assert!(!store
        .consume_portal_email_verify(&fake_hash(4), now)
        .unwrap());

    // Reset token cannot verify; consuming it bumps the session
    // generation and kills every other outstanding token.
    let before = store.get_portal_customer("khach-a").unwrap().unwrap();
    assert!(store
        .issue_portal_email_token(
            "khach-a",
            PortalEmailTokenKind::Reset,
            &fake_hash(5),
            1800,
            now
        )
        .unwrap());
    assert!(store
        .issue_portal_email_token(
            "khach-a",
            PortalEmailTokenKind::Verify,
            &fake_hash(6),
            3600,
            now
        )
        .unwrap());
    assert!(!store
        .consume_portal_email_verify(&fake_hash(5), now)
        .unwrap());
    assert!(store
        .consume_portal_password_reset(&fake_hash(5), &new_hash, now)
        .unwrap());
    let after = store.get_portal_customer("khach-a").unwrap().unwrap();
    assert_eq!(after.session_generation, before.session_generation + 1);
    assert_eq!(after.password_hash, new_hash);
    assert!(
        !store
            .consume_portal_email_verify(&fake_hash(6), now)
            .unwrap(),
        "reset kills outstanding verify links"
    );
    assert!(!store
        .consume_portal_password_reset(&fake_hash(5), &new_hash, now)
        .unwrap());
}

#[test]
fn store_disable_and_email_change_kill_tokens() {
    let store = store_with_customer(Some("a@example.test"));
    let now = 1_800_000_000;
    assert!(store
        .issue_portal_email_token(
            "khach-a",
            PortalEmailTokenKind::Verify,
            &fake_hash(1),
            3600,
            now
        )
        .unwrap());
    // Email change kills the outstanding link and unverifies.
    assert!(store
        .set_portal_customer_email("khach-a", "a2@example.test")
        .unwrap());
    assert!(!store
        .consume_portal_email_verify(&fake_hash(1), now)
        .unwrap());
    assert!(store
        .get_portal_customer("khach-a")
        .unwrap()
        .unwrap()
        .email_verified_at
        .is_none());
    // Disable kills tokens and blocks issuance.
    assert!(store
        .issue_portal_email_token(
            "khach-a",
            PortalEmailTokenKind::Verify,
            &fake_hash(2),
            3600,
            now
        )
        .unwrap());
    assert!(store.set_portal_customer_disabled("khach-a", true).unwrap());
    assert!(!store
        .consume_portal_email_verify(&fake_hash(2), now)
        .unwrap());
    assert!(!store
        .issue_portal_email_token(
            "khach-a",
            PortalEmailTokenKind::Verify,
            &fake_hash(3),
            3600,
            now
        )
        .unwrap());
    // Malformed stored hashes are refused, never guessed at.
    assert!(store
        .issue_portal_email_token(
            "khach-a",
            PortalEmailTokenKind::Verify,
            "raw-token",
            3600,
            now
        )
        .is_err());
}

#[test]
fn email_normalization_is_strict() {
    assert_eq!(
        normalize_portal_email("  Khach.A+tag@Example.Test ").as_deref(),
        Some("khach.a+tag@example.test")
    );
    for bad in [
        "",
        "no-at.example.test",
        "a@@example.test",
        "a@example",
        "a@example.t",
        ".a@example.test",
        "a.@example.test",
        "a..b@example.test",
        "a b@example.test",
        "a@example.test\r\nBcc: x@example.test",
        "a@-example.test",
        "a@example-.test",
        "a@exam ple.test",
    ] {
        assert_eq!(normalize_portal_email(bad), None, "{bad:?}");
    }
}

#[test]
fn schema_v7_database_migrates_to_current_with_legacy_customer() {
    assert_eq!(SCHEMA_VERSION, 9);
    let dir = std::env::temp_dir().join(format!(
        "tunnello-portal-email-migration-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("broker.db");
    {
        // Minimal v7 shape: only what the v8 step touches.
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE accounts (id TEXT PRIMARY KEY, label TEXT NOT NULL);
             CREATE TABLE audit_log (
                 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
                 event TEXT NOT NULL, token_id TEXT,
                 detail TEXT NOT NULL DEFAULT '', actor TEXT, actor_role TEXT
             );
             CREATE TABLE portal_customers (
                 username TEXT PRIMARY KEY,
                 password_hash TEXT NOT NULL,
                 account_id TEXT NOT NULL UNIQUE REFERENCES accounts(id),
                 disabled_at INTEGER,
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL,
                 session_generation INTEGER NOT NULL DEFAULT 1
             );
             INSERT INTO accounts VALUES ('acct-legacy', 'portal:khach-cu');
             INSERT INTO portal_customers VALUES
                 ('khach-cu', '$argon2id$legacy', 'acct-legacy', NULL, 1, 1, 1);",
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 7).unwrap();
    }
    let store = TokenStore::open(&path).expect("v7 opens and migrates");
    assert_eq!(store.schema_version().unwrap(), 9);
    let legacy = store.get_portal_customer("khach-cu").unwrap().unwrap();
    assert_eq!(legacy.email, None, "legacy customer has no email yet");
    assert!(legacy.email_verified_at.is_none());
    // The legacy customer can add an email after migration.
    assert!(store
        .set_portal_customer_email("khach-cu", "cu@example.test")
        .unwrap());
    // Pre-migration backup was written next to the database.
    let backups: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".bak-v7-"))
        .collect();
    assert_eq!(backups.len(), 1, "one pre-migration backup");
    let _ = std::fs::remove_dir_all(&dir);
}
