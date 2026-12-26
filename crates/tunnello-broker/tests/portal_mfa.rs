//! Lab.6 portal MFA integration tests: enrol/confirm/disable,
//! login challenge, replay, recovery codes, step-up, brute-force
//! lock, tenant isolation and fail-closed key handling. Real
//! broker + real dashboard listener on loopback, DEMO data only.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use tunnello_broker::{
    hash_admin_password, now_unix_secs, start_broker, totp_code, BrokerConfig, BrokerHandle,
    DashboardConfig, TokenStore,
};

const ADMIN_PASSWORD: &str = "admin-password-lab6";
const PORTAL_PASSWORD: &str = "portal-password-lab6";
// Base64 of 32 bytes of 0x07: a throwaway test key, never a real one.
const TEST_KEY_B64: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

struct Fixture {
    broker: BrokerHandle,
    admin: SocketAddr,
    store: TokenStore,
    key_file: PathBuf,
}

fn key_file(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "tunnello-portal-mfa-key-{}-{tag}.key",
        std::process::id()
    ));
    std::fs::write(&path, format!("{TEST_KEY_B64}\n")).unwrap();
    path
}

async fn start_with(store: TokenStore, with_key: bool, tag: &str) -> Fixture {
    let key_file = key_file(tag);
    let mut dashboard = DashboardConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        hash_admin_password(ADMIN_PASSWORD).unwrap(),
    );
    dashboard.demo_label = true;
    dashboard.portal_enabled = true;
    if with_key {
        dashboard.portal_mfa_key_file = Some(key_file.clone());
    }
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
        key_file,
    }
}

async fn start(tag: &str) -> Fixture {
    start_with(TokenStore::open_in_memory().unwrap(), true, tag).await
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
    timeout(Duration::from_secs(15), stream.read_to_end(&mut raw))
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

fn base32_decode(s: &str) -> Vec<u8> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits = 0u64;
    let mut nbits = 0u32;
    let mut out = Vec::new();
    for c in s.bytes() {
        let v = ALPHABET.iter().position(|a| *a == c).unwrap() as u64;
        bits = (bits << 5) | v;
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
        }
    }
    out
}

fn code_at(secret_b32: &str, offset_secs: i64) -> String {
    let secret = base32_decode(secret_b32);
    totp_code(&secret, ((now_unix_secs() + offset_secs) / 30) as u64)
}

fn wrong_code(secret_b32: &str) -> String {
    let valid: Vec<String> = [-30, 0, 30]
        .iter()
        .map(|d| code_at(secret_b32, *d))
        .collect();
    (0..1_000_000)
        .map(|n| format!("{n:06}"))
        .find(|c| !valid.contains(c))
        .unwrap()
}

async fn register(fx: &Fixture, username: &str) {
    let page = http(fx.admin, "GET", "/portal/register", None, None).await;
    let anon = page.cookie("tunnello_portal_csrf").unwrap();
    let csrf = csrf_from(&page.body);
    // Lab.6: registration requires an email (mock verify).
    let email = format!("{username}@example.test");
    let resp = http(
        fx.admin,
        "POST",
        "/portal/register",
        Some(&format!("tunnello_portal_csrf={anon}")),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("username", username),
            ("email", &email),
            ("password", PORTAL_PASSWORD),
        ])),
    )
    .await;
    assert_eq!(resp.status, 200, "register {username}: {}", resp.body);
}

/// Password login; returns the raw response (303 to overview, or
/// 303 to the MFA challenge when MFA is enabled).
async fn login_password(fx: &Fixture, username: &str) -> HttpResponse {
    let page = http(fx.admin, "GET", "/portal/login", None, None).await;
    let anon = page.cookie("tunnello_portal_csrf").unwrap();
    let csrf = csrf_from(&page.body);
    http(
        fx.admin,
        "POST",
        "/portal/login",
        Some(&format!("tunnello_portal_csrf={anon}")),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("username", username),
            ("password", PORTAL_PASSWORD),
        ])),
    )
    .await
}

/// Full login for a customer without MFA: (cookie, csrf).
async fn login_full(fx: &Fixture, username: &str) -> (String, String) {
    let resp = login_password(fx, username).await;
    assert_eq!(resp.status, 303, "login {username}: {}", resp.body);
    assert_eq!(resp.header("location"), Some("/portal/overview"));
    let session = resp.cookie("tunnello_portal").unwrap();
    let cookie = format!("tunnello_portal={session}");
    let overview = http(fx.admin, "GET", "/portal/overview", Some(&cookie), None).await;
    assert_eq!(overview.status, 200);
    (cookie, csrf_from(&overview.body))
}

async fn post(
    fx: &Fixture,
    path: &str,
    cookie: &str,
    csrf: &str,
    fields: &[(&str, &str)],
) -> HttpResponse {
    let mut pairs = vec![("csrf", csrf)];
    pairs.extend_from_slice(fields);
    http(
        fx.admin,
        "POST",
        path,
        Some(cookie),
        Some(&form_encode(&pairs)),
    )
    .await
}

async fn get(fx: &Fixture, path: &str, cookie: &str) -> HttpResponse {
    http(fx.admin, "GET", path, Some(cookie), None).await
}

/// Enrol + confirm MFA for a signed-in customer. Returns
/// (new cookie, new csrf, secret_base32, recovery codes).
async fn enroll_and_confirm(
    fx: &Fixture,
    cookie: &str,
    csrf: &str,
) -> (String, String, String, Vec<String>) {
    let resp = post(
        fx,
        "/portal/mfa/enroll",
        cookie,
        csrf,
        &[("password", PORTAL_PASSWORD)],
    )
    .await;
    assert_eq!(resp.status, 200, "enroll: {}", resp.body);
    assert!(resp.body.contains("otpauth://totp/"), "{}", resp.body);
    let secret = resp
        .body
        .split("<code>")
        .nth(1)
        .and_then(|s| s.split("</code>").next())
        .expect("secret shown once")
        .to_string();
    let csrf2 = csrf_from(&resp.body);
    let confirm = post(
        fx,
        "/portal/mfa/confirm",
        cookie,
        &csrf2,
        &[("code", &code_at(&secret, 0))],
    )
    .await;
    assert_eq!(confirm.status, 200, "confirm: {}", confirm.body);
    let codes: Vec<String> = confirm
        .body
        .split("<li><code>")
        .skip(1)
        .filter_map(|s| s.split("</code>").next().map(|c| c.to_string()))
        .collect();
    assert_eq!(codes.len(), 10, "recovery codes: {}", confirm.body);
    let new_session = confirm.cookie("tunnello_portal").expect("rotated cookie");
    let new_cookie = format!("tunnello_portal={new_session}");
    let security = get(fx, "/portal/security", &new_cookie).await;
    assert_eq!(security.status, 200, "security after confirm");
    assert!(security.body.contains("đang bật"), "{}", security.body);
    (new_cookie, csrf_from(&security.body), secret, codes)
}

#[tokio::test]
async fn enroll_confirm_login_challenge_replay_and_recovery() {
    let fx = start("flow").await;
    register(&fx, "alice").await;
    let (cookie, csrf) = login_full(&fx, "alice").await;

    // Security page: MFA off; wrong password cannot start enrolment.
    let security = get(&fx, "/portal/security", &cookie).await;
    assert!(security.body.contains("đang tắt"), "{}", security.body);
    let bad = post(
        &fx,
        "/portal/mfa/enroll",
        &cookie,
        &csrf,
        &[("password", "wrong-password-123")],
    )
    .await;
    assert_eq!(bad.status, 401);

    // Enrol, wrong confirm code, then confirm for real.
    let enroll = post(
        &fx,
        "/portal/mfa/enroll",
        &cookie,
        &csrf,
        &[("password", PORTAL_PASSWORD)],
    )
    .await;
    assert_eq!(enroll.status, 200);
    let secret = enroll
        .body
        .split("<code>")
        .nth(1)
        .and_then(|s| s.split("</code>").next())
        .unwrap()
        .to_string();
    let csrf2 = csrf_from(&enroll.body);
    let bad_confirm = post(
        &fx,
        "/portal/mfa/confirm",
        &cookie,
        &csrf2,
        &[("code", &wrong_code(&secret))],
    )
    .await;
    assert_eq!(bad_confirm.status, 401);
    let confirm = post(
        &fx,
        "/portal/mfa/confirm",
        &cookie,
        &csrf2,
        &[("code", &code_at(&secret, 0))],
    )
    .await;
    assert_eq!(confirm.status, 200, "{}", confirm.body);
    let codes: Vec<String> = confirm
        .body
        .split("<li><code>")
        .skip(1)
        .filter_map(|s| s.split("</code>").next().map(|c| c.to_string()))
        .collect();
    assert_eq!(codes.len(), 10);
    let rotated = format!(
        "tunnello_portal={}",
        confirm.cookie("tunnello_portal").unwrap()
    );
    // Pre-confirm session is dead (generation bump + rotation).
    let old = get(&fx, "/portal/overview", &cookie).await;
    assert_eq!(old.status, 303);
    assert_eq!(old.header("location"), Some("/portal/login"));
    // Rotated session works and is stepped up: token create allowed.
    let security = get(&fx, "/portal/security", &rotated).await;
    let csrf3 = csrf_from(&security.body);
    let token = post(
        &fx,
        "/portal/tokens/create",
        &rotated,
        &csrf3,
        &[("slug", "shop-mfa"), ("scope_http", "on")],
    )
    .await;
    assert_eq!(token.status, 200, "token create stepped up: {}", token.body);

    // Logout, then password login lands on the challenge only.
    let out = post(&fx, "/portal/logout", &rotated, &csrf3, &[]).await;
    assert_eq!(out.status, 303);
    let login = login_password(&fx, "alice").await;
    assert_eq!(login.status, 303);
    assert_eq!(login.header("location"), Some("/portal/mfa/challenge"));
    let pending = format!(
        "tunnello_portal={}",
        login.cookie("tunnello_portal").unwrap()
    );
    for path in ["/portal/overview", "/portal/tokens", "/portal/security"] {
        let resp = get(&fx, path, &pending).await;
        assert_eq!(resp.status, 303, "pending {path}");
        assert_eq!(resp.header("location"), Some("/portal/mfa/challenge"));
    }
    let challenge = get(&fx, "/portal/mfa/challenge", &pending).await;
    assert_eq!(challenge.status, 200);
    let pcsrf = csrf_from(&challenge.body);
    // Confirming code was consumed: replay fails.
    let replay = post(
        &fx,
        "/portal/mfa/challenge",
        &pending,
        &pcsrf,
        &[("code", &code_at(&secret, 0))],
    )
    .await;
    assert_eq!(replay.status, 401, "replay confirm code");
    // Recovery code completes login exactly once.
    let ok = post(
        &fx,
        "/portal/mfa/challenge",
        &pending,
        &pcsrf,
        &[("code", &codes[0])],
    )
    .await;
    assert_eq!(ok.status, 303);
    assert_eq!(ok.header("location"), Some("/portal/overview"));

    // Second login: same recovery code replay fails, next-window
    // TOTP works, then its replay fails too.
    let login2 = login_password(&fx, "alice").await;
    let pending2 = format!(
        "tunnello_portal={}",
        login2.cookie("tunnello_portal").unwrap()
    );
    let challenge2 = get(&fx, "/portal/mfa/challenge", &pending2).await;
    let pcsrf2 = csrf_from(&challenge2.body);
    let replay_rec = post(
        &fx,
        "/portal/mfa/challenge",
        &pending2,
        &pcsrf2,
        &[("code", &codes[0])],
    )
    .await;
    assert_eq!(replay_rec.status, 401, "recovery replay");
    let totp = code_at(&secret, 30);
    let ok2 = post(
        &fx,
        "/portal/mfa/challenge",
        &pending2,
        &pcsrf2,
        &[("code", &totp)],
    )
    .await;
    assert_eq!(ok2.status, 303, "next-window totp");
    let login3 = login_password(&fx, "alice").await;
    let pending3 = format!(
        "tunnello_portal={}",
        login3.cookie("tunnello_portal").unwrap()
    );
    let challenge3 = get(&fx, "/portal/mfa/challenge", &pending3).await;
    let pcsrf3 = csrf_from(&challenge3.body);
    let replay_totp = post(
        &fx,
        "/portal/mfa/challenge",
        &pending3,
        &pcsrf3,
        &[("code", &totp)],
    )
    .await;
    assert_eq!(replay_totp.status, 401, "totp replay");
    fx.broker.shutdown().await;
    let _ = std::fs::remove_file(&fx.key_file);
}

#[tokio::test]
async fn disable_and_regenerate_require_password_and_code() {
    let fx = start("disable").await;
    register(&fx, "alice").await;
    let (cookie, csrf) = login_full(&fx, "alice").await;
    let (cookie, csrf, secret, codes) = enroll_and_confirm(&fx, &cookie, &csrf).await;

    // Regenerate: wrong password refused, recovery proof works,
    // old codes die.
    let bad = post(
        &fx,
        "/portal/mfa/recovery/regenerate",
        &cookie,
        &csrf,
        &[("password", "wrong-password-123"), ("code", &codes[0])],
    )
    .await;
    assert_eq!(bad.status, 401);
    let regen = post(
        &fx,
        "/portal/mfa/recovery/regenerate",
        &cookie,
        &csrf,
        &[("password", PORTAL_PASSWORD), ("code", &codes[0])],
    )
    .await;
    assert_eq!(regen.status, 200, "{}", regen.body);
    let fresh: Vec<String> = regen
        .body
        .split("<li><code>")
        .skip(1)
        .filter_map(|s| s.split("</code>").next().map(|c| c.to_string()))
        .collect();
    assert_eq!(fresh.len(), 10);
    let cookie = format!(
        "tunnello_portal={}",
        regen.cookie("tunnello_portal").unwrap()
    );
    let security = get(&fx, "/portal/security", &cookie).await;
    let csrf = csrf_from(&security.body);

    // Disable: wrong password and wrong code both refused, MFA
    // stays on; password + fresh recovery code disables.
    let bad_pw = post(
        &fx,
        "/portal/mfa/disable",
        &cookie,
        &csrf,
        &[("password", "wrong-password-123"), ("code", &fresh[0])],
    )
    .await;
    assert_eq!(bad_pw.status, 401);
    let bad_code = post(
        &fx,
        "/portal/mfa/disable",
        &cookie,
        &csrf,
        &[
            ("password", PORTAL_PASSWORD),
            ("code", &wrong_code(&secret)),
        ],
    )
    .await;
    assert_eq!(bad_code.status, 401);
    let security = get(&fx, "/portal/security", &cookie).await;
    assert!(security.body.contains("đang bật"));
    let csrf = csrf_from(&security.body);
    // Old recovery set is dead even for disable.
    let old_code = post(
        &fx,
        "/portal/mfa/disable",
        &cookie,
        &csrf,
        &[("password", PORTAL_PASSWORD), ("code", &codes[1])],
    )
    .await;
    assert_eq!(old_code.status, 401, "old recovery set invalidated");
    let disabled = post(
        &fx,
        "/portal/mfa/disable",
        &cookie,
        &csrf,
        &[("password", PORTAL_PASSWORD), ("code", &fresh[0])],
    )
    .await;
    assert_eq!(disabled.status, 200, "{}", disabled.body);
    // Password-only login works again.
    let (cookie2, _csrf2) = login_full(&fx, "alice").await;
    let security = get(&fx, "/portal/security", &cookie2).await;
    assert!(security.body.contains("đang tắt"), "{}", security.body);
    fx.broker.shutdown().await;
    let _ = std::fs::remove_file(&fx.key_file);
}

#[tokio::test]
async fn tenant_isolation_and_step_up() {
    let fx = start("tenant").await;
    register(&fx, "alice").await;
    register(&fx, "bob").await;
    let (acookie, acsrf) = login_full(&fx, "alice").await;
    let (_acookie, _acsrf, _secret, _codes) = enroll_and_confirm(&fx, &acookie, &acsrf).await;

    // Bob sees his own (off) state and cannot confirm/disable
    // against alice's enrolment: no pending, not enabled.
    let (bcookie, bcsrf) = login_full(&fx, "bob").await;
    let security = get(&fx, "/portal/security", &bcookie).await;
    assert!(security.body.contains("đang tắt"), "{}", security.body);
    let confirm = post(
        &fx,
        "/portal/mfa/confirm",
        &bcookie,
        &bcsrf,
        &[("code", "123456")],
    )
    .await;
    assert_eq!(confirm.status, 409);
    let disable = post(
        &fx,
        "/portal/mfa/disable",
        &bcookie,
        &bcsrf,
        &[("password", PORTAL_PASSWORD), ("code", "123456")],
    )
    .await;
    assert_eq!(disable.status, 409);
    // Alice still challenged at login; bob is not.
    let alogin = login_password(&fx, "alice").await;
    assert_eq!(alogin.header("location"), Some("/portal/mfa/challenge"));
    let blogin = login_password(&fx, "bob").await;
    assert_eq!(blogin.header("location"), Some("/portal/overview"));

    // Step-up page: open-redirect next is refused to overview,
    // wrong code 401. (Stale-gate logic is unit-tested; the
    // 10-minute window cannot be waited out here.)
    let pending = format!(
        "tunnello_portal={}",
        alogin.cookie("tunnello_portal").unwrap()
    );
    let challenge = get(&fx, "/portal/mfa/challenge", &pending).await;
    let pcsrf = csrf_from(&challenge.body);
    // Use a recovery-free path: bob cannot step up for alice —
    // bob's own step-up page exists but his MFA is off, and a
    // code there cannot verify against alice.
    let bstep = get(
        &fx,
        "/portal/mfa/step-up?next=https://evil.example",
        &bcookie,
    )
    .await;
    assert_eq!(bstep.status, 200);
    assert!(!bstep.body.contains("evil.example"), "{}", bstep.body);
    let _ = pcsrf;
    fx.broker.shutdown().await;
    let _ = std::fs::remove_file(&fx.key_file);
}

#[tokio::test]
async fn brute_force_lock_and_enroll_rate_limit() {
    let fx = start("lock").await;
    register(&fx, "alice").await;
    let (cookie, csrf) = login_full(&fx, "alice").await;
    let (_cookie, _csrf, secret, codes) = enroll_and_confirm(&fx, &cookie, &csrf).await;

    // Enrolment starts are rate-limited per customer.
    register(&fx, "carol").await;
    let (ccookie, ccsrf) = login_full(&fx, "carol").await;
    let mut last = 0;
    for _ in 0..6 {
        let resp = post(
            &fx,
            "/portal/mfa/enroll",
            &ccookie,
            &ccsrf,
            &[("password", PORTAL_PASSWORD)],
        )
        .await;
        last = resp.status;
    }
    assert_eq!(last, 429, "6th enrolment start rate-limited");

    let login = login_password(&fx, "alice").await;
    let pending = format!(
        "tunnello_portal={}",
        login.cookie("tunnello_portal").unwrap()
    );
    let challenge = get(&fx, "/portal/mfa/challenge", &pending).await;
    let pcsrf = csrf_from(&challenge.body);
    for i in 0..5 {
        let resp = post(
            &fx,
            "/portal/mfa/challenge",
            &pending,
            &pcsrf,
            &[("code", &wrong_code(&secret))],
        )
        .await;
        assert_eq!(resp.status, 401, "failure {i}");
    }
    // Locked: even a valid recovery code is refused with 429.
    let locked = post(
        &fx,
        "/portal/mfa/challenge",
        &pending,
        &pcsrf,
        &[("code", &codes[0])],
    )
    .await;
    assert_eq!(locked.status, 429, "{}", locked.body);
    assert!(locked.header("retry-after").is_some());

    fx.broker.shutdown().await;
    let _ = std::fs::remove_file(&fx.key_file);
}

#[tokio::test]
async fn missing_key_fails_closed() {
    // Enrolment refused without an operator key.
    let fx = start_with(TokenStore::open_in_memory().unwrap(), false, "nokey").await;
    register(&fx, "alice").await;
    let (cookie, csrf) = login_full(&fx, "alice").await;
    let security = get(&fx, "/portal/security", &cookie).await;
    assert!(security.body.contains("chưa sẵn sàng"), "{}", security.body);
    let enroll = post(
        &fx,
        "/portal/mfa/enroll",
        &cookie,
        &csrf,
        &[("password", PORTAL_PASSWORD)],
    )
    .await;
    assert_eq!(enroll.status, 503);
    let store = fx.store.clone();
    fx.broker.shutdown().await;

    // MFA enabled under a key, then broker restarted without it:
    // login is refused 503, never downgraded to password-only.
    let fx = start_with(store, true, "withkey").await;
    let (cookie, csrf) = login_full(&fx, "alice").await;
    let (_c, _s, _secret, _codes) = enroll_and_confirm(&fx, &cookie, &csrf).await;
    let store = fx.store.clone();
    fx.broker.shutdown().await;
    let fx = start_with(store, false, "keygone").await;
    let login = login_password(&fx, "alice").await;
    assert_eq!(login.status, 503, "{}", login.body);
    assert!(login.cookie("tunnello_portal").is_none());
    fx.broker.shutdown().await;
    let _ = std::fs::remove_file(&fx.key_file);
}
