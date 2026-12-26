//! Lab.7 portal passkey integration tests.
//!
//! A virtual authenticator (real ES256 keypair, real CBOR
//! attestation object with fmt=none, real ECDSA assertion
//! signatures) drives the production HTTP routes; verification is
//! the production webauthn-rs path — nothing about signature,
//! challenge, origin or counter checking is mocked. DEMO data only,
//! loopback only. This does NOT prove any real browser/device.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use tunnello_broker::{
    hash_admin_password, now_unix_secs, start_broker, totp_code, BrokerConfig, BrokerHandle,
    DashboardConfig, PortalWebauthnConfig, TokenStore,
};

const ADMIN_PASSWORD: &str = "admin-password-123";
const PORTAL_PASSWORD: &str = "portal-password-123";
const TEST_KEY_B64: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
const RP_ID: &str = "staging.example.test";
const ORIGIN: &str = "https://staging.example.test";

struct Fixture {
    broker: BrokerHandle,
    admin: SocketAddr,
    #[allow(dead_code)]
    store: TokenStore,
    key_file: PathBuf,
}

async fn start(tag: &str, with_passkey: bool) -> Fixture {
    start_with_store(tag, with_passkey, None).await
}

/// Lab.8 restart tests: a second broker over the SAME store
/// (sessions/ceremonies are in-memory and die with the first).
async fn start_with_store(tag: &str, with_passkey: bool, existing: Option<TokenStore>) -> Fixture {
    let key_file = std::env::temp_dir().join(format!(
        "tunnello-portal-passkey-key-{}-{tag}.key",
        std::process::id()
    ));
    std::fs::write(&key_file, format!("{TEST_KEY_B64}\n")).unwrap();
    let store = existing.unwrap_or_else(|| TokenStore::open_in_memory().unwrap());
    let mut dashboard = DashboardConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        hash_admin_password(ADMIN_PASSWORD).unwrap(),
    );
    dashboard.demo_label = true;
    dashboard.portal_enabled = true;
    dashboard.portal_mfa_key_file = Some(key_file.clone());
    if with_passkey {
        dashboard.portal_webauthn = Some(PortalWebauthnConfig {
            rp_id: RP_ID.into(),
            origin: ORIGIN.into(),
        });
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
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).expect("json body")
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

fn code_now(secret_b32: &str) -> String {
    totp_code(&base32_decode(secret_b32), (now_unix_secs() / 30) as u64)
}

async fn register_user(fx: &Fixture, username: &str) {
    let page = http(fx.admin, "GET", "/portal/register", None, None).await;
    let anon = page.cookie("tunnello_portal_csrf").unwrap();
    let csrf = csrf_from(&page.body);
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

/// Login without MFA: (cookie, csrf).
async fn login_full(fx: &Fixture, username: &str) -> (String, String) {
    let resp = login_password(fx, username).await;
    assert_eq!(resp.status, 303, "login {username}: {}", resp.body);
    let session = resp.cookie("tunnello_portal").unwrap();
    let cookie = format!("tunnello_portal={session}");
    let overview = get(fx, "/portal/overview", &cookie).await;
    assert_eq!(overview.status, 200);
    (cookie, csrf_from(&overview.body))
}

/// Enrol+confirm TOTP; returns (cookie, csrf, secret, recovery).
async fn enroll_totp(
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
    assert_eq!(resp.status, 200, "totp enroll: {}", resp.body);
    let secret = resp
        .body
        .split("<code>")
        .nth(1)
        .and_then(|s| s.split("</code>").next())
        .expect("secret")
        .to_string();
    let confirm = post(
        fx,
        "/portal/mfa/confirm",
        cookie,
        &csrf_from(&resp.body),
        &[("code", &code_now(&secret))],
    )
    .await;
    assert_eq!(confirm.status, 200, "totp confirm: {}", confirm.body);
    let codes: Vec<String> = confirm
        .body
        .split("<li><code>")
        .skip(1)
        .filter_map(|s| s.split("</code>").next().map(|c| c.to_string()))
        .collect();
    assert_eq!(codes.len(), 10);
    let session = confirm.cookie("tunnello_portal").unwrap();
    let cookie = format!("tunnello_portal={session}");
    let security = get(fx, "/portal/security", &cookie).await;
    assert_eq!(security.status, 200);
    (cookie, csrf_from(&security.body), secret, codes)
}

// ---------------------------------------------------------------------------
// Virtual authenticator: real ES256 key, fmt=none attestation,
// real assertion signatures. Flags/counter/origin are parameters so
// negative tests sign genuinely-invalid assertions.
// ---------------------------------------------------------------------------

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

struct VirtualAuthenticator {
    key: SigningKey,
    cred_id: Vec<u8>,
    counter: u32,
}

impl VirtualAuthenticator {
    fn new(seed: u8) -> Self {
        Self {
            key: SigningKey::from_slice(&[seed; 32]).expect("test scalar"),
            cred_id: vec![seed; 32],
            counter: 0,
        }
    }
    fn auth_data(&self, rp: &str, flags: u8, attested: bool) -> Vec<u8> {
        let mut d = Sha256::digest(rp.as_bytes()).to_vec();
        d.push(flags);
        d.extend_from_slice(&self.counter.to_be_bytes());
        if attested {
            d.extend_from_slice(&[0u8; 16]);
            d.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
            d.extend_from_slice(&self.cred_id);
            let pt = self.key.verifying_key().to_sec1_point(false);
            let cose = ciborium::Value::Map(vec![
                (
                    ciborium::Value::Integer(1.into()),
                    ciborium::Value::Integer(2.into()),
                ),
                (
                    ciborium::Value::Integer(3.into()),
                    ciborium::Value::Integer((-7).into()),
                ),
                (
                    ciborium::Value::Integer((-1).into()),
                    ciborium::Value::Integer(1.into()),
                ),
                (
                    ciborium::Value::Integer((-2).into()),
                    ciborium::Value::Bytes(pt.x().unwrap().to_vec()),
                ),
                (
                    ciborium::Value::Integer((-3).into()),
                    ciborium::Value::Bytes(pt.y().unwrap().to_vec()),
                ),
            ]);
            let mut buf = Vec::new();
            ciborium::into_writer(&cose, &mut buf).unwrap();
            d.extend_from_slice(&buf);
        }
        d
    }
    fn client_data(ty: &str, challenge: &str, origin: &str) -> Vec<u8> {
        format!(
            "{{\"type\":\"{ty}\",\"challenge\":\"{challenge}\",\"origin\":\"{origin}\",\"crossOrigin\":false}}"
        )
        .into_bytes()
    }
    fn register_json(&self, challenge: &str) -> String {
        self.register_json_origin(challenge, ORIGIN)
    }
    fn register_json_origin(&self, challenge: &str, origin: &str) -> String {
        let att = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("fmt".into()),
                ciborium::Value::Text("none".into()),
            ),
            (
                ciborium::Value::Text("attStmt".into()),
                ciborium::Value::Map(vec![]),
            ),
            (
                ciborium::Value::Text("authData".into()),
                ciborium::Value::Bytes(self.auth_data(RP_ID, 0x45, true)),
            ),
        ]);
        let mut buf = Vec::new();
        ciborium::into_writer(&att, &mut buf).unwrap();
        serde_json::json!({
            "id": b64(&self.cred_id), "rawId": b64(&self.cred_id),
            "response": {
                "attestationObject": b64(&buf),
                "clientDataJSON": b64(&Self::client_data("webauthn.create", challenge, origin)),
            },
            "type": "public-key",
        })
        .to_string()
    }
    /// Sign an assertion; counter increments first (authenticator
    /// behaviour). `flags` 0x05 = UP+UV.
    fn assert_json(&mut self, challenge: &str) -> String {
        self.assert_json_full(challenge, ORIGIN, 0x05)
    }
    fn assert_json_full(&mut self, challenge: &str, origin: &str, flags: u8) -> String {
        self.counter += 1;
        let ad = self.auth_data(RP_ID, flags, false);
        let cd = Self::client_data("webauthn.get", challenge, origin);
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(&cd));
        let sig: Signature = self.key.sign(&msg);
        serde_json::json!({
            "id": b64(&self.cred_id), "rawId": b64(&self.cred_id),
            "response": {
                "authenticatorData": b64(&ad),
                "clientDataJSON": b64(&cd),
                "signature": b64(sig.to_der().as_bytes()),
                "userHandle": null,
            },
            "type": "public-key",
        })
        .to_string()
    }
}

fn challenge_of(resp: &HttpResponse) -> String {
    resp.json()["publicKey"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_string()
}

/// Full passkey enrolment for a fresh-step-up session.
/// Returns (rotated cookie, csrf).
async fn enroll_passkey(
    fx: &Fixture,
    cookie: &str,
    csrf: &str,
    va: &VirtualAuthenticator,
) -> (String, String) {
    let start = post(
        fx,
        "/portal/passkey/register/start",
        cookie,
        csrf,
        &[("password", PORTAL_PASSWORD)],
    )
    .await;
    assert_eq!(start.status, 200, "register start: {}", start.body);
    assert_eq!(start.json()["publicKey"]["rp"]["id"], RP_ID);
    let finish = post(
        fx,
        "/portal/passkey/register/finish",
        cookie,
        csrf,
        &[
            ("credential", &va.register_json(&challenge_of(&start))),
            ("label", "Virtual Key"),
        ],
    )
    .await;
    assert_eq!(finish.status, 200, "register finish: {}", finish.body);
    let session = finish.cookie("tunnello_portal").expect("rotated");
    let cookie = format!("tunnello_portal={session}");
    let security = get(fx, "/portal/security", &cookie).await;
    assert_eq!(security.status, 200);
    (cookie, csrf_from(&security.body))
}

/// One passkey authentication ceremony; returns the finish response.
async fn passkey_auth(
    fx: &Fixture,
    cookie: &str,
    csrf: &str,
    va: &mut VirtualAuthenticator,
) -> HttpResponse {
    let start = post(fx, "/portal/passkey/auth/start", cookie, csrf, &[]).await;
    assert_eq!(start.status, 200, "auth start: {}", start.body);
    let assertion = va.assert_json(&challenge_of(&start));
    post(
        fx,
        "/portal/passkey/auth/finish",
        cookie,
        csrf,
        &[("credential", &assertion)],
    )
    .await
}

#[tokio::test]
async fn passkey_enrol_login_challenge_step_up_and_revoke() {
    let fx = start("happy", true).await;
    register_user(&fx, "alice").await;
    let (cookie, csrf) = login_full(&fx, "alice").await;
    let (cookie, csrf, _secret, _codes) = enroll_totp(&fx, &cookie, &csrf).await;
    let mut va = VirtualAuthenticator::new(7);
    let (cookie, csrf) = enroll_passkey(&fx, &cookie, &csrf, &va).await;

    // Security page lists it and carries the scoped script CSP.
    let security = get(&fx, "/portal/security", &cookie).await;
    assert!(security.body.contains("Virtual Key"), "{}", security.body);
    assert!(security.body.contains("passkey_register"));
    let csp = security.header("content-security-policy").unwrap_or("");
    assert!(csp.contains("script-src 'unsafe-inline'"), "{csp}");
    assert!(csp.contains("connect-src 'self'"), "{csp}");

    // Step-up with passkey (full session).
    let finish = passkey_auth(&fx, &cookie, &csrf, &mut va).await;
    assert_eq!(finish.status, 200, "step-up: {}", finish.body);
    let session = finish.cookie("tunnello_portal").expect("rotated");
    let cookie = format!("tunnello_portal={session}");
    let overview = get(&fx, "/portal/overview", &cookie).await;
    let csrf = csrf_from(&overview.body);

    // Logout, password login -> pending -> passkey challenge.
    let out = post(&fx, "/portal/logout", &cookie, &csrf, &[]).await;
    assert_eq!(out.status, 303);
    let login = login_password(&fx, "alice").await;
    assert_eq!(login.status, 303);
    assert_eq!(login.header("location"), Some("/portal/mfa/challenge"));
    let pending = format!(
        "tunnello_portal={}",
        login.cookie("tunnello_portal").unwrap()
    );
    let challenge_page = get(&fx, "/portal/mfa/challenge", &pending).await;
    assert_eq!(challenge_page.status, 200);
    assert!(
        challenge_page.body.contains("passkey_auth"),
        "{}",
        challenge_page.body
    );
    let pending_csrf = csrf_from(&challenge_page.body);
    // Pending session cannot reach enrolment.
    let blocked = post(
        &fx,
        "/portal/passkey/register/start",
        &pending,
        &pending_csrf,
        &[("password", PORTAL_PASSWORD)],
    )
    .await;
    assert_eq!(blocked.status, 303, "pending blocked: {}", blocked.body);
    let finish = passkey_auth(&fx, &pending, &pending_csrf, &mut va).await;
    assert_eq!(finish.status, 200, "challenge: {}", finish.body);
    assert_eq!(finish.json()["redirect"], "/portal/overview");
    let session = finish.cookie("tunnello_portal").expect("rotated");
    let cookie = format!("tunnello_portal={session}");
    let overview = get(&fx, "/portal/overview", &cookie).await;
    assert_eq!(overview.status, 200, "full session after passkey");
    // Pending cookie is dead.
    let stale = get(&fx, "/portal/overview", &pending).await;
    assert_eq!(stale.status, 303);

    // Revoke (password + fresh step-up: just authenticated).
    let security = get(&fx, "/portal/security", &cookie).await;
    let csrf = csrf_from(&security.body);
    let cred_id = b64(&va.cred_id);
    let revoke = post(
        &fx,
        "/portal/passkey/revoke",
        &cookie,
        &csrf,
        &[("password", PORTAL_PASSWORD), ("credential_id", &cred_id)],
    )
    .await;
    assert_eq!(revoke.status, 200, "revoke: {}", revoke.body);
    assert!(
        revoke.body.contains("Đã thu hồi passkey"),
        "{}",
        revoke.body
    );
    let session = revoke.cookie("tunnello_portal").expect("rotated");
    let cookie = format!("tunnello_portal={session}");
    let overview = get(&fx, "/portal/overview", &cookie).await;
    let csrf = csrf_from(&overview.body);
    // Revoked: no ceremony can start.
    let start = post(&fx, "/portal/passkey/auth/start", &cookie, &csrf, &[]).await;
    assert_eq!(start.status, 409, "revoked start: {}", start.body);
    assert_eq!(start.json()["error"], "no_passkeys");
    let _ = std::fs::remove_file(&fx.key_file);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn replay_clone_wrong_origin_and_no_uv_are_rejected() {
    let fx = start("negative", true).await;
    register_user(&fx, "bob").await;
    let (cookie, csrf) = login_full(&fx, "bob").await;
    let (cookie, csrf, _s, _c) = enroll_totp(&fx, &cookie, &csrf).await;
    let mut va = VirtualAuthenticator::new(9);
    let (cookie, csrf) = enroll_passkey(&fx, &cookie, &csrf, &va).await;

    // One good step-up (counter 1).
    let finish = passkey_auth(&fx, &cookie, &csrf, &mut va).await;
    assert_eq!(finish.status, 200, "{}", finish.body);
    let session = finish.cookie("tunnello_portal").unwrap();
    let cookie = format!("tunnello_portal={session}");
    let csrf = csrf_from(&get(&fx, "/portal/overview", &cookie).await.body);

    // Replay: same assertion bytes against a fresh ceremony.
    let start = post(&fx, "/portal/passkey/auth/start", &cookie, &csrf, &[]).await;
    let assertion = va.assert_json(&challenge_of(&start)); // counter 2, not submitted
    let start2 = post(&fx, "/portal/passkey/auth/start", &cookie, &csrf, &[]).await;
    assert_eq!(start2.status, 200);
    let replay = post(
        &fx,
        "/portal/passkey/auth/finish",
        &cookie,
        &csrf,
        &[("credential", &assertion)],
    )
    .await;
    assert_eq!(replay.status, 401, "replay: {}", replay.body);
    // Ceremony consumed by the failed attempt: retry -> 409.
    let retry = post(
        &fx,
        "/portal/passkey/auth/finish",
        &cookie,
        &csrf,
        &[("credential", &assertion)],
    )
    .await;
    assert_eq!(retry.status, 409, "consumed: {}", retry.body);
    assert_eq!(retry.json()["error"], "no_ceremony");

    // Counter clone: sign with counter reset so it repeats 1..2.
    va.counter = 0;
    let start = post(&fx, "/portal/passkey/auth/start", &cookie, &csrf, &[]).await;
    let clone = va.assert_json(&challenge_of(&start)); // counter 1 <= stored 1
    let resp = post(
        &fx,
        "/portal/passkey/auth/finish",
        &cookie,
        &csrf,
        &[("credential", &clone)],
    )
    .await;
    assert_eq!(resp.status, 401, "clone: {}", resp.body);

    // Wrong origin, genuinely signed.
    va.counter = 10;
    let start = post(&fx, "/portal/passkey/auth/start", &cookie, &csrf, &[]).await;
    let evil = va.assert_json_full(&challenge_of(&start), "https://evil.example.test", 0x05);
    let resp = post(
        &fx,
        "/portal/passkey/auth/finish",
        &cookie,
        &csrf,
        &[("credential", &evil)],
    )
    .await;
    assert_eq!(resp.status, 401, "wrong origin: {}", resp.body);

    // No user verification (UP only).
    let start = post(&fx, "/portal/passkey/auth/start", &cookie, &csrf, &[]).await;
    let nou = va.assert_json_full(&challenge_of(&start), ORIGIN, 0x01);
    let resp = post(
        &fx,
        "/portal/passkey/auth/finish",
        &cookie,
        &csrf,
        &[("credential", &nou)],
    )
    .await;
    assert_eq!(resp.status, 401, "no UV: {}", resp.body);

    // Legit authenticator still works afterwards (counter ahead).
    let finish = passkey_auth(&fx, &cookie, &csrf, &mut va).await;
    assert_eq!(finish.status, 200, "recovery: {}", finish.body);
    let _ = std::fs::remove_file(&fx.key_file);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn enrolment_gates_tenant_isolation_and_duplicate_credential() {
    let fx = start("gates", true).await;
    register_user(&fx, "carol").await;
    register_user(&fx, "dave").await;

    // No TOTP yet: enrolment refused even with password.
    let (cookie, csrf) = login_full(&fx, "carol").await;
    let mut va = VirtualAuthenticator::new(11);
    let start = post(
        &fx,
        "/portal/passkey/register/start",
        &cookie,
        &csrf,
        &[("password", PORTAL_PASSWORD)],
    )
    .await;
    assert_eq!(start.status, 409, "{}", start.body);
    assert_eq!(start.json()["error"], "mfa_required");

    let (cookie, csrf, _s, _c) = enroll_totp(&fx, &cookie, &csrf).await;
    // Wrong password: refused, no ceremony minted.
    let start = post(
        &fx,
        "/portal/passkey/register/start",
        &cookie,
        &csrf,
        &[("password", "wrong-password-123")],
    )
    .await;
    assert_eq!(start.status, 401, "{}", start.body);
    let finish = post(
        &fx,
        "/portal/passkey/register/finish",
        &cookie,
        &csrf,
        &[("credential", &va.register_json("AAAA")), ("label", "x")],
    )
    .await;
    assert_eq!(finish.status, 409, "no ceremony: {}", finish.body);

    // CSRF missing: 403 before any handler.
    let no_csrf = http(
        fx.admin,
        "POST",
        "/portal/passkey/register/start",
        Some(&cookie),
        Some(&form_encode(&[("password", PORTAL_PASSWORD)])),
    )
    .await;
    assert_eq!(no_csrf.status, 403);

    let (carol_cookie, carol_csrf) = enroll_passkey(&fx, &cookie, &csrf, &va).await;

    // Dave cannot register Carol's credential id, nor revoke it.
    let (dave_cookie, dave_csrf) = login_full(&fx, "dave").await;
    let (dave_cookie, dave_csrf, _s, _c) = enroll_totp(&fx, &dave_cookie, &dave_csrf).await;
    let start = post(
        &fx,
        "/portal/passkey/register/start",
        &dave_cookie,
        &dave_csrf,
        &[("password", PORTAL_PASSWORD)],
    )
    .await;
    assert_eq!(start.status, 200, "{}", start.body);
    let dup = post(
        &fx,
        "/portal/passkey/register/finish",
        &dave_cookie,
        &dave_csrf,
        &[
            ("credential", &va.register_json(&challenge_of(&start))),
            ("label", "stolen"),
        ],
    )
    .await;
    assert_eq!(dup.status, 409, "duplicate: {}", dup.body);
    assert_eq!(dup.json()["error"], "duplicate_credential");
    let revoke = post(
        &fx,
        "/portal/passkey/revoke",
        &dave_cookie,
        &dave_csrf,
        &[
            ("password", PORTAL_PASSWORD),
            ("credential_id", &b64(&va.cred_id)),
        ],
    )
    .await;
    assert_eq!(revoke.status, 404, "tenant revoke: {}", revoke.body);
    // Carol's passkey still works.
    let finish = passkey_auth(&fx, &carol_cookie, &carol_csrf, &mut va).await;
    assert_eq!(finish.status, 200, "carol intact: {}", finish.body);
    let _ = std::fs::remove_file(&fx.key_file);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn unconfigured_passkey_fails_closed_and_totp_still_works() {
    let fx = start("unconfigured", false).await;
    register_user(&fx, "erin").await;
    let (cookie, csrf) = login_full(&fx, "erin").await;
    let (cookie, csrf, secret, _c) = enroll_totp(&fx, &cookie, &csrf).await;
    let start = post(
        &fx,
        "/portal/passkey/register/start",
        &cookie,
        &csrf,
        &[("password", PORTAL_PASSWORD)],
    )
    .await;
    assert_eq!(start.status, 503, "{}", start.body);
    assert_eq!(start.json()["error"], "not_configured");
    let security = get(&fx, "/portal/security", &cookie).await;
    assert!(!security.body.contains("passkey_register"));
    let csp = security.header("content-security-policy").unwrap_or("");
    assert!(csp.contains("default-src 'none'"), "{csp}");
    assert!(!csp.contains("script-src"), "{csp}");

    // TOTP challenge unchanged.
    let out = post(&fx, "/portal/logout", &cookie, &csrf, &[]).await;
    assert_eq!(out.status, 303);
    let login = login_password(&fx, "erin").await;
    let pending = format!(
        "tunnello_portal={}",
        login.cookie("tunnello_portal").unwrap()
    );
    let page = get(&fx, "/portal/mfa/challenge", &pending).await;
    assert!(!page.body.contains("passkey_auth"));
    // Wait out the confirm-consumed counter if needed: recovery
    // path is covered elsewhere; here a fresh code may equal the
    // confirm code only within the same 30 s step, so use +30 s
    // window code which the verifier accepts.
    let code = totp_code(
        &base32_decode(&secret),
        ((now_unix_secs() + 30) / 30) as u64,
    );
    let resp = post(
        &fx,
        "/portal/mfa/challenge",
        &pending,
        &csrf_from(&page.body),
        &[("code", &code)],
    )
    .await;
    assert_eq!(resp.status, 303, "totp challenge: {}", resp.body);
    assert_eq!(resp.header("location"), Some("/portal/overview"));
    let _ = std::fs::remove_file(&fx.key_file);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn disabling_totp_revokes_passkeys() {
    let fx = start("disable", true).await;
    register_user(&fx, "frank").await;
    let (cookie, csrf) = login_full(&fx, "frank").await;
    let (cookie, csrf, secret, codes) = enroll_totp(&fx, &cookie, &csrf).await;
    let va = VirtualAuthenticator::new(13);
    let (cookie, csrf) = enroll_passkey(&fx, &cookie, &csrf, &va).await;
    // Disable TOTP with a recovery code (confirm consumed the
    // current TOTP counter).
    let disable = post(
        &fx,
        "/portal/mfa/disable",
        &cookie,
        &csrf,
        &[("password", PORTAL_PASSWORD), ("code", &codes[0])],
    )
    .await;
    assert_eq!(disable.status, 200, "disable: {}", disable.body);
    let session = disable.cookie("tunnello_portal").unwrap();
    let cookie = format!("tunnello_portal={session}");
    let overview = get(&fx, "/portal/overview", &cookie).await;
    let csrf = csrf_from(&overview.body);
    // Re-enrol TOTP; the old passkey must be gone.
    let (cookie, csrf, _s2, _c2) = enroll_totp(&fx, &cookie, &csrf).await;
    let _ = secret;
    let start = post(&fx, "/portal/passkey/auth/start", &cookie, &csrf, &[]).await;
    assert_eq!(start.status, 409, "revoked on disable: {}", start.body);
    assert_eq!(start.json()["error"], "no_passkeys");
    let _ = std::fs::remove_file(&fx.key_file);
    fx.broker.shutdown().await;
}

/// Password login + one MFA code (TOTP or recovery) -> full session.
async fn login_with_code(fx: &Fixture, username: &str, code: &str) -> (String, String) {
    let login = login_password(fx, username).await;
    assert_eq!(login.status, 303, "login: {}", login.body);
    let pending = format!(
        "tunnello_portal={}",
        login.cookie("tunnello_portal").unwrap()
    );
    let page = get(fx, "/portal/mfa/challenge", &pending).await;
    let resp = post(
        fx,
        "/portal/mfa/challenge",
        &pending,
        &csrf_from(&page.body),
        &[("code", code)],
    )
    .await;
    assert_eq!(resp.status, 303, "challenge: {}", resp.body);
    let session = resp.cookie("tunnello_portal").expect("rotated");
    let cookie = format!("tunnello_portal={session}");
    let overview = get(fx, "/portal/overview", &cookie).await;
    assert_eq!(overview.status, 200);
    (cookie, csrf_from(&overview.body))
}

#[tokio::test]
async fn revoke_works_when_webauthn_unconfigured_after_restart() {
    // Lab.8 residual: unconfiguring the RP used to make individual
    // revocation impossible (503, section hidden) while the
    // credential stayed live for a later re-configuration.
    let fx = start("revoke-unconf-1", true).await;
    register_user(&fx, "gina").await;
    let (cookie, csrf) = login_full(&fx, "gina").await;
    let (cookie, csrf, secret, codes) = enroll_totp(&fx, &cookie, &csrf).await;
    let va = VirtualAuthenticator::new(21);
    let (_cookie, _csrf) = enroll_passkey(&fx, &cookie, &csrf, &va).await;
    let store = fx.store.clone();
    fx.broker.shutdown().await;

    // Restart WITHOUT webauthn configuration, same store.
    let fx = start_with_store("revoke-unconf-2", false, Some(store.clone())).await;
    let code = totp_code(
        &base32_decode(&secret),
        ((now_unix_secs() + 30) / 30) as u64,
    );
    let (cookie, _csrf) = login_with_code(&fx, "gina", &code).await;
    // Enrol/auth still fail closed...
    let security = get(&fx, "/portal/security", &cookie).await;
    assert_eq!(security.status, 200);
    let csrf = csrf_from(&security.body);
    let start = post(&fx, "/portal/passkey/auth/start", &cookie, &csrf, &[]).await;
    assert_eq!(start.status, 503, "auth unconfigured: {}", start.body);
    // ...but the existing credential is listed with a revoke form,
    // no enrol button, and no script CSP.
    assert!(security.body.contains("Virtual Key"), "{}", security.body);
    assert!(security.body.contains("passkey_revoke_password"));
    assert!(!security.body.contains("passkey_register"));
    assert!(!security.body.contains("navigator.credentials"));
    let csp = security.header("content-security-policy").unwrap_or("");
    assert!(!csp.contains("script-src"), "{csp}");
    // Wrong password does not revoke.
    let cred_id = b64(&va.cred_id);
    let bad = post(
        &fx,
        "/portal/passkey/revoke",
        &cookie,
        &csrf,
        &[
            ("password", "wrong-password-123"),
            ("credential_id", &cred_id),
        ],
    )
    .await;
    assert_eq!(bad.status, 401, "bad password revoke: {}", bad.body);
    // Correct password + fresh step-up (just did TOTP challenge).
    let revoke = post(
        &fx,
        "/portal/passkey/revoke",
        &cookie,
        &csrf,
        &[("password", PORTAL_PASSWORD), ("credential_id", &cred_id)],
    )
    .await;
    assert_eq!(revoke.status, 200, "revoke unconfigured: {}", revoke.body);
    assert!(revoke.body.contains("Đã thu hồi passkey"));
    fx.broker.shutdown().await;

    // Re-configuring the RP must not revive the revoked credential.
    let fx = start_with_store("revoke-unconf-3", true, Some(store)).await;
    let (cookie, csrf) = login_with_code(&fx, "gina", &codes[0]).await;
    let start = post(&fx, "/portal/passkey/auth/start", &cookie, &csrf, &[]).await;
    assert_eq!(start.status, 409, "revoked stays revoked: {}", start.body);
    assert_eq!(start.json()["error"], "no_passkeys");
    let _ = std::fs::remove_file(&fx.key_file);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn ceremony_does_not_survive_broker_restart() {
    // Lab.8 residual: ceremonies are in-memory per broker (HA /
    // restart). That must stay fail-closed: a ceremony started
    // before restart can never finish after it, the old session is
    // dead, and a fresh ceremony works normally.
    let fx = start("ceremony-restart-1", true).await;
    register_user(&fx, "henry").await;
    let (cookie, csrf) = login_full(&fx, "henry").await;
    let (cookie, csrf, _secret, codes) = enroll_totp(&fx, &cookie, &csrf).await;
    let mut va = VirtualAuthenticator::new(23);
    let (cookie, csrf) = enroll_passkey(&fx, &cookie, &csrf, &va).await;
    let start = post(&fx, "/portal/passkey/auth/start", &cookie, &csrf, &[]).await;
    assert_eq!(start.status, 200, "auth start: {}", start.body);
    let stale_assertion = va.assert_json(&challenge_of(&start));
    let store = fx.store.clone();
    fx.broker.shutdown().await;

    let fx = start_with_store("ceremony-restart-2", true, Some(store)).await;
    // Old session cookie is dead after restart.
    let stale = get(&fx, "/portal/overview", &cookie).await;
    assert_eq!(stale.status, 303, "old session dead: {}", stale.body);
    let (cookie, csrf) = login_with_code(&fx, "henry", &codes[0]).await;
    // Finishing the pre-restart ceremony fails closed.
    let finish = post(
        &fx,
        "/portal/passkey/auth/finish",
        &cookie,
        &csrf,
        &[("credential", &stale_assertion)],
    )
    .await;
    assert_eq!(finish.status, 409, "stale ceremony: {}", finish.body);
    assert_eq!(finish.json()["error"], "no_ceremony");
    // A fresh ceremony after restart works (counter kept rising).
    let finish = passkey_auth(&fx, &cookie, &csrf, &mut va).await;
    assert_eq!(finish.status, 200, "fresh ceremony: {}", finish.body);
    let _ = std::fs::remove_file(&fx.key_file);
    fx.broker.shutdown().await;
}

#[tokio::test]
async fn lab8_pentest_revoke_unconfigured_cross_tenant_and_replay() {
    // QC lab.8 pentest: the unconfigured-RP revoke path must keep
    // every other gate — tenant isolation, CSRF, and one-shot
    // semantics (replaying a successful revoke finds nothing).
    let fx = start("revoke-pentest-1", true).await;
    register_user(&fx, "victim8").await;
    let (cookie, csrf) = login_full(&fx, "victim8").await;
    let (cookie, csrf, secret, _codes) = enroll_totp(&fx, &cookie, &csrf).await;
    let va = VirtualAuthenticator::new(29);
    let (_cookie, _csrf) = enroll_passkey(&fx, &cookie, &csrf, &va).await;
    let store = fx.store.clone();
    fx.broker.shutdown().await;

    let fx = start_with_store("revoke-pentest-2", false, Some(store)).await;
    let cred_id = b64(&va.cred_id);
    // Attacker: own account, own TOTP, fresh step-up, correct own
    // password — but the credential belongs to another tenant.
    register_user(&fx, "attacker8").await;
    let (acookie, acsrf) = login_full(&fx, "attacker8").await;
    let (acookie, acsrf, _s, _c) = enroll_totp(&fx, &acookie, &acsrf).await;
    let cross = post(
        &fx,
        "/portal/passkey/revoke",
        &acookie,
        &acsrf,
        &[("password", PORTAL_PASSWORD), ("credential_id", &cred_id)],
    )
    .await;
    assert_eq!(cross.status, 404, "cross-tenant revoke: {}", cross.body);
    // Victim credential untouched.
    let code = totp_code(
        &base32_decode(&secret),
        ((now_unix_secs() + 30) / 30) as u64,
    );
    let (cookie, _csrf) = login_with_code(&fx, "victim8", &code).await;
    let security = get(&fx, "/portal/security", &cookie).await;
    assert!(security.body.contains("Virtual Key"), "{}", security.body);
    let csrf = csrf_from(&security.body);
    // Wrong CSRF cannot revoke even with the right password.
    let bad_csrf = post(
        &fx,
        "/portal/passkey/revoke",
        &cookie,
        "bogus-csrf-token",
        &[("password", PORTAL_PASSWORD), ("credential_id", &cred_id)],
    )
    .await;
    assert_eq!(bad_csrf.status, 403, "bad csrf revoke: {}", bad_csrf.body);
    // Legit revoke, then replay with the rotated session: 404.
    let revoke = post(
        &fx,
        "/portal/passkey/revoke",
        &cookie,
        &csrf,
        &[("password", PORTAL_PASSWORD), ("credential_id", &cred_id)],
    )
    .await;
    assert_eq!(revoke.status, 200, "revoke: {}", revoke.body);
    let rotated = format!(
        "tunnello_portal={}",
        revoke.cookie("tunnello_portal").expect("rotated session")
    );
    let security = get(&fx, "/portal/security", &rotated).await;
    assert_eq!(security.status, 200);
    assert!(!security.body.contains("Virtual Key"), "{}", security.body);
    let replay = post(
        &fx,
        "/portal/passkey/revoke",
        &rotated,
        &csrf_from(&security.body),
        &[("password", PORTAL_PASSWORD), ("credential_id", &cred_id)],
    )
    .await;
    assert_eq!(replay.status, 404, "revoke replay: {}", replay.body);
    let _ = std::fs::remove_file(&fx.key_file);
    fx.broker.shutdown().await;
}
