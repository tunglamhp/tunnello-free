//! Wave 6 lane C integration tests: basic OIDC SSO (authorization
//! code + PKCE) against a local mock IdP, TOTP MFA, and session
//! revocation. Attack cases are first-class here: wrong/replayed
//! state, missing browser binding, nonce/iss/aud/exp/sub mismatch,
//! tampered signature, alg=none, unknown kid, TOTP replay, and
//! stale sessions after revoke-all / password change / role hook.
//!
//! Everything is loopback DEMO data; no real IdP, no real
//! credential. The mock IdP signs ES256 with a throwaway ring key.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::signature::KeyPair as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use tunnello_broker::{
    enroll_totp, hash_admin_password, pkce_challenge, start_broker, totp_code, BrokerConfig,
    BrokerHandle, DashboardConfig, OidcConfig, TokenStore, TotpConfig,
};

const ADMIN_PASSWORD: &str = "demo-admin-password-123";
const CLIENT_ID: &str = "tunnello-admin";
const SUBJECT: &str = "operator-1";

// ---------------------------------------------------------------------------
// Small HTTP client (same shape as tests/dashboard.rs)
// ---------------------------------------------------------------------------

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
            (k.trim() == name && !v.trim().is_empty()).then(|| v.trim().to_string())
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
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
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

fn parse_form(raw: &str) -> HashMap<String, String> {
    raw.split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (k.to_string(), percent_decode(v)))
        .collect()
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz");
                out.push(u8::from_str_radix(hex, 16).unwrap_or(b'%'));
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn csrf_from(body: &str) -> String {
    let marker = "name=\"csrf\" value=\"";
    let start = body.find(marker).expect("csrf field") + marker.len();
    let end = body[start..].find('"').expect("csrf end") + start;
    body[start..end].to_string()
}

// ---------------------------------------------------------------------------
// Mock IdP (loopback HTTP; one HTTPS variant for the TLS/CA path)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Tamper {
    None,
    BadSignature,
    AlgNone,
    UnknownKid,
}

#[derive(Clone)]
struct MockState {
    nonce: Option<String>,
    expected_challenge: Option<String>,
    pkce_verified: bool,
    token_calls: usize,
    // Claim overrides for attack cases.
    iss: Option<String>,
    aud: Option<String>,
    sub: Option<String>,
    exp_offset: i64,
    nonce_override: Option<String>,
    tamper: Tamper,
}

impl Default for MockState {
    fn default() -> Self {
        Self {
            nonce: None,
            expected_challenge: None,
            pkce_verified: false,
            token_calls: 0,
            iss: None,
            aud: None,
            sub: None,
            exp_offset: 300,
            nonce_override: None,
            tamper: Tamper::None,
        }
    }
}

struct MockIdp {
    addr: SocketAddr,
    issuer: String,
    state: Arc<Mutex<MockState>>,
}

fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

async fn start_mock_idp(tls: Option<Arc<rustls::ServerConfig>>) -> MockIdp {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &rng,
    )
    .unwrap();
    let key_pair = Arc::new(
        ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .unwrap(),
    );
    let public = key_pair.public_key().as_ref().to_vec(); // 0x04 || x || y
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "EC", "crv": "P-256", "kid": "test-key-1", "use": "sig",
            "x": b64url(&public[1..33]), "y": b64url(&public[33..65]),
        }]
    })
    .to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let scheme = if tls.is_some() { "https" } else { "http" };
    let issuer = format!("{scheme}://{addr}");
    let state = Arc::new(Mutex::new(MockState::default()));
    let state_clone = state.clone();
    let issuer_clone = issuer.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let state = state_clone.clone();
            let issuer = issuer_clone.clone();
            let jwks = jwks.clone();
            let key_pair = key_pair.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    Some(config) => {
                        let acceptor = tokio_rustls::TlsAcceptor::from(config);
                        if let Ok(stream) = acceptor.accept(tcp).await {
                            serve_mock(stream, &issuer, &jwks, &key_pair, &state).await;
                        }
                    }
                    None => serve_mock(tcp, &issuer, &jwks, &key_pair, &state).await,
                }
            });
        }
    });
    MockIdp {
        addr,
        issuer,
        state,
    }
}

async fn serve_mock<S>(
    mut stream: S,
    issuer: &str,
    jwks: &str,
    key_pair: &ring::signature::EcdsaKeyPair,
    state: &Arc<Mutex<MockState>>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    // Read head, then exactly Content-Length body bytes.
    let (head, mut body) = loop {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break (
                String::from_utf8_lossy(&raw[..pos]).into_owned(),
                raw[pos + 4..].to_vec(),
            );
        }
        if raw.len() > 64 * 1024 {
            return;
        }
    };
    let content_length: usize = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .and_then(|v| v.trim().parse().ok())
        })
        .unwrap_or(0);
    while body.len() < content_length {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let (status, content_type, payload, location) = match (method, path) {
        ("GET", "/.well-known/openid-configuration") => (
            200,
            "application/json",
            serde_json::json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/jwks"),
                "code_challenge_methods_supported": ["S256"],
            })
            .to_string(),
            None,
        ),
        ("GET", "/jwks") => (200, "application/json", jwks.to_string(), None),
        ("GET", "/authorize") => {
            let params = parse_form(query);
            {
                let mut st = state.lock().unwrap();
                st.nonce = params.get("nonce").cloned();
                st.expected_challenge = params.get("code_challenge").cloned();
            }
            let redirect = params.get("redirect_uri").cloned().unwrap_or_default();
            let flow_state = params.get("state").cloned().unwrap_or_default();
            (
                303,
                "text/plain",
                String::new(),
                Some(format!("{redirect}?code=mock-code&state={flow_state}")),
            )
        }
        ("POST", "/token") => {
            let form = parse_form(&String::from_utf8_lossy(&body));
            let snapshot = {
                let mut st = state.lock().unwrap();
                st.token_calls += 1;
                let verifier_ok =
                    match (form.get("code_verifier"), st.expected_challenge.as_deref()) {
                        (Some(verifier), Some(challenge)) => pkce_challenge(verifier) == challenge,
                        _ => false,
                    };
                st.pkce_verified = verifier_ok;
                st.clone()
            };
            if form.get("grant_type").map(|s| s.as_str()) != Some("authorization_code")
                || form.get("code").map(|s| s.as_str()) != Some("mock-code")
                || !snapshot.pkce_verified
            {
                (
                    400,
                    "application/json",
                    "{\"error\":\"invalid_grant\"}".to_string(),
                    None,
                )
            } else {
                let now = tunnello_broker::now_unix_secs();
                let claims = serde_json::json!({
                    "iss": snapshot.iss.clone().unwrap_or_else(|| issuer.to_string()),
                    "aud": snapshot.aud.clone().unwrap_or_else(|| CLIENT_ID.to_string()),
                    "sub": snapshot.sub.clone().unwrap_or_else(|| SUBJECT.to_string()),
                    "exp": now + snapshot.exp_offset,
                    "iat": now - 5,
                    "nonce": snapshot.nonce_override.clone()
                        .or_else(|| snapshot.nonce.clone())
                        .unwrap_or_default(),
                });
                let (alg, kid) = match snapshot.tamper {
                    Tamper::AlgNone => ("none", "test-key-1"),
                    Tamper::UnknownKid => ("ES256", "no-such-key"),
                    _ => ("ES256", "test-key-1"),
                };
                let header = serde_json::json!({"alg": alg, "kid": kid, "typ": "JWT"});
                let signing_input = format!(
                    "{}.{}",
                    b64url(header.to_string().as_bytes()),
                    b64url(claims.to_string().as_bytes())
                );
                let signature = if snapshot.tamper == Tamper::AlgNone {
                    String::new()
                } else {
                    let rng = ring::rand::SystemRandom::new();
                    let sig = key_pair
                        .sign(&rng, signing_input.as_bytes())
                        .unwrap()
                        .as_ref()
                        .to_vec();
                    let mut sig = sig;
                    if snapshot.tamper == Tamper::BadSignature {
                        let last = sig.len() - 1;
                        sig[last] ^= 0xff;
                    }
                    b64url(&sig)
                };
                let id_token = format!("{signing_input}.{signature}");
                (
                    200,
                    "application/json",
                    serde_json::json!({
                        "access_token": "mock-access-token-never-stored",
                        "token_type": "Bearer",
                        "id_token": id_token,
                    })
                    .to_string(),
                    None,
                )
            }
        }
        _ => (404, "text/plain", "not found".to_string(), None),
    };
    let mut response = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: {content_type}\r\n\
         Content-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    if let Some(location) = location {
        response.push_str(&format!("Location: {location}\r\n"));
    }
    response.push_str("\r\n");
    response.push_str(&payload);
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

// ---------------------------------------------------------------------------
// Broker fixture
// ---------------------------------------------------------------------------

struct Fixture {
    broker: BrokerHandle,
    admin: SocketAddr,
    _store: TokenStore,
}

async fn start_with(tune: impl FnOnce(&mut DashboardConfig)) -> Fixture {
    let store = TokenStore::open_in_memory().expect("store");
    let mut dashboard = DashboardConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        hash_admin_password(ADMIN_PASSWORD).unwrap(),
    );
    dashboard.demo_label = true;
    tune(&mut dashboard);
    let config = BrokerConfig {
        store: Some(store.clone()),
        dashboard: Some(dashboard),
        ..BrokerConfig::default()
    };
    let broker = start_broker(config).await.expect("broker starts");
    let admin = broker.admin_addr().expect("admin listener");
    Fixture {
        broker,
        admin,
        _store: store,
    }
}

fn oidc_config(idp: &MockIdp) -> OidcConfig {
    OidcConfig {
        issuer: idp.issuer.clone(),
        client_id: CLIENT_ID.into(),
        client_secret: Some("mock-client-secret".into()),
        // Loopback placeholder: the test follows the callback path
        // on the real dashboard address, as a browser would after
        // the operator registers the exact public redirect URI.
        redirect_uri: "http://127.0.0.1:9/login/oidc/callback".into(),
        allowed_subjects: vec![SUBJECT.into()],
        ca_pem: None,
        allow_insecure_loopback: true,
    }
}

async fn start_oidc() -> (Fixture, MockIdp) {
    let idp = start_mock_idp(None).await;
    let config = oidc_config(&idp);
    let fx = start_with(|dash| dash.oidc = Some(config)).await;
    (fx, idp)
}

/// Drive begin + IdP authorize; returns (callback path+query,
/// binding cookie value, authorize URL).
async fn begin_flow(fx: &Fixture, idp: &MockIdp) -> (String, String, String) {
    let begin = http(fx.admin, "GET", "/login/oidc", None, None).await;
    assert_eq!(begin.status, 303, "begin redirects to IdP: {}", begin.body);
    let authorize_url = begin.header("location").expect("location").to_string();
    let binding = begin.cookie("tunnello_oidc").expect("binding cookie");
    let authorize_path = authorize_url
        .strip_prefix(&idp.issuer)
        .expect("authorize on mock IdP")
        .to_string();
    let authorized = http(idp.addr, "GET", &authorize_path, None, None).await;
    assert_eq!(authorized.status, 303);
    let callback = authorized.header("location").expect("callback").to_string();
    let callback_path = callback
        .strip_prefix("http://127.0.0.1:9")
        .expect("callback path")
        .to_string();
    (callback_path, binding, authorize_url)
}

async fn callback(fx: &Fixture, path: &str, binding: Option<&str>) -> HttpResponse {
    let cookie = binding.map(|b| format!("tunnello_oidc={b}"));
    http(fx.admin, "GET", path, cookie.as_deref(), None).await
}

async fn assert_no_session(fx: &Fixture, resp: &HttpResponse) {
    assert_ne!(resp.status, 303, "attack must not log in: {}", resp.body);
    if let Some(session) = resp.cookie("tunnello_admin") {
        let page = http(
            fx.admin,
            "GET",
            "/overview",
            Some(&format!("tunnello_admin={session}")),
            None,
        )
        .await;
        assert_eq!(page.status, 303, "no usable session may be minted");
    }
}

// ---------------------------------------------------------------------------
// OIDC happy path + attack cases
// ---------------------------------------------------------------------------

#[tokio::test]
async fn oidc_happy_path_pkce_and_session() {
    let (fx, idp) = start_oidc().await;
    let login = http(fx.admin, "GET", "/login", None, None).await;
    assert!(login.body.contains("/login/oidc"), "SSO button shown");

    let (callback_path, binding, authorize_url) = begin_flow(&fx, &idp).await;
    for needle in [
        "response_type=code",
        "code_challenge_method=S256",
        "code_challenge=",
        "state=",
        "nonce=",
        "scope=openid",
    ] {
        assert!(authorize_url.contains(needle), "authorize URL has {needle}");
    }
    let resp = callback(&fx, &callback_path, Some(&binding)).await;
    assert_eq!(resp.status, 303, "callback logs in: {}", resp.body);
    assert_eq!(resp.header("location"), Some("/overview"));
    let session = resp.cookie("tunnello_admin").expect("session cookie");
    let page = http(
        fx.admin,
        "GET",
        "/overview",
        Some(&format!("tunnello_admin={session}")),
        None,
    )
    .await;
    assert_eq!(page.status, 200);
    let st = idp.state.lock().unwrap();
    assert!(st.pkce_verified, "mock IdP verified the PKCE verifier");
    assert_eq!(st.token_calls, 1);
}

#[tokio::test]
async fn oidc_wrong_state_rejected() {
    let (fx, idp) = start_oidc().await;
    let (callback_path, binding, _) = begin_flow(&fx, &idp).await;
    let forged = callback_path.replace("state=", "state=forged-");
    let resp = callback(&fx, &forged, Some(&binding)).await;
    assert_eq!(resp.status, 401);
    assert_no_session(&fx, &resp).await;
    assert_eq!(
        idp.state.lock().unwrap().token_calls,
        0,
        "no token exchange"
    );
}

#[tokio::test]
async fn oidc_state_replay_rejected() {
    let (fx, idp) = start_oidc().await;
    let (callback_path, binding, _) = begin_flow(&fx, &idp).await;
    let first = callback(&fx, &callback_path, Some(&binding)).await;
    assert_eq!(first.status, 303);
    let replay = callback(&fx, &callback_path, Some(&binding)).await;
    assert_eq!(replay.status, 401, "state is single-use");
    assert_no_session(&fx, &replay).await;
}

#[tokio::test]
async fn oidc_missing_or_wrong_binding_rejected() {
    let (fx, idp) = start_oidc().await;
    let (callback_path, _binding, _) = begin_flow(&fx, &idp).await;
    // Code injected into a different browser (no binding cookie).
    let resp = callback(&fx, &callback_path, None).await;
    assert_eq!(resp.status, 401);
    assert_no_session(&fx, &resp).await;

    let (callback_path, _binding, _) = begin_flow(&fx, &idp).await;
    let resp = callback(&fx, &callback_path, Some("attacker-binding")).await;
    assert_eq!(resp.status, 401);
    assert_no_session(&fx, &resp).await;
}

#[tokio::test]
async fn oidc_nonce_mismatch_rejected() {
    let (fx, idp) = start_oidc().await;
    idp.state.lock().unwrap().nonce_override = Some("not-the-flow-nonce".into());
    let (callback_path, binding, _) = begin_flow(&fx, &idp).await;
    let resp = callback(&fx, &callback_path, Some(&binding)).await;
    assert_eq!(resp.status, 401);
    assert_no_session(&fx, &resp).await;
}

#[tokio::test]
async fn oidc_expired_token_rejected() {
    let (fx, idp) = start_oidc().await;
    idp.state.lock().unwrap().exp_offset = -3600;
    let (callback_path, binding, _) = begin_flow(&fx, &idp).await;
    let resp = callback(&fx, &callback_path, Some(&binding)).await;
    assert_eq!(resp.status, 401);
    assert_no_session(&fx, &resp).await;
}

#[tokio::test]
async fn oidc_wrong_audience_rejected() {
    let (fx, idp) = start_oidc().await;
    idp.state.lock().unwrap().aud = Some("some-other-client".into());
    let (callback_path, binding, _) = begin_flow(&fx, &idp).await;
    let resp = callback(&fx, &callback_path, Some(&binding)).await;
    assert_eq!(resp.status, 401);
    assert_no_session(&fx, &resp).await;
}

#[tokio::test]
async fn oidc_wrong_issuer_rejected() {
    let (fx, idp) = start_oidc().await;
    idp.state.lock().unwrap().iss = Some("https://evil.example.com".into());
    let (callback_path, binding, _) = begin_flow(&fx, &idp).await;
    let resp = callback(&fx, &callback_path, Some(&binding)).await;
    assert_eq!(resp.status, 401);
    assert_no_session(&fx, &resp).await;
}

#[tokio::test]
async fn oidc_subject_not_allowlisted_rejected() {
    let (fx, idp) = start_oidc().await;
    idp.state.lock().unwrap().sub = Some("random-employee".into());
    let (callback_path, binding, _) = begin_flow(&fx, &idp).await;
    let resp = callback(&fx, &callback_path, Some(&binding)).await;
    assert_eq!(resp.status, 401);
    assert_no_session(&fx, &resp).await;
}

#[tokio::test]
async fn oidc_tampered_signature_rejected() {
    let (fx, idp) = start_oidc().await;
    idp.state.lock().unwrap().tamper = Tamper::BadSignature;
    let (callback_path, binding, _) = begin_flow(&fx, &idp).await;
    let resp = callback(&fx, &callback_path, Some(&binding)).await;
    assert_eq!(resp.status, 401);
    assert_no_session(&fx, &resp).await;
}

#[tokio::test]
async fn oidc_alg_none_rejected() {
    let (fx, idp) = start_oidc().await;
    idp.state.lock().unwrap().tamper = Tamper::AlgNone;
    let (callback_path, binding, _) = begin_flow(&fx, &idp).await;
    let resp = callback(&fx, &callback_path, Some(&binding)).await;
    assert_eq!(resp.status, 401);
    assert_no_session(&fx, &resp).await;
}

#[tokio::test]
async fn oidc_unknown_kid_rejected() {
    let (fx, idp) = start_oidc().await;
    idp.state.lock().unwrap().tamper = Tamper::UnknownKid;
    let (callback_path, binding, _) = begin_flow(&fx, &idp).await;
    let resp = callback(&fx, &callback_path, Some(&binding)).await;
    assert_eq!(resp.status, 401);
    assert_no_session(&fx, &resp).await;
}

#[tokio::test]
async fn oidc_https_idp_with_operator_ca_and_wrong_ca_refused() {
    // A real CA + leaf pair: webpki rightly refuses a CA cert
    // presented as the server (end-entity) certificate. The broker
    // must verify the IdP against the operator CA file, and refuse
    // a wrong CA.
    let mut ca_params = rcgen::CertificateParams::new(vec!["mock-idp-ca".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    leaf_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap()));
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = leaf_params.signed_by(&key_pair, &ca_cert, &ca_key).unwrap();
    let dir = temp_dir("oidc-ca");
    let ca_path = dir.join("idp-ca.pem");
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into()),
        )
        .unwrap();
    let idp = start_mock_idp(Some(Arc::new(server_config))).await;

    let mut config = oidc_config(&idp);
    config.allow_insecure_loopback = false;
    config.ca_pem = Some(ca_path.clone());
    let fx = start_with(|dash| dash.oidc = Some(config)).await;

    // Begin: discovery over verified TLS. The authorize step is
    // simulated by reading state/nonce/challenge from the redirect
    // (the test HTTP client is plain; the browser's leg to the IdP
    // is not what is under test here).
    let begin = http(fx.admin, "GET", "/login/oidc", None, None).await;
    assert_eq!(begin.status, 303, "discovery over TLS: {}", begin.body);
    let authorize_url = begin.header("location").unwrap().to_string();
    let binding = begin.cookie("tunnello_oidc").unwrap();
    let query = authorize_url.split('?').nth(1).unwrap();
    let params = parse_form(query);
    {
        let mut st = idp.state.lock().unwrap();
        st.nonce = params.get("nonce").cloned();
        st.expected_challenge = params.get("code_challenge").cloned();
    }
    let callback_path = format!(
        "/login/oidc/callback?code=mock-code&state={}",
        params.get("state").unwrap()
    );
    let resp = callback(&fx, &callback_path, Some(&binding)).await;
    assert_eq!(resp.status, 303, "token+JWKS over TLS: {}", resp.body);
    assert!(resp.cookie("tunnello_admin").is_some());

    // Wrong CA: a different self-signed cert as the trust anchor
    // must fail discovery, never fall back to unverified TLS.
    let other_params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let other_key = rcgen::KeyPair::generate().unwrap();
    let other_cert = other_params.self_signed(&other_key).unwrap();
    let wrong_ca = dir.join("wrong-ca.pem");
    std::fs::write(&wrong_ca, other_cert.pem()).unwrap();
    let mut bad_config = oidc_config(&idp);
    bad_config.allow_insecure_loopback = false;
    bad_config.ca_pem = Some(wrong_ca);
    let fx2 = start_with(|dash| dash.oidc = Some(bad_config)).await;
    let begin = http(fx2.admin, "GET", "/login/oidc", None, None).await;
    assert_eq!(begin.status, 502, "wrong CA refused: {}", begin.body);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// TOTP MFA
// ---------------------------------------------------------------------------

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-sso-{tag}-{}-{}",
        std::process::id(),
        tunnello_broker::now_unix_secs()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn base32_decode(raw: &str) -> Vec<u8> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits = 0u32;
    let mut value = 0u32;
    let mut out = Vec::new();
    for c in raw.bytes() {
        let idx = alphabet.iter().position(|a| *a == c).expect("base32");
        value = (value << 5) | idx as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((value >> bits) as u8);
        }
    }
    out
}

/// Enrol TOTP into a temp dir; returns (config, raw secret, dir).
fn enrolled_totp(tag: &str) -> (TotpConfig, Vec<u8>, std::path::PathBuf) {
    let dir = temp_dir(tag);
    let config = TotpConfig {
        secret_file: dir.join("admin-totp.json"),
        key_file: dir.join("admin-totp.json.key"),
    };
    let uri = enroll_totp(&config, "Tunnello", "admin", false).unwrap();
    let secret_b32 = uri
        .split("secret=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();
    (config, base32_decode(&secret_b32), dir)
}

fn current_totp(secret: &[u8], offset_steps: i64) -> String {
    let counter = (tunnello_broker::now_unix_secs() / 30 + offset_steps) as u64;
    totp_code(secret, counter)
}

/// Password login; returns the response (303 to /overview, or to
/// /login/mfa with a pending cookie when MFA is on).
async fn password_login(fx: &Fixture, password: &str) -> HttpResponse {
    let page = http(fx.admin, "GET", "/login", None, None).await;
    assert_eq!(page.status, 200);
    let anon = page.cookie("tunnello_login_csrf").unwrap();
    let csrf = csrf_from(&page.body);
    http(
        fx.admin,
        "POST",
        "/login",
        Some(&format!("tunnello_login_csrf={anon}")),
        Some(&form_encode(&[("csrf", &csrf), ("password", password)])),
    )
    .await
}

/// Submit a TOTP code for a pending session.
async fn submit_mfa(fx: &Fixture, pending_cookie: &str, code: &str) -> HttpResponse {
    let page = http(
        fx.admin,
        "GET",
        "/login/mfa",
        Some(&format!("tunnello_admin={pending_cookie}")),
        None,
    )
    .await;
    assert_eq!(page.status, 200, "MFA form: {}", page.body);
    let csrf = csrf_from(&page.body);
    http(
        fx.admin,
        "POST",
        "/login/mfa",
        Some(&format!("tunnello_admin={pending_cookie}")),
        Some(&form_encode(&[("csrf", &csrf), ("totp_code", code)])),
    )
    .await
}

#[tokio::test]
async fn totp_mfa_after_password_wrong_code_and_replay_rejected() {
    let (totp, secret, dir) = enrolled_totp("mfa-password");
    let fx = start_with(|dash| dash.totp = Some(totp)).await;

    let login = password_login(&fx, ADMIN_PASSWORD).await;
    assert_eq!(login.status, 303);
    assert_eq!(login.header("location"), Some("/login/mfa"));
    let pending = login.cookie("tunnello_admin").unwrap();

    // Half-authenticated: no dashboard page is reachable.
    let page = http(
        fx.admin,
        "GET",
        "/overview",
        Some(&format!("tunnello_admin={pending}")),
        None,
    )
    .await;
    assert_eq!(page.status, 303);
    assert_eq!(page.header("location"), Some("/login"));

    let wrong = submit_mfa(&fx, &pending, "000000").await;
    // (000000 could theoretically be the live code; then it would
    // have logged in and the rest of this test would fail loudly
    // rather than silently pass — probability 1e-6 per run.)
    assert_eq!(wrong.status, 401);

    let code = current_totp(&secret, 0);
    let done = submit_mfa(&fx, &pending, &code).await;
    assert_eq!(done.status, 303, "MFA completes: {}", done.body);
    let session = done.cookie("tunnello_admin").unwrap();
    assert_ne!(session, pending, "session id rotates after MFA");
    let page = http(
        fx.admin,
        "GET",
        "/overview",
        Some(&format!("tunnello_admin={session}")),
        None,
    )
    .await;
    assert_eq!(page.status, 200);
    // The pending id is dead.
    let page = http(
        fx.admin,
        "GET",
        "/login/mfa",
        Some(&format!("tunnello_admin={pending}")),
        None,
    )
    .await;
    assert_eq!(page.status, 303);

    // Replay: a fresh password login cannot reuse the same code.
    let login2 = password_login(&fx, ADMIN_PASSWORD).await;
    let pending2 = login2.cookie("tunnello_admin").unwrap();
    let replay = submit_mfa(&fx, &pending2, &code).await;
    assert_eq!(replay.status, 401, "TOTP replay rejected");
    assert_no_session(&fx, &replay).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn totp_mfa_after_oidc() {
    let idp = start_mock_idp(None).await;
    let oidc = oidc_config(&idp);
    let (totp, secret, dir) = enrolled_totp("mfa-oidc");
    let fx = start_with(|dash| {
        dash.oidc = Some(oidc);
        dash.totp = Some(totp);
    })
    .await;
    let (callback_path, binding, _) = begin_flow(&fx, &idp).await;
    let resp = callback(&fx, &callback_path, Some(&binding)).await;
    assert_eq!(resp.status, 303);
    assert_eq!(resp.header("location"), Some("/login/mfa"));
    let pending = resp.cookie("tunnello_admin").unwrap();
    let page = http(
        fx.admin,
        "GET",
        "/overview",
        Some(&format!("tunnello_admin={pending}")),
        None,
    )
    .await;
    assert_eq!(page.status, 303, "OIDC alone is not full auth with MFA on");
    let done = submit_mfa(&fx, &pending, &current_totp(&secret, 0)).await;
    assert_eq!(done.status, 303);
    assert_eq!(done.header("location"), Some("/overview"));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Session revocation
// ---------------------------------------------------------------------------

async fn full_login(fx: &Fixture) -> (String, String) {
    let login = password_login(fx, ADMIN_PASSWORD).await;
    assert_eq!(login.status, 303);
    let session = login.cookie("tunnello_admin").unwrap();
    let page = http(
        fx.admin,
        "GET",
        "/overview",
        Some(&format!("tunnello_admin={session}")),
        None,
    )
    .await;
    assert_eq!(page.status, 200);
    (session, csrf_from(&page.body))
}

async fn overview_status(fx: &Fixture, session: &str) -> u16 {
    http(
        fx.admin,
        "GET",
        "/overview",
        Some(&format!("tunnello_admin={session}")),
        None,
    )
    .await
    .status
}

#[tokio::test]
async fn logout_all_revokes_every_session() {
    let fx = start_with(|_| {}).await;
    let (session_a, csrf_a) = full_login(&fx).await;
    let (session_b, _csrf_b) = full_login(&fx).await;
    assert_eq!(overview_status(&fx, &session_b).await, 200);

    let resp = http(
        fx.admin,
        "POST",
        "/logout-all",
        Some(&format!("tunnello_admin={session_a}")),
        Some(&form_encode(&[("csrf", &csrf_a)])),
    )
    .await;
    assert_eq!(resp.status, 303);
    assert_eq!(
        overview_status(&fx, &session_a).await,
        303,
        "own session dead"
    );
    assert_eq!(
        overview_status(&fx, &session_b).await,
        303,
        "other session revoked; old cookie useless"
    );
}

#[tokio::test]
async fn password_change_revokes_other_sessions() {
    let fx = start_with(|_| {}).await;
    let (session_a, csrf_a) = full_login(&fx).await;
    let (session_b, _csrf_b) = full_login(&fx).await;

    let resp = http(
        fx.admin,
        "POST",
        "/password/change",
        Some(&format!("tunnello_admin={session_a}")),
        Some(&form_encode(&[
            ("csrf", &csrf_a),
            ("current_password", ADMIN_PASSWORD),
            ("new_password", "new-demo-password-456"),
            ("confirm_password", "new-demo-password-456"),
        ])),
    )
    .await;
    assert_eq!(resp.status, 303, "password changed: {}", resp.body);
    assert_eq!(overview_status(&fx, &session_a).await, 303);
    assert_eq!(
        overview_status(&fx, &session_b).await,
        303,
        "stolen-session eviction"
    );

    let old = password_login(&fx, ADMIN_PASSWORD).await;
    assert_eq!(old.status, 401, "old password dead");
    let new = password_login(&fx, "new-demo-password-456").await;
    assert_eq!(new.status, 303, "new password works");
}

#[tokio::test]
async fn password_change_requires_fresh_totp_when_mfa_on() {
    let (totp, secret, dir) = enrolled_totp("pw-stepup");
    let fx = start_with(|dash| dash.totp = Some(totp)).await;
    let login = password_login(&fx, ADMIN_PASSWORD).await;
    let pending = login.cookie("tunnello_admin").unwrap();
    let code = current_totp(&secret, 0);
    let done = submit_mfa(&fx, &pending, &code).await;
    let session = done.cookie("tunnello_admin").unwrap();
    let page = http(
        fx.admin,
        "GET",
        "/overview",
        Some(&format!("tunnello_admin={session}")),
        None,
    )
    .await;
    let csrf = csrf_from(&page.body);
    let change = |totp_code: Option<&str>| {
        let mut pairs = vec![
            ("csrf", csrf.as_str()),
            ("current_password", ADMIN_PASSWORD),
            ("new_password", "new-demo-password-456"),
            ("confirm_password", "new-demo-password-456"),
        ];
        if let Some(c) = totp_code {
            pairs.push(("totp_code", c));
        }
        form_encode(&pairs)
    };
    // No code, then the already-consumed login code: both refused.
    let resp = http(
        fx.admin,
        "POST",
        "/password/change",
        Some(&format!("tunnello_admin={session}")),
        Some(&change(None)),
    )
    .await;
    assert_eq!(resp.status, 401, "step-up required");
    let resp = http(
        fx.admin,
        "POST",
        "/password/change",
        Some(&format!("tunnello_admin={session}")),
        Some(&change(Some(&code))),
    )
    .await;
    assert_eq!(resp.status, 401, "consumed code cannot step up");
    // Next step's code (inside the ±1 window) works.
    let fresh = current_totp(&secret, 1);
    let resp = http(
        fx.admin,
        "POST",
        "/password/change",
        Some(&format!("tunnello_admin={session}")),
        Some(&change(Some(&fresh))),
    )
    .await;
    assert_eq!(resp.status, 303, "fresh code steps up: {}", resp.body);
    assert_eq!(
        overview_status(&fx, &session).await,
        303,
        "sessions revoked"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn revoke_hook_for_role_change_kills_sessions() {
    let fx = start_with(|_| {}).await;
    let (session, _csrf) = full_login(&fx).await;
    assert_eq!(overview_status(&fx, &session).await, 200);
    // The hook a role/permission change must call (RBAC lane).
    let dropped = fx.broker.revoke_all_admin_sessions();
    assert_eq!(dropped, 1);
    assert_eq!(overview_status(&fx, &session).await, 303);
}
