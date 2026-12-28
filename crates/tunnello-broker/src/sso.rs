//! Basic OIDC single sign-on + TOTP MFA for the single-admin dashboard
//! (core, MIT). Wave 6 lane C.
//!
//! Scope boundary, stated plainly: this module is the *basic* core
//! tier — one OpenID Provider, authorization-code flow with PKCE
//! (S256), an explicit `sub` allowlist for the one operator account,
//! and TOTP as the second factor. SAML, SCIM provisioning,
//! multi-IdP, group/role mapping from IdP claims and per-team policy
//! are commercial team-tier features; they are deliberately NOT in
//! this core and no commercial code belongs here.
//!
//! Security posture (fail-closed):
//! - All cryptography comes from `ring` (already the workspace TLS
//!   provider): RS256/ES256 JWS verification, HMAC-SHA1 for RFC 6238
//!   TOTP, AES-256-GCM for the TOTP secret at rest, SHA-256 for PKCE
//!   and state hashing. Nothing cryptographic is hand-rolled; this
//!   module is protocol glue (discovery, token exchange, claim
//!   checks) around those primitives.
//! - `state` and `nonce` are 256-bit random, single-use, 10-minute
//!   TTL, and the flow is additionally bound to the browser that
//!   started it via a random cookie value whose hash is stored with
//!   the pending flow (login-CSRF / code-injection defence).
//! - The ID token is accepted only when: signature verifies against
//!   the IdP JWKS under an allowlisted algorithm (`RS256`/`ES256`;
//!   `none` and every `HS*` are refused, so a client secret can never
//!   become a signing key), `iss` matches the configured issuer
//!   exactly, `aud`/`azp` name this client, `exp`/`iat`/`nbf` are in
//!   window (60 s clock skew), `nonce` matches the pending flow, and
//!   `sub` is on the operator allowlist. An empty allowlist refuses
//!   every login — SSO can never silently become "any account at
//!   this IdP is admin".
//! - IdP endpoints must be HTTPS. Plain HTTP is accepted only for a
//!   loopback issuer when the operator explicitly sets
//!   `allow_insecure_loopback` (local mock IdP in tests/dev); the
//!   CLI never sets it.
//! - TLS to the IdP verifies against the OS trust store
//!   (`rustls-native-certs`) or an operator-supplied CA PEM file for
//!   a private IdP. Redirects are never followed, responses are
//!   size-bounded, and the access token from the token response is
//!   dropped unread — only the ID token is used, and neither token
//!   is logged, audited or stored.
//! - The TOTP secret is stored AES-256-GCM-encrypted under a
//!   separate mode-600 key file; the last accepted counter is
//!   persisted with it so a code cannot be replayed even across a
//!   broker restart inside its validity window.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::{atomic_write_600, now_unix_secs, BrokerError};

/// Pending OIDC flow lifetime (state/nonce/verifier).
pub const OIDC_FLOW_TTL_SECS: i64 = 600;
/// Hard cap on concurrent pending flows; oldest are evicted first so
/// an unauthenticated flood cannot grow memory without bound.
pub const MAX_PENDING_FLOWS: usize = 64;
/// Clock-skew allowance for `exp`/`iat`/`nbf`.
pub const CLOCK_SKEW_SECS: i64 = 60;
const DISCOVERY_CACHE_SECS: i64 = 3600;
const JWKS_CACHE_SECS: i64 = 3600;
/// Minimum gap between forced JWKS refetches on an unknown `kid`, so
/// forged tokens cannot turn the broker into a JWKS fetch amplifier.
const JWKS_REFETCH_MIN_GAP_SECS: i64 = 60;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_RESPONSE: usize = 256 * 1024;
const TOTP_STEP_SECS: i64 = 30;
const TOTP_DIGITS: u32 = 6;
const TOTP_AAD: &[u8] = b"tunnello-admin-totp-v1";

/// Failure of an SSO/MFA step. `code()` is a stable, secret-free
/// reason suitable for the audit log; the dashboard shows the user
/// one generic message regardless of which check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsoError {
    Config,
    Discovery,
    Network,
    TokenEndpoint,
    StateMismatch,
    BindingMismatch,
    FlowExpired,
    BadToken,
    BadSignature,
    IssuerMismatch,
    AudienceMismatch,
    TokenExpired,
    NonceMismatch,
    SubjectNotAllowed,
}

impl SsoError {
    pub fn code(&self) -> &'static str {
        match self {
            SsoError::Config => "config",
            SsoError::Discovery => "discovery",
            SsoError::Network => "network",
            SsoError::TokenEndpoint => "token_endpoint",
            SsoError::StateMismatch => "state_mismatch",
            SsoError::BindingMismatch => "binding_mismatch",
            SsoError::FlowExpired => "flow_expired",
            SsoError::BadToken => "bad_token",
            SsoError::BadSignature => "bad_signature",
            SsoError::IssuerMismatch => "issuer_mismatch",
            SsoError::AudienceMismatch => "audience_mismatch",
            SsoError::TokenExpired => "token_expired",
            SsoError::NonceMismatch => "nonce_mismatch",
            SsoError::SubjectNotAllowed => "subject_not_allowed",
        }
    }
}

impl fmt::Display for SsoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SSO step failed ({})", self.code())
    }
}

impl std::error::Error for SsoError {}

/// One-IdP OIDC configuration for the dashboard. `None` in
/// `DashboardConfig` means password-only login (the pre-Wave-6
/// behaviour, unchanged).
#[derive(Clone)]
pub struct OidcConfig {
    /// Issuer identifier, e.g. `https://id.example.com/realms/main`.
    /// Must match the discovery document and every ID token exactly.
    pub issuer: String,
    pub client_id: String,
    /// Confidential-client secret, read from a mode-600 file by the
    /// CLI (never argv). `None` = public client; PKCE still applies.
    pub client_secret: Option<String>,
    /// Must exactly match a redirect URI registered at the IdP,
    /// e.g. `https://broker.example.com/login/oidc/callback`.
    pub redirect_uri: String,
    /// `sub` values allowed to become the admin. Required non-empty.
    pub allowed_subjects: Vec<String>,
    /// Optional CA PEM file replacing the OS trust store for IdP
    /// TLS (private IdP). The file holds public CA certificates.
    pub ca_pem: Option<PathBuf>,
    /// Test/dev only: permit `http://` loopback issuer/endpoints
    /// (local mock IdP). The CLI never enables this.
    pub allow_insecure_loopback: bool,
}

impl fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("allowed_subjects", &self.allowed_subjects.len())
            .field("ca_pem", &self.ca_pem)
            .field("allow_insecure_loopback", &self.allow_insecure_loopback)
            .finish()
    }
}

impl OidcConfig {
    pub fn validate(&self) -> Result<(), BrokerError> {
        let bad = |msg: &str| BrokerError::Config(format!("OIDC config: {msg}"));
        if self.client_id.trim().is_empty() {
            return Err(bad("client_id must not be empty"));
        }
        if self.allowed_subjects.is_empty()
            || self.allowed_subjects.iter().any(|s| s.trim().is_empty())
        {
            return Err(bad(
                "allowed_subjects must list at least one IdP subject (sub); \
                 refusing SSO that would admit any account at the IdP",
            ));
        }
        let issuer = parse_url(&self.issuer).map_err(|_| bad("issuer is not a valid URL"))?;
        if issuer.query.is_some() {
            return Err(bad("issuer must not carry a query string"));
        }
        self.check_endpoint(&issuer, "issuer")?;
        let redirect =
            parse_url(&self.redirect_uri).map_err(|_| bad("redirect_uri is not a valid URL"))?;
        // The redirect target is the dashboard itself: HTTPS, or
        // loopback HTTP for a loopback-bound dashboard / local dev.
        if !redirect.https && !redirect.is_loopback() {
            return Err(bad(
                "redirect_uri must be https (or http on loopback for local use)",
            ));
        }
        if let Some(ca) = &self.ca_pem {
            let pem = crate::capped_file::read_capped(ca, crate::capped_file::MAX_CA_PEM_BYTES)
                .map_err(|e| {
                    bad(&crate::capped_file::capped_error_message(
                        "CA",
                        crate::capped_file::MAX_CA_PEM_BYTES,
                        &e,
                    ))
                })?;
            if !pem.windows(27).any(|w| w == b"-----BEGIN CERTIFICATE-----") {
                return Err(bad("CA file contains no PEM certificate"));
            }
        }
        Ok(())
    }

    fn check_endpoint(&self, url: &ParsedUrl, what: &str) -> Result<(), BrokerError> {
        if url.https {
            return Ok(());
        }
        if self.allow_insecure_loopback && url.is_loopback() {
            return Ok(());
        }
        Err(BrokerError::Config(format!(
            "OIDC config: {what} must be https{}",
            if url.is_loopback() {
                " (plain http loopback is test/dev only and is not enabled)"
            } else {
                ""
            }
        )))
    }

    fn issuer_normalized(&self) -> &str {
        self.issuer.trim_end_matches('/')
    }
}

/// TOTP MFA configuration: where the encrypted secret and its key
/// live. Created by `tunnello-broker admin totp-enroll`.
#[derive(Debug, Clone)]
pub struct TotpConfig {
    pub secret_file: PathBuf,
    pub key_file: PathBuf,
}

/// What `begin` hands the dashboard: where to send the browser and
/// the binding value to set as a cookie for the callback.
pub struct BeginFlow {
    pub authorization_url: String,
    pub browser_binding: String,
}

/// The verified identity. Only the subject is kept; profile claims
/// (name/email) are neither needed nor stored for one admin.
#[derive(Debug, Clone)]
pub struct OidcIdentity {
    pub subject: String,
}

struct PendingFlow {
    nonce: String,
    code_verifier: String,
    binding_hash: String,
    expires_at: i64,
}

#[derive(Clone, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    code_challenge_methods_supported: Option<Vec<String>>,
}

struct Cached<T> {
    value: T,
    fetched_at: i64,
}

/// Stateful OIDC relying-party client: discovery/JWKS caches plus
/// the pending-flow table. One instance per dashboard.
pub struct OidcClient {
    config: OidcConfig,
    discovery: Mutex<Option<Cached<Discovery>>>,
    jwks: Mutex<Option<Cached<serde_json::Value>>>,
    jwks_last_forced_refetch: Mutex<i64>,
    pending: Mutex<HashMap<String, PendingFlow>>,
}

impl OidcClient {
    pub fn new(config: OidcConfig) -> Self {
        Self {
            config,
            discovery: Mutex::new(None),
            jwks: Mutex::new(None),
            jwks_last_forced_refetch: Mutex::new(0),
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    async fn discovery(&self) -> Result<Discovery, SsoError> {
        let now = now_unix_secs();
        if let Some(cached) = self.discovery.lock().unwrap().as_ref() {
            if now - cached.fetched_at < DISCOVERY_CACHE_SECS {
                return Ok(cached.value.clone());
            }
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.config.issuer_normalized()
        );
        let (status, body) = http_request(&self.config, "GET", &url, &[], None).await?;
        if status != 200 {
            return Err(SsoError::Discovery);
        }
        let doc: Discovery = serde_json::from_slice(&body).map_err(|_| SsoError::Discovery)?;
        // The discovery document must speak for the configured
        // issuer, and every endpoint we will talk to must pass the
        // same transport rule as the issuer itself.
        if doc.issuer.trim_end_matches('/') != self.config.issuer_normalized() {
            return Err(SsoError::Discovery);
        }
        for endpoint in [
            &doc.authorization_endpoint,
            &doc.token_endpoint,
            &doc.jwks_uri,
        ] {
            let parsed = parse_url(endpoint).map_err(|_| SsoError::Discovery)?;
            self.config
                .check_endpoint(&parsed, "IdP endpoint")
                .map_err(|_| SsoError::Discovery)?;
        }
        // PKCE S256 must be on offer, unless this is a confidential
        // client (secret + PKCE both sent; a non-advertising IdP
        // then still cannot be code-injected without the secret).
        if let Some(methods) = &doc.code_challenge_methods_supported {
            if !methods.iter().any(|m| m == "S256") && self.config.client_secret.is_none() {
                return Err(SsoError::Discovery);
            }
        } else if self.config.client_secret.is_none() {
            return Err(SsoError::Discovery);
        }
        *self.discovery.lock().unwrap() = Some(Cached {
            value: doc.clone(),
            fetched_at: now,
        });
        Ok(doc)
    }

    async fn jwks(&self, force_refetch: bool) -> Result<serde_json::Value, SsoError> {
        let now = now_unix_secs();
        if !force_refetch {
            if let Some(cached) = self.jwks.lock().unwrap().as_ref() {
                if now - cached.fetched_at < JWKS_CACHE_SECS {
                    return Ok(cached.value.clone());
                }
            }
        } else {
            let mut last = self.jwks_last_forced_refetch.lock().unwrap();
            if now - *last < JWKS_REFETCH_MIN_GAP_SECS {
                // Too soon: serve the cache (or fail) rather than
                // letting forged kids amplify into IdP traffic.
                if let Some(cached) = self.jwks.lock().unwrap().as_ref() {
                    return Ok(cached.value.clone());
                }
                return Err(SsoError::Discovery);
            }
            *last = now;
        }
        let discovery = self.discovery().await?;
        let (status, body) =
            http_request(&self.config, "GET", &discovery.jwks_uri, &[], None).await?;
        if status != 200 {
            return Err(SsoError::Discovery);
        }
        let doc: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| SsoError::Discovery)?;
        if doc.get("keys").and_then(|k| k.as_array()).is_none() {
            return Err(SsoError::Discovery);
        }
        *self.jwks.lock().unwrap() = Some(Cached {
            value: doc.clone(),
            fetched_at: now,
        });
        Ok(doc)
    }

    /// Start a flow: mint state/nonce/PKCE, remember them
    /// server-side, and return the authorization URL to redirect to.
    pub async fn begin(&self) -> Result<BeginFlow, SsoError> {
        let discovery = self.discovery().await?;
        let state = random_b64url(32);
        let nonce = random_b64url(32);
        let code_verifier = random_b64url(32);
        let browser_binding = random_b64url(32);
        let challenge = pkce_challenge(&code_verifier);
        let now = now_unix_secs();
        {
            let mut pending = self.pending.lock().unwrap();
            pending.retain(|_, f| f.expires_at > now);
            while pending.len() >= MAX_PENDING_FLOWS {
                // Evict the flow closest to expiry.
                let Some(oldest) = pending
                    .iter()
                    .min_by_key(|(_, f)| f.expires_at)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                pending.remove(&oldest);
            }
            pending.insert(
                sha256_hex(&state),
                PendingFlow {
                    nonce: nonce.clone(),
                    code_verifier,
                    binding_hash: sha256_hex(&browser_binding),
                    expires_at: now + OIDC_FLOW_TTL_SECS,
                },
            );
        }
        let sep = if discovery.authorization_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        let authorization_url = format!(
            "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope=openid\
             &state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
            discovery.authorization_endpoint,
            form_encode(&self.config.client_id),
            form_encode(&self.config.redirect_uri),
            form_encode(&state),
            form_encode(&nonce),
            form_encode(&challenge),
        );
        Ok(BeginFlow {
            authorization_url,
            browser_binding,
        })
    }

    /// Finish a flow from the callback parameters. The pending flow
    /// is consumed whether verification succeeds or fails, so a
    /// state can never be presented twice.
    pub async fn complete(
        &self,
        code: &str,
        state: &str,
        browser_binding: Option<&str>,
    ) -> Result<OidcIdentity, SsoError> {
        if code.is_empty() || code.len() > 4096 || state.is_empty() || state.len() > 512 {
            return Err(SsoError::StateMismatch);
        }
        let flow = self
            .pending
            .lock()
            .unwrap()
            .remove(&sha256_hex(state))
            .ok_or(SsoError::StateMismatch)?;
        if flow.expires_at <= now_unix_secs() {
            return Err(SsoError::FlowExpired);
        }
        let binding = browser_binding.unwrap_or("");
        if binding.is_empty() || !ct_eq(&sha256_hex(binding), &flow.binding_hash) {
            return Err(SsoError::BindingMismatch);
        }
        let discovery = self.discovery().await?;
        let mut form = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}",
            form_encode(code),
            form_encode(&self.config.redirect_uri),
            form_encode(&flow.code_verifier),
        );
        let mut headers: Vec<(String, String)> = vec![(
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        )];
        match &self.config.client_secret {
            Some(secret) => {
                // RFC 6749 §2.3.1: form-encode each half before
                // joining with ':' for HTTP Basic client auth.
                let basic = STANDARD.encode(format!(
                    "{}:{}",
                    form_encode(&self.config.client_id),
                    form_encode(secret)
                ));
                headers.push(("Authorization".into(), format!("Basic {basic}")));
            }
            None => {
                form.push_str(&format!(
                    "&client_id={}",
                    form_encode(&self.config.client_id)
                ));
            }
        }
        let (status, body) = http_request(
            &self.config,
            "POST",
            &discovery.token_endpoint,
            &headers,
            Some(form.as_bytes()),
        )
        .await?;
        if status != 200 {
            return Err(SsoError::TokenEndpoint);
        }
        let token_response: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| SsoError::TokenEndpoint)?;
        let id_token = token_response
            .get("id_token")
            .and_then(|v| v.as_str())
            .ok_or(SsoError::TokenEndpoint)?;
        self.verify_id_token(id_token, &flow.nonce).await
    }

    async fn verify_id_token(
        &self,
        id_token: &str,
        expected_nonce: &str,
    ) -> Result<OidcIdentity, SsoError> {
        let (header, claims, signing_input, signature) = split_jwt(id_token)?;
        let alg = header
            .get("alg")
            .and_then(|v| v.as_str())
            .ok_or(SsoError::BadToken)?;
        if alg != "RS256" && alg != "ES256" {
            return Err(SsoError::BadToken);
        }
        if let Some(typ) = header.get("typ").and_then(|v| v.as_str()) {
            if !typ.eq_ignore_ascii_case("JWT") {
                return Err(SsoError::BadToken);
            }
        }
        let kid = header
            .get("kid")
            .and_then(|v| v.as_str())
            .filter(|k| !k.is_empty() && k.len() <= 256)
            .ok_or(SsoError::BadToken)?;
        let mut jwks = self.jwks(false).await?;
        if find_jwk(&jwks, kid).is_none() {
            // Key rotation: one rate-limited refetch, then give up.
            jwks = self.jwks(true).await?;
        }
        let jwk = find_jwk(&jwks, kid).ok_or(SsoError::BadSignature)?;
        verify_jws(alg, jwk, signing_input.as_bytes(), &signature)?;
        verify_claims(&self.config, &claims, expected_nonce, now_unix_secs())
    }
}

fn find_jwk<'a>(jwks: &'a serde_json::Value, kid: &str) -> Option<&'a serde_json::Value> {
    jwks.get("keys")?.as_array()?.iter().find(|key| {
        key.get("kid").and_then(|v| v.as_str()) == Some(kid)
            && key
                .get("use")
                .and_then(|v| v.as_str())
                .map(|u| u == "sig")
                .unwrap_or(true)
    })
}

fn split_jwt(
    token: &str,
) -> Result<(serde_json::Value, serde_json::Value, String, Vec<u8>), SsoError> {
    if token.len() > 16 * 1024 {
        return Err(SsoError::BadToken);
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(SsoError::BadToken);
    };
    let header: serde_json::Value =
        serde_json::from_slice(&b64url_decode(h)?).map_err(|_| SsoError::BadToken)?;
    let claims: serde_json::Value =
        serde_json::from_slice(&b64url_decode(p)?).map_err(|_| SsoError::BadToken)?;
    let signature = b64url_decode(s)?;
    Ok((header, claims, format!("{h}.{p}"), signature))
}

fn verify_jws(
    alg: &str,
    jwk: &serde_json::Value,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<(), SsoError> {
    use ring::signature::{
        RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
        RSA_PKCS1_2048_8192_SHA256,
    };
    let field = |name: &str| -> Result<Vec<u8>, SsoError> {
        let raw = jwk
            .get(name)
            .and_then(|v| v.as_str())
            .ok_or(SsoError::BadSignature)?;
        b64url_decode(raw).map_err(|_| SsoError::BadSignature)
    };
    match alg {
        "RS256" => {
            if jwk.get("kty").and_then(|v| v.as_str()) != Some("RSA") {
                return Err(SsoError::BadSignature);
            }
            let n = field("n")?;
            let e = field("e")?;
            // ring's algorithm already enforces 2048..=8192-bit
            // moduli; the explicit floor keeps the intent readable.
            let modulus_bits = n.iter().skip_while(|b| **b == 0).count().saturating_mul(8);
            if modulus_bits < 2048 {
                return Err(SsoError::BadSignature);
            }
            RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input, signature)
                .map_err(|_| SsoError::BadSignature)
        }
        "ES256" => {
            if jwk.get("kty").and_then(|v| v.as_str()) != Some("EC")
                || jwk.get("crv").and_then(|v| v.as_str()) != Some("P-256")
                || signature.len() != 64
            {
                return Err(SsoError::BadSignature);
            }
            let x = field("x")?;
            let y = field("y")?;
            if x.len() != 32 || y.len() != 32 {
                return Err(SsoError::BadSignature);
            }
            let mut point = Vec::with_capacity(65);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(signing_input, signature)
                .map_err(|_| SsoError::BadSignature)
        }
        _ => Err(SsoError::BadToken),
    }
}

fn verify_claims(
    config: &OidcConfig,
    claims: &serde_json::Value,
    expected_nonce: &str,
    now: i64,
) -> Result<OidcIdentity, SsoError> {
    let iss = claims
        .get("iss")
        .and_then(|v| v.as_str())
        .ok_or(SsoError::BadToken)?;
    if iss.trim_end_matches('/') != config.issuer_normalized() {
        return Err(SsoError::IssuerMismatch);
    }
    // aud: string or array; azp rules per OpenID Connect Core §3.1.3.7.
    let audiences: Vec<&str> = match claims.get("aud") {
        Some(serde_json::Value::String(s)) => vec![s.as_str()],
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .map(|v| v.as_str().ok_or(SsoError::BadToken))
            .collect::<Result<_, _>>()?,
        _ => return Err(SsoError::BadToken),
    };
    if !audiences.iter().any(|a| *a == config.client_id) {
        return Err(SsoError::AudienceMismatch);
    }
    match claims.get("azp").and_then(|v| v.as_str()) {
        Some(azp) if azp != config.client_id => return Err(SsoError::AudienceMismatch),
        None if audiences.len() > 1 => return Err(SsoError::AudienceMismatch),
        _ => {}
    }
    let exp = claims
        .get("exp")
        .and_then(|v| v.as_i64())
        .ok_or(SsoError::BadToken)?;
    if now > exp.saturating_add(CLOCK_SKEW_SECS) {
        return Err(SsoError::TokenExpired);
    }
    let iat = claims
        .get("iat")
        .and_then(|v| v.as_i64())
        .ok_or(SsoError::BadToken)?;
    if iat > now.saturating_add(CLOCK_SKEW_SECS) {
        return Err(SsoError::BadToken);
    }
    if let Some(nbf) = claims.get("nbf").and_then(|v| v.as_i64()) {
        if now.saturating_add(CLOCK_SKEW_SECS) < nbf {
            return Err(SsoError::BadToken);
        }
    }
    let nonce = claims
        .get("nonce")
        .and_then(|v| v.as_str())
        .ok_or(SsoError::NonceMismatch)?;
    if !ct_eq(nonce, expected_nonce) {
        return Err(SsoError::NonceMismatch);
    }
    let subject = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && s.len() <= 512)
        .ok_or(SsoError::BadToken)?;
    if !config
        .allowed_subjects
        .iter()
        .any(|allowed| ct_eq(allowed, subject))
    {
        return Err(SsoError::SubjectNotAllowed);
    }
    Ok(OidcIdentity {
        subject: subject.to_string(),
    })
}

// ---------------------------------------------------------------------------
// Minimal URL handling + bounded HTTP(S) client for IdP endpoints.
// Deliberately not a general HTTP stack: no redirects, no cookies,
// no compression, hard size/time bounds. TLS verification is rustls
// with the OS trust store (or the operator CA file).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    path: String,
    query: Option<String>,
}

impl ParsedUrl {
    fn is_loopback(&self) -> bool {
        self.host.eq_ignore_ascii_case("localhost")
            || self
                .host
                .parse::<IpAddr>()
                .map(|ip| ip.is_loopback())
                .unwrap_or(false)
    }

    fn host_header(&self) -> String {
        let default_port = if self.https { 443 } else { 80 };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

fn parse_url(raw: &str) -> Result<ParsedUrl, ()> {
    if raw.is_empty()
        || raw.len() > 2048
        || raw.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'#')
    {
        return Err(());
    }
    let (https, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(());
    };
    let (authority, path_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(());
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, tail) = stripped.split_once(']').ok_or(())?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| ())?,
            None if tail.is_empty() => {
                if https {
                    443
                } else {
                    80
                }
            }
            None => return Err(()),
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                (host.to_string(), p.parse::<u16>().map_err(|_| ())?)
            }
            _ => (authority.to_string(), if https { 443 } else { 80 }),
        }
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'_'))
    {
        return Err(());
    }
    let (path, query) = match path_query.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (path_query.to_string(), None),
    };
    Ok(ParsedUrl {
        https,
        host,
        port,
        path: if path.is_empty() { "/".into() } else { path },
        query,
    })
}

fn tls_client_config(config: &OidcConfig) -> Result<Arc<rustls::ClientConfig>, SsoError> {
    #[allow(deprecated)] // ring is the single workspace-chosen provider
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| SsoError::Config)?;
    let mut roots = rustls::RootCertStore::empty();
    match &config.ca_pem {
        Some(path) => {
            // Size-capped like every operator file (lab.17
            // lane A); any failure stays the fixed Config error.
            let pem = crate::capped_file::read_capped(path, crate::capped_file::MAX_CA_PEM_BYTES)
                .map_err(|_| SsoError::Config)?;
            use rustls::pki_types::pem::PemObject as _;
            let mut added = 0usize;
            for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
                let cert = cert.map_err(|_| SsoError::Config)?;
                roots.add(cert).map_err(|_| SsoError::Config)?;
                added += 1;
            }
            if added == 0 {
                return Err(SsoError::Config);
            }
        }
        None => {
            let native = rustls_native_certs::load_native_certs();
            if native.certs.is_empty() {
                return Err(SsoError::Config);
            }
            for cert in native.certs {
                // Individual unparsable OS roots are skipped by
                // design in rustls-native-certs consumers; an empty
                // store (checked above) is the fail-closed case.
                let _ = roots.add(cert);
            }
            if roots.is_empty() {
                return Err(SsoError::Config);
            }
        }
    }
    Ok(Arc::new(
        builder.with_root_certificates(roots).with_no_client_auth(),
    ))
}

async fn http_request(
    config: &OidcConfig,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), SsoError> {
    let parsed = parse_url(url).map_err(|_| SsoError::Network)?;
    config
        .check_endpoint(&parsed, "IdP endpoint")
        .map_err(|_| SsoError::Network)?;
    let target = match &parsed.query {
        Some(q) => format!("{}?{q}", parsed.path),
        None => parsed.path.clone(),
    };
    let mut request = format!(
        "{method} {target} HTTP/1.1\r\nHost: {}\r\nUser-Agent: tunnello-broker\r\n\
         Accept: application/json\r\nConnection: close\r\n",
        parsed.host_header()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    let mut wire = request.into_bytes();
    if let Some(body) = body {
        wire.extend_from_slice(body);
    }

    let exchange = async {
        let tcp = TcpStream::connect((parsed.host.as_str(), parsed.port))
            .await
            .map_err(|_| SsoError::Network)?;
        let raw = if parsed.https {
            let tls_config = tls_client_config(config)?;
            let server_name = rustls::pki_types::ServerName::try_from(parsed.host.clone())
                .map_err(|_| SsoError::Network)?;
            let connector = tokio_rustls::TlsConnector::from(tls_config);
            let mut stream = connector
                .connect(server_name, tcp)
                .await
                .map_err(|_| SsoError::Network)?;
            stream
                .write_all(&wire)
                .await
                .map_err(|_| SsoError::Network)?;
            read_bounded(&mut stream).await?
        } else {
            let mut stream = tcp;
            stream
                .write_all(&wire)
                .await
                .map_err(|_| SsoError::Network)?;
            read_bounded(&mut stream).await?
        };
        parse_http_response(&raw)
    };
    timeout(HTTP_TIMEOUT, exchange)
        .await
        .map_err(|_| SsoError::Network)?
}

async fn read_bounded<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Vec<u8>, SsoError> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| SsoError::Network)?;
        if n == 0 {
            return Ok(buf);
        }
        if buf.len() + n > MAX_HTTP_RESPONSE + 16 * 1024 {
            return Err(SsoError::Network);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), SsoError> {
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(SsoError::Network)?;
    let head = std::str::from_utf8(&raw[..head_end]).map_err(|_| SsoError::Network)?;
    let mut lines = head.lines();
    let status_line = lines.next().ok_or(SsoError::Network)?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or(SsoError::Network)?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            match name.trim().to_ascii_lowercase().as_str() {
                "content-length" => {
                    // Duplicate or unparsable Content-Length from an
                    // IdP is refused, not silently reinterpreted.
                    if content_length.is_some() {
                        return Err(SsoError::Network);
                    }
                    content_length = Some(value.trim().parse().map_err(|_| SsoError::Network)?);
                }
                "transfer-encoding" => {
                    chunked = value.to_ascii_lowercase().contains("chunked");
                }
                // We never advertise compression; a compressed
                // body is refused rather than decoded by hand.
                "content-encoding" if !value.trim().eq_ignore_ascii_case("identity") => {
                    return Err(SsoError::Network);
                }
                _ => {}
            }
        }
    }
    if chunked && content_length.is_some() {
        return Err(SsoError::Network);
    }
    let body = &raw[head_end + 4..];
    let decoded = if chunked {
        decode_chunked(body)?
    } else if let Some(len) = content_length {
        if body.len() < len {
            return Err(SsoError::Network);
        }
        body[..len].to_vec()
    } else {
        body.to_vec()
    };
    if decoded.len() > MAX_HTTP_RESPONSE {
        return Err(SsoError::Network);
    }
    Ok((status, decoded))
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, SsoError> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or(SsoError::Network)?;
        let size_text = std::str::from_utf8(&rest[..line_end]).map_err(|_| SsoError::Network)?;
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| SsoError::Network)?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        // Checked arithmetic: a chunk size near usize::MAX must be
        // a clean error, not an overflow panic (Lane A fuzz).
        let need = size.checked_add(2).ok_or(SsoError::Network)?;
        let total = out.len().checked_add(size).ok_or(SsoError::Network)?;
        if rest.len() < need || total > MAX_HTTP_RESPONSE {
            return Err(SsoError::Network);
        }
        out.extend_from_slice(&rest[..size]);
        if &rest[size..size + 2] != b"\r\n" {
            return Err(SsoError::Network);
        }
        rest = &rest[size + 2..];
    }
}

// ---------------------------------------------------------------------------
// Small shared helpers (encoding only; crypto stays in ring)
// ---------------------------------------------------------------------------

pub(crate) fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

fn random_b64url(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn sha256_hex(data: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// RFC 7636 S256 code challenge for a verifier.
pub fn pkce_challenge(verifier: &str) -> String {
    use sha2::{Digest, Sha256};
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn b64url_decode(raw: &str) -> Result<Vec<u8>, SsoError> {
    URL_SAFE_NO_PAD
        .decode(raw.trim_end_matches('='))
        .map_err(|_| SsoError::BadToken)
}

/// `application/x-www-form-urlencoded` encoding (RFC 6749 Appendix B
/// set: unreserved characters pass through, everything else %XX).
pub(crate) fn form_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let n = u64::from_be_bytes([0, 0, 0, buf[0], buf[1], buf[2], buf[3], buf[4]]);
        let chars = match chunk.len() {
            1 => 2,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => 8,
        };
        for i in 0..chars {
            let shift = 35 - 5 * i;
            out.push(BASE32_ALPHABET[((n >> shift) & 31) as usize] as char);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// TOTP MFA (RFC 6238, HMAC-SHA1 via ring) with encrypted secret at rest
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct TotpFile {
    v: u32,
    /// Base64 AES-256-GCM nonce (12 bytes, fresh per write).
    nonce: String,
    /// Base64 ciphertext+tag of the raw TOTP secret.
    ciphertext: String,
    /// Last counter accepted; persisted so replay fails even after
    /// a restart inside the code's validity window. Not secret.
    last_counter: Option<u64>,
}

/// Loaded TOTP state for the dashboard. Verification consumes the
/// code: the same code (or any older-window code) never works twice.
pub struct TotpGuard {
    secret: Vec<u8>,
    key: [u8; 32],
    secret_file: PathBuf,
    last_counter: Mutex<Option<u64>>,
}

impl TotpGuard {
    /// Load and decrypt. Any problem is a hard error: a broker
    /// configured for MFA must never start with MFA silently off.
    pub fn load(config: &TotpConfig) -> Result<Self, BrokerError> {
        let bad = |msg: String| BrokerError::Config(format!("TOTP config: {msg}"));
        let key = read_totp_key(&config.key_file)?;
        let raw = crate::capped_file::read_capped_string(
            &config.secret_file,
            crate::capped_file::MAX_SECRET_FILE_BYTES,
        )
        .map_err(|e| {
            bad(crate::capped_file::capped_error_message(
                "TOTP secret",
                crate::capped_file::MAX_SECRET_FILE_BYTES,
                &e,
            ))
        })?;
        let file: TotpFile = serde_json::from_str(&raw)
            .map_err(|_| bad("TOTP secret file is not in the expected format".into()))?;
        if file.v != 1 {
            return Err(bad(format!(
                "unsupported TOTP secret file version {}",
                file.v
            )));
        }
        let secret = decrypt_totp_secret(&key, &file)
            .ok_or_else(|| bad("TOTP secret does not decrypt with the key file".into()))?;
        if secret.len() < 16 {
            return Err(bad("TOTP secret is too short".into()));
        }
        Ok(Self {
            secret,
            key,
            secret_file: config.secret_file.clone(),
            last_counter: Mutex::new(file.last_counter),
        })
    }

    /// Verify a presented code at `now` (unix seconds), accepting
    /// the previous/current/next 30 s step for clock drift, and
    /// consume it. Returns true exactly once per code.
    pub fn verify_and_consume(&self, code: &str, now: i64) -> bool {
        let code = code.trim();
        if code.len() != TOTP_DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if now < 0 {
            return false;
        }
        let current = (now / TOTP_STEP_SECS) as u64;
        let mut matched: Option<u64> = None;
        for counter in [current.wrapping_sub(1), current, current + 1] {
            if current == 0 && counter == u64::MAX {
                continue;
            }
            if ct_eq(&totp_code(&self.secret, counter), code) {
                matched = Some(counter);
            }
        }
        let Some(counter) = matched else {
            return false;
        };
        let mut last = self.last_counter.lock().unwrap();
        if last.map(|l| counter <= l).unwrap_or(false) {
            return false; // replay (or older window after a newer use)
        }
        *last = Some(counter);
        // Persist before reporting success; if the write fails the
        // in-memory guard still blocks replay for this process, and
        // the operator sees the warning. Failing the login instead
        // would lock the admin out over a disk hiccup.
        if let Err(e) = self.persist(counter) {
            eprintln!("tunnello-broker: WARNING cannot persist TOTP replay counter: {e}");
        }
        true
    }

    fn persist(&self, last_counter: u64) -> Result<(), BrokerError> {
        let file = encrypt_totp_secret(&self.key, &self.secret, Some(last_counter))?;
        let json = serde_json::to_string(&file)
            .map_err(|e| BrokerError::Config(format!("TOTP state encode: {e}")))?;
        atomic_write_600(&self.secret_file, json.as_bytes(), "admin-totp")
    }
}

/// RFC 6238 code for one counter (6 digits, SHA-1). Public so tests
/// and operator tooling can pin the algorithm to the RFC vectors.
pub fn totp_code(secret: &[u8], counter: u64) -> String {
    // HMAC-SHA1 is what RFC 6238 authenticator apps implement; ring
    // names it "for legacy use" because SHA-1 is not a general
    // purpose hash choice any more — inside HMAC-TOTP it is the
    // interoperable standard, not a hand-rolled substitute.
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = ring::hmac::sign(&key, &counter.to_be_bytes());
    let digest = tag.as_ref();
    let offset = (digest[19] & 0x0f) as usize;
    let binary = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    format!(
        "{:0width$}",
        binary % 10u32.pow(TOTP_DIGITS),
        width = TOTP_DIGITS as usize
    )
}

fn read_totp_key(path: &std::path::Path) -> Result<[u8; 32], BrokerError> {
    let raw =
        crate::capped_file::read_capped_string(path, crate::capped_file::MAX_SECRET_FILE_BYTES)
            .map_err(|e| {
                BrokerError::Config(format!(
                    "TOTP config: {}",
                    crate::capped_file::capped_error_message(
                        "key",
                        crate::capped_file::MAX_SECRET_FILE_BYTES,
                        &e,
                    )
                ))
            })?;
    let bytes = STANDARD
        .decode(raw.trim())
        .map_err(|_| BrokerError::Config("TOTP config: key file is not base64".into()))?;
    bytes
        .try_into()
        .map_err(|_| BrokerError::Config("TOTP config: key file must hold exactly 32 bytes".into()))
}

fn encrypt_totp_secret(
    key: &[u8; 32],
    secret: &[u8],
    last_counter: Option<u64>,
) -> Result<TotpFile, BrokerError> {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| BrokerError::Config("TOTP config: bad encryption key".into()))?;
    let sealing = LessSafeKey::new(unbound);
    let mut in_out = secret.to_vec();
    sealing
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(TOTP_AAD),
            &mut in_out,
        )
        .map_err(|_| BrokerError::Config("TOTP config: cannot encrypt secret".into()))?;
    Ok(TotpFile {
        v: 1,
        nonce: STANDARD.encode(nonce_bytes),
        ciphertext: STANDARD.encode(in_out),
        last_counter,
    })
}

fn decrypt_totp_secret(key: &[u8; 32], file: &TotpFile) -> Option<Vec<u8>> {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    let nonce_bytes: [u8; 12] = STANDARD.decode(&file.nonce).ok()?.try_into().ok()?;
    let mut in_out = STANDARD.decode(&file.ciphertext).ok()?;
    let unbound = UnboundKey::new(&AES_256_GCM, key).ok()?;
    let opening = LessSafeKey::new(unbound);
    let plain = opening
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(TOTP_AAD),
            &mut in_out,
        )
        .ok()?;
    Some(plain.to_vec())
}

/// Enrol TOTP: generate a fresh secret, write the key file (if
/// absent) and the encrypted secret file (both mode 600), and
/// return the `otpauth://` URI to show the operator exactly once.
/// Refuses to overwrite an existing secret file unless `force` —
/// silently rotating MFA would lock the operator out.
pub fn enroll_totp(
    config: &TotpConfig,
    issuer_label: &str,
    account_label: &str,
    force: bool,
) -> Result<String, BrokerError> {
    if config.secret_file.exists() && !force {
        return Err(BrokerError::Config(format!(
            "TOTP secret file {} already exists; pass --force to replace it \
             (the old authenticator entry will stop working)",
            config.secret_file.display()
        )));
    }
    let key: [u8; 32] = if config.key_file.exists() {
        read_totp_key(&config.key_file)?
    } else {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        atomic_write_600(
            &config.key_file,
            format!("{}\n", STANDARD.encode(key)).as_bytes(),
            "admin-totp-key",
        )?;
        key
    };
    let mut secret = vec![0u8; 20];
    OsRng.fill_bytes(&mut secret);
    let file = encrypt_totp_secret(&key, &secret, None)?;
    let json = serde_json::to_string(&file)
        .map_err(|e| BrokerError::Config(format!("TOTP state encode: {e}")))?;
    atomic_write_600(&config.secret_file, json.as_bytes(), "admin-totp")?;
    Ok(format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
        form_encode(issuer_label),
        form_encode(account_label),
        base32_encode(&secret),
        form_encode(issuer_label),
        TOTP_DIGITS,
        TOTP_STEP_SECS,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_matches_rfc7636_vector() {
        // RFC 7636 Appendix B.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn totp_matches_rfc6238_vectors() {
        // RFC 6238 Appendix B, SHA-1 seed, 8-digit values truncated
        // to this module's 6 digits.
        let secret = b"12345678901234567890";
        for (time, expected8) in [
            (59i64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ] {
            let code = totp_code(secret, (time / 30) as u64);
            assert_eq!(code, &expected8[2..], "time {time}");
        }
    }

    #[test]
    fn base32_matches_rfc4648_vectors() {
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(base32_encode(b"fo"), "MZXQ");
        assert_eq!(base32_encode(b"foo"), "MZXW6");
        assert_eq!(base32_encode(b"foob"), "MZXW6YQ");
        assert_eq!(base32_encode(b"fooba"), "MZXW6YTB");
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn url_parser_rejects_tricks() {
        for bad in [
            "https://user@id.example.com/",
            "https://id.example.com/#frag",
            "ftp://id.example.com/",
            "https:///path",
            "https://id.example.com:99999/",
            "https://id example.com/",
            "//id.example.com/",
            "https://id.example.com\\@evil.example/",
        ] {
            assert!(parse_url(bad).is_err(), "{bad}");
        }
        let ok = parse_url("https://id.example.com:8443/realms/main?x=1").unwrap();
        assert!(ok.https && ok.host == "id.example.com" && ok.port == 8443);
        assert_eq!(ok.path, "/realms/main");
        assert_eq!(ok.query.as_deref(), Some("x=1"));
        assert!(parse_url("http://127.0.0.1:8080/").unwrap().is_loopback());
        assert!(parse_url("http://[::1]:8080/").unwrap().is_loopback());
        assert!(!parse_url("http://192.168.1.5/").unwrap().is_loopback());
    }

    #[test]
    fn config_validation_fails_closed() {
        let base = OidcConfig {
            issuer: "https://id.example.com".into(),
            client_id: "tunnello-admin".into(),
            client_secret: None,
            redirect_uri: "https://broker.example.com/login/oidc/callback".into(),
            allowed_subjects: vec!["operator-1".into()],
            ca_pem: None,
            allow_insecure_loopback: false,
        };
        assert!(base.validate().is_ok());
        let mut no_subjects = base.clone();
        no_subjects.allowed_subjects.clear();
        assert!(no_subjects.validate().is_err());
        let mut http_issuer = base.clone();
        http_issuer.issuer = "http://id.example.com".into();
        assert!(http_issuer.validate().is_err());
        let mut http_loopback = base.clone();
        http_loopback.issuer = "http://127.0.0.1:8080".into();
        assert!(http_loopback.validate().is_err(), "flag off must refuse");
        http_loopback.allow_insecure_loopback = true;
        assert!(http_loopback.validate().is_ok());
        let mut http_redirect = base.clone();
        http_redirect.redirect_uri = "http://broker.example.com/login/oidc/callback".into();
        assert!(http_redirect.validate().is_err());
    }

    fn test_config() -> OidcConfig {
        OidcConfig {
            issuer: "https://id.example.com".into(),
            client_id: "tunnello-admin".into(),
            client_secret: None,
            redirect_uri: "https://broker.example.com/login/oidc/callback".into(),
            allowed_subjects: vec!["operator-1".into()],
            ca_pem: None,
            allow_insecure_loopback: false,
        }
    }

    #[test]
    fn claims_checks_cover_iss_aud_exp_nonce_sub() {
        let config = test_config();
        let now = 1_800_000_000i64;
        let good = serde_json::json!({
            "iss": "https://id.example.com",
            "aud": "tunnello-admin",
            "exp": now + 300,
            "iat": now - 10,
            "nonce": "n-123",
            "sub": "operator-1",
        });
        assert!(verify_claims(&config, &good, "n-123", now).is_ok());
        let case = |patch: serde_json::Value, nonce: &str| {
            let mut claims = good.clone();
            for (k, v) in patch.as_object().unwrap() {
                claims[k] = v.clone();
            }
            verify_claims(&config, &claims, nonce, now).map(|_| ())
        };
        assert_eq!(
            case(
                serde_json::json!({"iss": "https://evil.example.com"}),
                "n-123"
            ),
            Err(SsoError::IssuerMismatch)
        );
        assert_eq!(
            case(serde_json::json!({"aud": "other-client"}), "n-123"),
            Err(SsoError::AudienceMismatch)
        );
        assert_eq!(
            case(
                serde_json::json!({"aud": ["tunnello-admin", "other"]}),
                "n-123"
            ),
            Err(SsoError::AudienceMismatch),
            "multi-aud without azp"
        );
        assert!(case(
            serde_json::json!({"aud": ["tunnello-admin", "other"], "azp": "tunnello-admin"}),
            "n-123"
        )
        .is_ok());
        assert_eq!(
            case(serde_json::json!({"exp": now - 3600}), "n-123"),
            Err(SsoError::TokenExpired)
        );
        assert_eq!(
            case(serde_json::json!({}), "wrong-nonce"),
            Err(SsoError::NonceMismatch)
        );
        assert_eq!(
            case(serde_json::json!({"sub": "someone-else"}), "n-123"),
            Err(SsoError::SubjectNotAllowed)
        );
        assert_eq!(
            case(serde_json::json!({"iat": now + 3600}), "n-123"),
            Err(SsoError::BadToken)
        );
    }

    #[test]
    fn totp_guard_consumes_and_blocks_replay_across_windows() {
        let dir = std::env::temp_dir().join(format!(
            "tunnello-totp-test-{}-{}",
            std::process::id(),
            random_b64url(6)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let config = TotpConfig {
            secret_file: dir.join("totp.json"),
            key_file: dir.join("totp.key"),
        };
        let uri = enroll_totp(&config, "Tunnello", "admin", false).unwrap();
        assert!(uri.starts_with("otpauth://totp/Tunnello:admin?secret="));
        // The secret file must not contain the base32 secret.
        let secret_b32 = uri
            .split("secret=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .to_string();
        let on_disk = std::fs::read_to_string(&config.secret_file).unwrap();
        assert!(!on_disk.contains(&secret_b32));
        // Re-enrol without force refuses.
        assert!(enroll_totp(&config, "Tunnello", "admin", false).is_err());

        let guard = TotpGuard::load(&config).unwrap();
        let now = 1_800_000_000i64;
        let counter = (now / 30) as u64;
        let code = totp_code(&guard.secret, counter);
        assert!(guard.verify_and_consume(&code, now));
        assert!(!guard.verify_and_consume(&code, now), "replay same window");
        assert!(
            !guard.verify_and_consume(&code, now + 30),
            "replay next window (previous-step acceptance)"
        );
        // An older-window code after a newer one was consumed fails.
        let older = totp_code(&guard.secret, counter - 1);
        assert!(!guard.verify_and_consume(&older, now));
        // Wrong format / wrong code fail; next step's code works.
        assert!(!guard.verify_and_consume("12345", now));
        assert!(!guard.verify_and_consume("abcdef", now));
        let next = totp_code(&guard.secret, counter + 1);
        assert!(guard.verify_and_consume(&next, now + 30));

        // Replay state survives a reload (broker restart).
        let guard2 = TotpGuard::load(&config).unwrap();
        assert!(!guard2.verify_and_consume(&next, now + 30));

        // Wrong key file fails closed at load.
        let wrong = TotpConfig {
            secret_file: config.secret_file.clone(),
            key_file: dir.join("wrong.key"),
        };
        atomic_write_600(
            &wrong.key_file,
            format!("{}\n", STANDARD.encode([7u8; 32])).as_bytes(),
            "test",
        )
        .unwrap();
        assert!(TotpGuard::load(&wrong).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunked_decoder_bounds_and_validates() {
        assert_eq!(
            decode_chunked(b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n").unwrap(),
            b"Wikipedia"
        );
        assert!(decode_chunked(b"zz\r\nWiki\r\n").is_err());
        assert!(decode_chunked(b"9\r\nWiki\r\n").is_err());
    }

    #[test]
    fn regression_chunked_huge_size_is_error_not_overflow() {
        // Lane A fuzz: size near usize::MAX overflowed `size + 2`.
        assert!(decode_chunked(b"ffffffffffffffff\r\nWiki\r\n").is_err());
        assert!(decode_chunked(b"fffffffffffffffe\r\nWiki\r\n").is_err());
        assert!(parse_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n"
        )
        .is_err());
        assert!(parse_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok"
        )
        .is_err());
        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\nok").is_err());
    }
}
