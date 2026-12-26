//! Customer-portal WebAuthn/passkey second factor (lab.7, staging).
//!
//! Scope, deliberately narrow and fail-closed:
//! - A passkey is an *alternative second factor* for portal
//!   customers who already have TOTP MFA enabled (`crate::portal_mfa`).
//!   It can satisfy the login challenge and step-up in place of a
//!   TOTP/recovery code. It is NOT passwordless login and NOT a
//!   standalone factor: enrolment requires TOTP enabled + password
//!   re-entry + a fresh step-up proof, so recovery always has the
//!   TOTP/recovery-code path if a device is lost. Disabling TOTP
//!   revokes every passkey (see portal handler).
//! - Ceremony verification (challenge, origin, RP ID hash, user
//!   verification, signature, signature-counter clone detection) is
//!   delegated to `webauthn-rs` 0.6 (Kanidm project, pure Rust, no
//!   OpenSSL in this version line). No cryptography is hand-rolled
//!   here; this module owns configuration locking, persistence,
//!   tenant scoping and ceremony lifetime only.
//! - RP ID and origin are operator configuration
//!   (`--portal-webauthn-rp-id` + `--portal-webauthn-origin`), never
//!   derived from `Host`/`Origin` request headers. Without both,
//!   passkey routes refuse (503) and TOTP remains the only second
//!   factor — removing the configuration never downgrades an
//!   MFA-enabled account to single-factor, it only removes the
//!   passkey option.
//! - Ceremony state (`PasskeyRegistration`/`PasskeyAuthentication`)
//!   lives server-side in memory, bound to one portal session,
//!   single-use (consumed on the finish attempt, success or
//!   failure) and expires after [`PORTAL_PASSKEY_CEREMONY_TTL_SECS`].
//!   The `danger-allow-state-serialisation` feature is NOT enabled.
//! - Credentials persist in SQLite (schema v9) as the `webauthn-rs`
//!   `Passkey` JSON (public key material only, no secrets).
//!   `credential_id` is globally unique, so one credential cannot be
//!   registered to two customers; every read/write is scoped by the
//!   session-derived `(username, account_id)` pair. Revocation is a
//!   soft delete checked again inside the authentication-apply
//!   transaction, so a credential revoked mid-ceremony cannot
//!   complete it. Enrol/revoke bump the session generation (other
//!   live sessions die; the acting session is rotated by the
//!   handler), matching the TOTP state-change rules.
//! - Attestation conveyance is `none` (the `start_passkey_*` API):
//!   no authenticator-model attestation is collected or claimed.
//!   User verification is required by the ceremony policy.

use std::collections::HashMap;
use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::store::TokenStore;
use crate::BrokerError;

/// Ceremony (challenge) lifetime. Matches the 300 s timeout the
/// library puts in the challenge options.
pub const PORTAL_PASSKEY_CEREMONY_TTL_SECS: i64 = 300;
/// Active passkeys per customer (staging cap, bounds DB/options size).
pub const PORTAL_PASSKEY_MAX_PER_CUSTOMER: i64 = 10;
/// Ceremony starts per customer per hour (portal sliding window).
pub const PORTAL_PASSKEY_START_MAX_PER_HOUR: usize = 30;
/// Label length cap (chars) for the customer-chosen device name.
pub const PORTAL_PASSKEY_LABEL_MAX_CHARS: usize = 64;

/// Operator-locked relying-party configuration. Both fields are
/// required together; validated once at startup (fail-closed: a bad
/// value refuses broker start instead of silently disabling or
/// widening the origin check).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalWebauthnConfig {
    pub rp_id: String,
    pub origin: String,
}

impl PortalWebauthnConfig {
    /// Validate and build the `Webauthn` verifier.
    ///
    /// Rules: origin is an absolute `https` URL with no path (beyond
    /// `/`), query, fragment or userinfo; plain `http` is accepted
    /// only for `localhost` (a secure context per WebAuthn, for
    /// staging development). The RP ID is a lowercase hostname and
    /// must be the origin host or a registrable-domain suffix of it.
    pub fn build(&self) -> Result<Webauthn, BrokerError> {
        let bad = |why: &str| {
            BrokerError::Config(format!(
                "portal webauthn config: {why} (rp_id={:?} origin={:?})",
                self.rp_id, self.origin
            ))
        };
        let url = url::Url::parse(&self.origin).map_err(|_| bad("origin is not a URL"))?;
        let host = url.host_str().ok_or_else(|| bad("origin has no host"))?;
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !matches!(url.path(), "" | "/")
        {
            return Err(bad(
                "origin must be scheme://host[:port] with no path/query",
            ));
        }
        match url.scheme() {
            "https" => {}
            "http" if host == "localhost" => {}
            _ => return Err(bad("origin must be https (http only for localhost)")),
        }
        // A single-label RP ID is a public suffix (e.g. "com"):
        // browsers refuse it and it would scope credentials far
        // wider than this operator's domain. Require a dotted
        // hostname (localhost excepted for staging dev), no IP
        // literal, no hyphen-edged labels. (A multi-label public
        // suffix such as "co.uk" still needs operator care; the
        // browser's registrable-domain check refuses it there.)
        let labels: Vec<&str> = self.rp_id.split('.').collect();
        if self.rp_id.is_empty()
            || self.rp_id.len() > 253
            || self.rp_id != self.rp_id.to_ascii_lowercase()
            || !self
                .rp_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
            || (self.rp_id != "localhost" && labels.len() < 2)
            || labels
                .iter()
                .any(|l| l.is_empty() || l.starts_with('-') || l.ends_with('-'))
            || labels.iter().all(|l| l.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(bad(
                "rp_id must be a lowercase dotted hostname (or localhost)",
            ));
        }
        if host != self.rp_id && !host.ends_with(&format!(".{}", self.rp_id)) {
            return Err(bad("rp_id must be the origin host or a suffix of it"));
        }
        // Normalised origin (no trailing slash) is what browsers put
        // in clientDataJSON; hand the library exactly that URL.
        let origin_url = url::Url::parse(url.origin().ascii_serialization().as_str())
            .map_err(|_| bad("origin normalisation failed"))?;
        WebauthnBuilder::new(&self.rp_id, &origin_url)
            .map(|b| b.rp_name("Tunnello"))
            .and_then(|b| b.build())
            .map_err(|e| bad(&format!("webauthn builder refused: {e}")))
    }
}

/// Failure of a passkey step. `code()` is a stable, secret-free
/// audit reason; the portal shows one generic message for credential
/// failures regardless of which check failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortalPasskeyError {
    NotConfigured,
    MfaRequired,
    StepUpRequired,
    NoCeremony,
    CeremonyExpired,
    /// Verification failed inside webauthn-rs (signature, challenge,
    /// origin, counter-clone, UV, ...). Carries only the library's
    /// error variant name, never credential material.
    Verification(&'static str),
    DuplicateCredential,
    CapReached,
    NoPasskeys,
    NotFound,
    TenantMismatch,
    Store(String),
}

impl PortalPasskeyError {
    pub fn code(&self) -> &'static str {
        match self {
            PortalPasskeyError::NotConfigured => "not_configured",
            PortalPasskeyError::MfaRequired => "mfa_required",
            PortalPasskeyError::StepUpRequired => "step_up_required",
            PortalPasskeyError::NoCeremony => "no_ceremony",
            PortalPasskeyError::CeremonyExpired => "ceremony_expired",
            PortalPasskeyError::Verification(_) => "verification_failed",
            PortalPasskeyError::DuplicateCredential => "duplicate_credential",
            PortalPasskeyError::CapReached => "cap_reached",
            PortalPasskeyError::NoPasskeys => "no_passkeys",
            PortalPasskeyError::NotFound => "not_found",
            PortalPasskeyError::TenantMismatch => "tenant_mismatch",
            PortalPasskeyError::Store(_) => "store",
        }
    }
    /// HTTP status for the JSON endpoints.
    pub fn status(&self) -> u16 {
        match self {
            PortalPasskeyError::NotConfigured | PortalPasskeyError::Store(_) => 503,
            PortalPasskeyError::MfaRequired
            | PortalPasskeyError::StepUpRequired
            | PortalPasskeyError::NoCeremony
            | PortalPasskeyError::CeremonyExpired
            | PortalPasskeyError::DuplicateCredential
            | PortalPasskeyError::CapReached
            | PortalPasskeyError::NoPasskeys => 409,
            PortalPasskeyError::Verification(_) => 401,
            PortalPasskeyError::NotFound | PortalPasskeyError::TenantMismatch => 404,
        }
    }
}

impl std::fmt::Display for PortalPasskeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "portal passkey: {}", self.code())
    }
}

impl std::error::Error for PortalPasskeyError {}

fn store_err(e: rusqlite::Error) -> PortalPasskeyError {
    PortalPasskeyError::Store(format!("sqlite: {e}"))
}

fn verification_err(e: &WebauthnError) -> PortalPasskeyError {
    // Variant name only: Display of some variants embeds detail we
    // do not want in logs/audit.
    let name = match e {
        WebauthnError::MismatchedChallenge => "mismatched_challenge",
        WebauthnError::CredentialPossibleCompromise => "counter_clone",
        WebauthnError::InvalidRPIDHash => "invalid_rp_id_hash",
        WebauthnError::InvalidRPOrigin => "invalid_origin",
        WebauthnError::UserNotVerified => "user_not_verified",
        WebauthnError::UserNotPresent => "user_not_present",
        _ => "other",
    };
    PortalPasskeyError::Verification(name)
}

/// What the security page may show. Never carries key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalPasskeyInfo {
    pub credential_id: String,
    pub label: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

pub(crate) struct StoredPasskey {
    pub info: PortalPasskeyInfo,
    pub passkey: Passkey,
}

pub fn credential_id_b64(passkey: &Passkey) -> String {
    URL_SAFE_NO_PAD.encode(passkey.cred_id().as_slice())
}

/// Trim + bound a customer-chosen label; control chars are dropped.
pub fn sanitize_label(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(PORTAL_PASSKEY_LABEL_MAX_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Passkey".to_string()
    } else {
        trimmed.to_string()
    }
}

fn bump_generation(
    tx: &rusqlite::Transaction<'_>,
    username: &str,
    now: i64,
) -> Result<(), PortalPasskeyError> {
    tx.execute(
        "UPDATE portal_customers SET session_generation=session_generation+1, \
         updated_at=?1 WHERE username=?2",
        params![now, username],
    )
    .map_err(store_err)?;
    Ok(())
}

/// Stable WebAuthn user handle for this customer, minted once and
/// stored server-side (never the username/account id itself, so the
/// handle reveals nothing if an authenticator is inspected).
pub(crate) fn user_handle(
    store: &TokenStore,
    username: &str,
    account_id: &str,
    now: i64,
) -> Result<Uuid, PortalPasskeyError> {
    let mut conn = store.conn.lock().unwrap();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(store_err)?;
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT account_id, user_handle FROM portal_passkey_users WHERE username=?1",
            params![username],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(store_err)?;
    let handle = match existing {
        Some((acct, handle)) => {
            if acct != account_id {
                return Err(PortalPasskeyError::TenantMismatch);
            }
            Uuid::parse_str(&handle)
                .map_err(|_| PortalPasskeyError::Store("bad user handle".into()))?
        }
        None => {
            let handle = Uuid::new_v4();
            tx.execute(
                "INSERT INTO portal_passkey_users (username, account_id, user_handle, created_at) \
                 VALUES (?1, ?2, ?3, ?4)",
                params![username, account_id, handle.to_string(), now],
            )
            .map_err(store_err)?;
            handle
        }
    };
    tx.commit().map_err(store_err)?;
    Ok(handle)
}

/// Active (non-revoked) credentials for exactly this tenant.
pub(crate) fn list_active(
    store: &TokenStore,
    username: &str,
    account_id: &str,
) -> Result<Vec<StoredPasskey>, PortalPasskeyError> {
    let conn = store.conn.lock().unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT credential_id, passkey_json, label, created_at, last_used_at \
             FROM portal_passkeys \
             WHERE username=?1 AND account_id=?2 AND revoked_at IS NULL \
             ORDER BY created_at, credential_id",
        )
        .map_err(store_err)?;
    let rows = stmt
        .query_map(params![username, account_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<i64>>(4)?,
            ))
        })
        .map_err(store_err)?;
    let mut out = Vec::new();
    for row in rows {
        let (credential_id, json, label, created_at, last_used_at) = row.map_err(store_err)?;
        // A row that no longer parses fails closed for the whole
        // list rather than being silently skipped into a ceremony.
        let passkey: Passkey = serde_json::from_str(&json)
            .map_err(|_| PortalPasskeyError::Store("unparsable stored passkey".into()))?;
        if credential_id_b64(&passkey) != credential_id {
            return Err(PortalPasskeyError::Store(
                "stored passkey id mismatch".into(),
            ));
        }
        out.push(StoredPasskey {
            info: PortalPasskeyInfo {
                credential_id,
                label,
                created_at,
                last_used_at,
            },
            passkey,
        });
    }
    Ok(out)
}

pub fn list_info(
    store: &TokenStore,
    username: &str,
    account_id: &str,
) -> Result<Vec<PortalPasskeyInfo>, PortalPasskeyError> {
    Ok(list_active(store, username, account_id)?
        .into_iter()
        .map(|s| s.info)
        .collect())
}

/// Persist a freshly verified credential. Enforces the per-customer
/// cap and global credential uniqueness inside one IMMEDIATE
/// transaction, and bumps the session generation.
pub(crate) fn insert_passkey(
    store: &TokenStore,
    username: &str,
    account_id: &str,
    passkey: &Passkey,
    label: &str,
    now: i64,
) -> Result<String, PortalPasskeyError> {
    let credential_id = credential_id_b64(passkey);
    let json = serde_json::to_string(passkey)
        .map_err(|_| PortalPasskeyError::Store("passkey serialise".into()))?;
    let mut conn = store.conn.lock().unwrap();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(store_err)?;
    let active: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM portal_passkeys \
             WHERE username=?1 AND account_id=?2 AND revoked_at IS NULL",
            params![username, account_id],
            |r| r.get(0),
        )
        .map_err(store_err)?;
    if active >= PORTAL_PASSKEY_MAX_PER_CUSTOMER {
        return Err(PortalPasskeyError::CapReached);
    }
    // Global uniqueness incl. revoked rows: a revoked credential id
    // can never be re-registered to anyone (clone/replay hygiene).
    let exists: Option<String> = tx
        .query_row(
            "SELECT username FROM portal_passkeys WHERE credential_id=?1",
            params![credential_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(store_err)?;
    if exists.is_some() {
        return Err(PortalPasskeyError::DuplicateCredential);
    }
    tx.execute(
        "INSERT INTO portal_passkeys \
         (credential_id, username, account_id, passkey_json, label, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![credential_id, username, account_id, json, label, now],
    )
    .map_err(store_err)?;
    bump_generation(&tx, username, now)?;
    tx.commit().map_err(store_err)?;
    Ok(credential_id)
}

/// Apply a successful authentication: persist the (possibly
/// counter/backup-state-updated) credential and `last_used_at`, but
/// only if the row is still active for this tenant. Zero rows =
/// revoked mid-ceremony or tenant mismatch: fail closed.
pub(crate) fn apply_authentication(
    store: &TokenStore,
    username: &str,
    account_id: &str,
    passkey: &Passkey,
    now: i64,
) -> Result<(), PortalPasskeyError> {
    let credential_id = credential_id_b64(passkey);
    let json = serde_json::to_string(passkey)
        .map_err(|_| PortalPasskeyError::Store("passkey serialise".into()))?;
    let conn = store.conn.lock().unwrap();
    let changed = conn
        .execute(
            "UPDATE portal_passkeys SET passkey_json=?1, last_used_at=?2 \
             WHERE credential_id=?3 AND username=?4 AND account_id=?5 \
               AND revoked_at IS NULL",
            params![json, now, credential_id, username, account_id],
        )
        .map_err(store_err)?;
    if changed != 1 {
        return Err(PortalPasskeyError::NotFound);
    }
    Ok(())
}

/// Revoke one credential (soft delete) + bump session generation.
/// Naming another tenant's credential id is indistinguishable from
/// a nonexistent one.
pub(crate) fn revoke_passkey(
    store: &TokenStore,
    username: &str,
    account_id: &str,
    credential_id: &str,
    now: i64,
) -> Result<(), PortalPasskeyError> {
    let mut conn = store.conn.lock().unwrap();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(store_err)?;
    let changed = tx
        .execute(
            "UPDATE portal_passkeys SET revoked_at=?1 \
             WHERE credential_id=?2 AND username=?3 AND account_id=?4 \
               AND revoked_at IS NULL",
            params![now, credential_id, username, account_id],
        )
        .map_err(store_err)?;
    if changed != 1 {
        return Err(PortalPasskeyError::NotFound);
    }
    bump_generation(&tx, username, now)?;
    tx.commit().map_err(store_err)?;
    Ok(())
}

/// Which ceremony an authentication satisfies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PasskeyPurpose {
    /// Half-authenticated login session -> full session.
    LoginChallenge,
    /// Fresh proof for sensitive actions.
    StepUp,
}

pub(crate) enum Ceremony {
    Register {
        state: PasskeyRegistration,
        username: String,
        account_id: String,
        expires_at: i64,
    },
    Authenticate {
        state: PasskeyAuthentication,
        username: String,
        account_id: String,
        purpose: PasskeyPurpose,
        expires_at: i64,
    },
}

impl Ceremony {
    fn expires_at(&self) -> i64 {
        match self {
            Ceremony::Register { expires_at, .. } => *expires_at,
            Ceremony::Authenticate { expires_at, .. } => *expires_at,
        }
    }
}

/// Server-side ceremony store, keyed by SHA-256 of the portal
/// session id (raw ids never sit in a map key). One live ceremony
/// per session: starting a new one replaces the old, finishing
/// consumes it whatever the outcome.
#[derive(Default)]
pub(crate) struct CeremonyStore {
    map: Mutex<HashMap<String, Ceremony>>,
}

const MAX_LIVE_CEREMONIES: usize = 10_000;

impl CeremonyStore {
    pub(crate) fn put(&self, session_key: String, ceremony: Ceremony, now: i64) -> bool {
        let mut map = self.map.lock().unwrap();
        map.retain(|_, c| c.expires_at() > now);
        if map.len() >= MAX_LIVE_CEREMONIES && !map.contains_key(&session_key) {
            return false;
        }
        map.insert(session_key, ceremony);
        true
    }

    /// Remove and return the ceremony for this session, if any and
    /// unexpired. Consumption is unconditional: a failed finish
    /// cannot be retried against the same challenge.
    pub(crate) fn take(&self, session_key: &str, now: i64) -> Result<Ceremony, PortalPasskeyError> {
        let mut map = self.map.lock().unwrap();
        match map.remove(session_key) {
            None => Err(PortalPasskeyError::NoCeremony),
            Some(c) if c.expires_at() <= now => Err(PortalPasskeyError::CeremonyExpired),
            Some(c) => Ok(c),
        }
    }

    pub(crate) fn drop_session(&self, session_key: &str) {
        self.map.lock().unwrap().remove(session_key);
    }
}

/// Start registration: returns the `CreationChallengeResponse` JSON
/// value for the browser. Caller has already checked password +
/// fresh step-up + TOTP enabled.
pub(crate) fn start_registration(
    webauthn: &Webauthn,
    store: &TokenStore,
    username: &str,
    account_id: &str,
    now: i64,
) -> Result<(serde_json::Value, PasskeyRegistration), PortalPasskeyError> {
    let existing = list_active(store, username, account_id)?;
    if existing.len() as i64 >= PORTAL_PASSKEY_MAX_PER_CUSTOMER {
        return Err(PortalPasskeyError::CapReached);
    }
    let exclude: Vec<CredentialID> = existing
        .iter()
        .map(|s| s.passkey.cred_id().clone())
        .collect();
    let handle = user_handle(store, username, account_id, now)?;
    let (ccr, state) = webauthn
        .start_passkey_registration(handle, username, username, Some(exclude))
        .map_err(|e| verification_err(&e))?;
    let json = serde_json::to_value(&ccr)
        .map_err(|_| PortalPasskeyError::Store("challenge serialise".into()))?;
    Ok((json, state))
}

/// Finish registration from the browser's credential JSON.
pub(crate) fn finish_registration(
    webauthn: &Webauthn,
    state: &PasskeyRegistration,
    credential_json: &str,
) -> Result<Passkey, PortalPasskeyError> {
    let reg: RegisterPublicKeyCredential = serde_json::from_str(credential_json)
        .map_err(|_| PortalPasskeyError::Verification("malformed_credential"))?;
    webauthn
        .finish_passkey_registration(&reg, state)
        .map_err(|e| verification_err(&e))
}

/// Start authentication over this tenant's active credentials.
pub(crate) fn start_authentication(
    webauthn: &Webauthn,
    store: &TokenStore,
    username: &str,
    account_id: &str,
) -> Result<(serde_json::Value, PasskeyAuthentication), PortalPasskeyError> {
    let existing = list_active(store, username, account_id)?;
    if existing.is_empty() {
        return Err(PortalPasskeyError::NoPasskeys);
    }
    let creds: Vec<Passkey> = existing.into_iter().map(|s| s.passkey).collect();
    let (rcr, state) = webauthn
        .start_passkey_authentication(&creds)
        .map_err(|e| verification_err(&e))?;
    let json = serde_json::to_value(&rcr)
        .map_err(|_| PortalPasskeyError::Store("challenge serialise".into()))?;
    Ok((json, state))
}

/// Finish authentication. On success returns the updated credential
/// (counter/backup state applied) for [`apply_authentication`]; the
/// caller must still pass that apply step before treating the proof
/// as accepted. User verification is required by policy and
/// re-asserted here.
pub(crate) fn finish_authentication(
    webauthn: &Webauthn,
    store: &TokenStore,
    username: &str,
    account_id: &str,
    state: &PasskeyAuthentication,
    credential_json: &str,
    now: i64,
) -> Result<String, PortalPasskeyError> {
    let assertion: PublicKeyCredential = serde_json::from_str(credential_json)
        .map_err(|_| PortalPasskeyError::Verification("malformed_credential"))?;
    let result = webauthn
        .finish_passkey_authentication(&assertion, state)
        .map_err(|e| verification_err(&e))?;
    if !result.user_verified() {
        return Err(PortalPasskeyError::Verification("user_not_verified"));
    }
    // Re-load the tenant's row and apply the result to that copy;
    // a credential id outside this tenant's active set fails here
    // even if the ceremony state was somehow built from other creds.
    let cred_b64 = URL_SAFE_NO_PAD.encode(result.cred_id().as_slice());
    let mut stored = list_active(store, username, account_id)?
        .into_iter()
        .find(|s| s.info.credential_id == cred_b64)
        .ok_or(PortalPasskeyError::NotFound)?;
    stored.passkey.update_credential(&result);
    apply_authentication(store, username, account_id, &stored.passkey, now)?;
    Ok(cred_b64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(rp: &str, origin: &str) -> PortalWebauthnConfig {
        PortalWebauthnConfig {
            rp_id: rp.into(),
            origin: origin.into(),
        }
    }

    #[test]
    fn config_accepts_exact_and_subdomain_origins() {
        assert!(cfg("example.com", "https://example.com").build().is_ok());
        assert!(cfg("example.com", "https://portal.example.com")
            .build()
            .is_ok());
        assert!(cfg("example.com", "https://portal.example.com:8443")
            .build()
            .is_ok());
        assert!(cfg("localhost", "http://localhost:8080").build().is_ok());
    }

    #[test]
    fn config_rejects_widening_or_unsafe_origins() {
        for (rp, origin) in [
            ("example.com", "http://example.com"),           // plain http
            ("example.com", "https://evil-example.com"),     // not a suffix
            ("example.com", "https://example.com.evil.com"), // suffix attack
            ("portal.example.com", "https://example.com"),   // rp below origin
            ("EXAMPLE.com", "https://example.com"),          // case
            ("example.com", "https://example.com/path"),     // path
            ("example.com", "https://user@example.com"),     // userinfo
            ("example.com", "https://example.com/?q=1"),     // query
            ("", "https://example.com"),
            ("exa mple.com", "https://example.com"),
            ("example.com", "not a url"),
        ] {
            assert!(cfg(rp, origin).build().is_err(), "{rp} {origin}");
        }
    }

    #[test]
    fn label_sanitising_bounds_and_defaults() {
        assert_eq!(sanitize_label("  YubiKey  "), "YubiKey");
        assert_eq!(sanitize_label(""), "Passkey");
        assert_eq!(sanitize_label("\u{7}\u{1b}"), "Passkey");
        assert_eq!(sanitize_label(&"x".repeat(200)).chars().count(), 64);
    }

    #[test]
    fn ceremony_is_single_use_and_expires() {
        // Build a real ceremony state via the library, then prove
        // the store consumes it once and refuses after expiry.
        let cfg = cfg("example.com", "https://example.com");
        let wa = cfg.build().unwrap();
        let (_ccr, state) = wa
            .start_passkey_registration(Uuid::new_v4(), "u", "u", None)
            .unwrap();
        let store = CeremonyStore::default();
        let mk = |state, expires_at| Ceremony::Register {
            state,
            username: "u".into(),
            account_id: "a".into(),
            expires_at,
        };
        assert!(store.put("k".into(), mk(state, 1_000), 900));
        assert!(store.take("k", 999).is_ok());
        assert_eq!(
            store.take("k", 999).err(),
            Some(PortalPasskeyError::NoCeremony)
        );
        let (_ccr, state2) = wa
            .start_passkey_registration(Uuid::new_v4(), "u", "u", None)
            .unwrap();
        assert!(store.put("k".into(), mk(state2, 1_000), 900));
        assert_eq!(
            store.take("k", 1_000).err(),
            Some(PortalPasskeyError::CeremonyExpired)
        );
        // Expired ceremony is consumed too, not retryable.
        assert_eq!(
            store.take("k", 900).err(),
            Some(PortalPasskeyError::NoCeremony)
        );
    }
}
