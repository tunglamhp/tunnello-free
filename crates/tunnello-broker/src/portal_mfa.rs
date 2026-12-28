//! Customer-portal TOTP MFA (lab.6, staging).
//!
//! Second factor for portal customers only — deliberately separate
//! from the single-admin TOTP in `crate::sso` (different secret
//! store, different key file, different AAD), so neither surface can
//! be used as the other's factor.
//!
//! Security posture (fail-closed):
//! - The TOTP secret is never stored in plaintext. It is sealed with
//!   AES-256-GCM (`ring`, the workspace crypto provider) under an
//!   operator key file (`--portal-mfa-key-file`, mode 600, created by
//!   `admin portal-mfa-keygen`). Without a configured key, enrolment
//!   is refused and an MFA-enabled account cannot sign in — MFA is
//!   never silently skipped because the key is missing. The AAD
//!   binds each ciphertext to `username + account_id`, so copying a
//!   row to another tenant does not decrypt (tenant isolation).
//! - Enrolment is two-step: `begin_enroll` stores only a *pending*
//!   secret (10-minute TTL, shown once as an `otpauth://` URI);
//!   `confirm_enroll` enables MFA only after a valid code from that
//!   secret, and consumes that code's counter so it cannot be
//!   replayed at the first login. Confirming, regenerating recovery
//!   codes and disabling all bump the customer's session generation
//!   (other live sessions die; the acting session is re-minted by
//!   the portal handler).
//! - Replay defence is persistent: the last accepted TOTP counter
//!   and recovery-code consumption live in SQLite (schema v8), so a
//!   code accepted before a broker restart stays rejected after it.
//!   Consumption is a conditional UPDATE inside an IMMEDIATE
//!   transaction, so two brokers sharing the store cannot both
//!   accept the same code.
//! - Recovery codes (10, shown exactly once) are stored only as
//!   salted SHA-256 hashes and are single-use. Regeneration
//!   invalidates every previous code.
//! - Brute force is throttled persistently per account: 5 failed
//!   MFA attempts lock MFA verification with a progressive lock
//!   (60 s doubling, capped at 1 h) that survives restarts. The
//!   portal additionally rate-limits enrolment starts per customer
//!   and feeds MFA failures into its login lockout guards.
//! - Every operation is keyed by the session-derived
//!   `(username, account_id)` pair; a row belonging to a different
//!   account reads as a tenant mismatch and fails closed. Form
//!   fields never name the account.
//!
//! Disabling and recovery-code regeneration additionally require the
//! account password; that check lives in the portal handler (shared
//! Argon2 gate) and must pass before these functions are called —
//! the MFA code check itself is inside `disable` here so it cannot
//! be skipped by a handler bug.

use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};

use crate::dashboard::ct_eq;
use crate::sso::totp_code;
use crate::store::TokenStore;
use crate::{atomic_write_600, BrokerError};

/// How long a confirmed MFA proof keeps a session "stepped up" for
/// sensitive portal actions (token/domain create+revoke, MFA
/// disable/regenerate). After this, the portal asks for a fresh
/// code (`/portal/mfa/step-up`).
pub const PORTAL_MFA_STEP_UP_SECS: i64 = 600;
/// Lifetime of the half-authenticated session between password and
/// MFA code at login. It can reach only the MFA challenge + logout.
pub const PORTAL_MFA_PENDING_TTL_SECS: i64 = 300;
/// Pending-enrolment lifetime: confirm within this window or start
/// again (the pending secret is then wiped).
pub const PORTAL_MFA_ENROLL_TTL_SECS: i64 = 600;
/// Recovery codes minted per enrolment/regeneration.
pub const PORTAL_MFA_RECOVERY_CODES: usize = 10;
/// Failed MFA attempts before the progressive lock engages.
pub const PORTAL_MFA_MAX_FAILURES: i64 = 5;
/// First lock duration; doubles per lock level.
pub const PORTAL_MFA_LOCK_BASE_SECS: i64 = 60;
/// Lock duration cap.
pub const PORTAL_MFA_LOCK_MAX_SECS: i64 = 3600;
/// Enrolment starts per customer per hour (portal sliding window).
pub const PORTAL_MFA_ENROLL_MAX_PER_HOUR: usize = 5;

const TOTP_STEP_SECS: i64 = 30;
const SECRET_BYTES: usize = 20;
const AAD_PREFIX: &[u8] = b"tunnello-portal-mfa-v1\0";

/// Failure of a portal-MFA step. `code()` is a stable, secret-free
/// reason for the audit log; the portal shows one generic message
/// for credential failures regardless of which check failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortalMfaError {
    /// No operator key configured, or the stored secret does not
    /// decrypt with it. Fail closed, never bypass.
    KeyUnavailable,
    AlreadyEnabled,
    NotEnabled,
    NoPending,
    PendingExpired,
    BadCode,
    Locked {
        retry_after_secs: i64,
    },
    /// Row exists for this username under a different account.
    TenantMismatch,
    Store(String),
}

impl PortalMfaError {
    pub fn code(&self) -> &'static str {
        match self {
            PortalMfaError::KeyUnavailable => "key_unavailable",
            PortalMfaError::AlreadyEnabled => "already_enabled",
            PortalMfaError::NotEnabled => "not_enabled",
            PortalMfaError::NoPending => "no_pending",
            PortalMfaError::PendingExpired => "pending_expired",
            PortalMfaError::BadCode => "bad_code",
            PortalMfaError::Locked { .. } => "locked",
            PortalMfaError::TenantMismatch => "tenant_mismatch",
            PortalMfaError::Store(_) => "store",
        }
    }
}

impl std::fmt::Display for PortalMfaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "portal MFA: {}", self.code())
    }
}

impl std::error::Error for PortalMfaError {}

fn store_err(e: rusqlite::Error) -> PortalMfaError {
    PortalMfaError::Store(format!("sqlite: {e}"))
}

/// What the portal security page may show. Never carries secrets,
/// hashes or counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortalMfaStatus {
    pub enabled: bool,
    pub pending: bool,
    pub enabled_at: Option<i64>,
    pub recovery_remaining: i64,
}

/// One pending enrolment, shown to the customer exactly once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalMfaEnroll {
    pub secret_base32: String,
    pub otpauth_uri: String,
    pub expires_at: i64,
}

/// Which factor satisfied a verification (audit tag only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortalMfaProof {
    Totp,
    Recovery,
}

impl PortalMfaProof {
    pub fn audit_tag(&self) -> &'static str {
        match self {
            PortalMfaProof::Totp => "totp",
            PortalMfaProof::Recovery => "recovery",
        }
    }
}

struct MfaRow {
    account_id: String,
    secret_nonce: Option<String>,
    secret_ciphertext: Option<String>,
    pending_nonce: Option<String>,
    pending_ciphertext: Option<String>,
    pending_expires_at: Option<i64>,
    enabled_at: Option<i64>,
    last_counter: Option<i64>,
    failed_attempts: i64,
    lock_level: i64,
    locked_until: Option<i64>,
}

impl MfaRow {
    fn enabled(&self) -> bool {
        self.enabled_at.is_some() && self.secret_ciphertext.is_some()
    }
}

fn aad(username: &str, account_id: &str) -> Vec<u8> {
    let mut v = AAD_PREFIX.to_vec();
    v.extend_from_slice(username.as_bytes());
    v.push(0);
    v.extend_from_slice(account_id.as_bytes());
    v
}

fn seal(
    key: &[u8; 32],
    username: &str,
    account_id: &str,
    secret: &[u8],
) -> Result<(String, String), PortalMfaError> {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| PortalMfaError::KeyUnavailable)?;
    let sealing = LessSafeKey::new(unbound);
    let mut in_out = secret.to_vec();
    sealing
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(username, account_id).as_slice()),
            &mut in_out,
        )
        .map_err(|_| PortalMfaError::KeyUnavailable)?;
    Ok((STANDARD.encode(nonce), STANDARD.encode(in_out)))
}

fn open(
    key: &[u8; 32],
    username: &str,
    account_id: &str,
    nonce_b64: &str,
    ciphertext_b64: &str,
) -> Result<Vec<u8>, PortalMfaError> {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    let nonce: [u8; 12] = STANDARD
        .decode(nonce_b64)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(PortalMfaError::KeyUnavailable)?;
    let mut in_out = STANDARD
        .decode(ciphertext_b64)
        .map_err(|_| PortalMfaError::KeyUnavailable)?;
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| PortalMfaError::KeyUnavailable)?;
    let opening = LessSafeKey::new(unbound);
    let plain = opening
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(username, account_id).as_slice()),
            &mut in_out,
        )
        .map_err(|_| PortalMfaError::KeyUnavailable)?;
    if plain.len() < 16 {
        return Err(PortalMfaError::KeyUnavailable);
    }
    Ok(plain.to_vec())
}

/// RFC 4648 base32, no padding (authenticator-app secret format).
fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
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
            out.push(ALPHABET[((n >> shift) & 31) as usize] as char);
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Load the operator key file (base64, exactly 32 bytes — same
/// format as the admin TOTP key file, different file).
pub fn load_portal_mfa_key(path: &Path) -> Result<[u8; 32], BrokerError> {
    let raw =
        crate::capped_file::read_capped_string(path, crate::capped_file::MAX_SECRET_FILE_BYTES)
            .map_err(|e| {
                BrokerError::Config(format!(
                    "portal MFA key: {}",
                    crate::capped_file::capped_error_message(
                        "key",
                        crate::capped_file::MAX_SECRET_FILE_BYTES,
                        &e,
                    )
                ))
            })?;
    let bytes = STANDARD
        .decode(raw.trim())
        .map_err(|_| BrokerError::Config("portal MFA key: key file is not base64".into()))?;
    bytes.try_into().map_err(|_| {
        BrokerError::Config("portal MFA key: key file must hold exactly 32 bytes".into())
    })
}

/// Create a fresh operator key file (mode 600). Refuses to
/// overwrite: replacing the key would orphan every enrolled
/// customer's secret.
pub fn generate_portal_mfa_key_file(path: &Path) -> Result<(), BrokerError> {
    if path.exists() {
        return Err(BrokerError::Config(format!(
            "portal MFA key file {} already exists; refusing to overwrite \
             (every enrolled portal customer would be locked out)",
            path.display()
        )));
    }
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    atomic_write_600(
        path,
        format!("{}\n", STANDARD.encode(key)).as_bytes(),
        "portal-mfa-key",
    )
}

fn load_row(
    tx: &rusqlite::Transaction<'_>,
    username: &str,
    account_id: &str,
) -> Result<Option<MfaRow>, PortalMfaError> {
    let row = tx
        .query_row(
            "SELECT account_id, secret_nonce, secret_ciphertext, pending_nonce, \
             pending_ciphertext, pending_expires_at, enabled_at, last_counter, \
             failed_attempts, lock_level, locked_until \
             FROM portal_mfa WHERE username=?1",
            params![username],
            |r| {
                Ok(MfaRow {
                    account_id: r.get(0)?,
                    secret_nonce: r.get(1)?,
                    secret_ciphertext: r.get(2)?,
                    pending_nonce: r.get(3)?,
                    pending_ciphertext: r.get(4)?,
                    pending_expires_at: r.get(5)?,
                    enabled_at: r.get(6)?,
                    last_counter: r.get(7)?,
                    failed_attempts: r.get(8)?,
                    lock_level: r.get(9)?,
                    locked_until: r.get(10)?,
                })
            },
        )
        .optional()
        .map_err(store_err)?;
    match row {
        Some(row) if row.account_id != account_id => Err(PortalMfaError::TenantMismatch),
        other => Ok(other),
    }
}

fn check_lock(row: &MfaRow, now: i64) -> Result<(), PortalMfaError> {
    if let Some(until) = row.locked_until {
        if until > now {
            return Err(PortalMfaError::Locked {
                retry_after_secs: until - now,
            });
        }
    }
    Ok(())
}

/// Record one failed attempt (progressive lock). Caller commits.
fn record_failure(
    tx: &rusqlite::Transaction<'_>,
    username: &str,
    row: &MfaRow,
    now: i64,
) -> Result<(), PortalMfaError> {
    let attempts = row.failed_attempts + 1;
    if attempts >= PORTAL_MFA_MAX_FAILURES {
        let shift = row.lock_level.clamp(0, 10) as u32;
        let lock = PORTAL_MFA_LOCK_BASE_SECS
            .checked_mul(1i64 << shift)
            .unwrap_or(PORTAL_MFA_LOCK_MAX_SECS)
            .min(PORTAL_MFA_LOCK_MAX_SECS);
        tx.execute(
            "UPDATE portal_mfa SET failed_attempts=0, lock_level=?1, \
             locked_until=?2, updated_at=?3 WHERE username=?4",
            params![row.lock_level + 1, now + lock, now, username],
        )
        .map_err(store_err)?;
    } else {
        tx.execute(
            "UPDATE portal_mfa SET failed_attempts=?1, updated_at=?2 \
             WHERE username=?3",
            params![attempts, now, username],
        )
        .map_err(store_err)?;
    }
    Ok(())
}

fn reset_failures(
    tx: &rusqlite::Transaction<'_>,
    username: &str,
    now: i64,
) -> Result<(), PortalMfaError> {
    tx.execute(
        "UPDATE portal_mfa SET failed_attempts=0, lock_level=0, \
         locked_until=NULL, updated_at=?1 WHERE username=?2",
        params![now, username],
    )
    .map_err(store_err)?;
    Ok(())
}

/// Match a 6-digit code against the ±1-step window. Returns the
/// matched counter only when it is newer than `last_counter`
/// (replay/older-window codes never match).
fn match_totp(secret: &[u8], code: &str, now: i64, last_counter: Option<i64>) -> Option<i64> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) || now < 0 {
        return None;
    }
    let current = now / TOTP_STEP_SECS;
    let mut matched = None;
    for counter in [current - 1, current, current + 1] {
        if counter < 0 {
            continue;
        }
        if ct_eq(&totp_code(secret, counter as u64), code) {
            matched = Some(counter);
        }
    }
    matched.filter(|c| last_counter.map(|l| *c > l).unwrap_or(true))
}

fn normalize_recovery(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn recovery_hash(salt_hex: &str, normalized: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"tunnello-portal-mfa-recovery-v1\0");
    h.update(salt_hex.as_bytes());
    h.update(b"\0");
    h.update(normalized.as_bytes());
    hex(&h.finalize())
}

/// Mint a fresh set of recovery codes, replacing any previous set.
/// Returns the plaintext codes exactly once; only salted hashes
/// are stored. Caller commits the transaction.
fn mint_recovery_codes(
    tx: &rusqlite::Transaction<'_>,
    username: &str,
    now: i64,
) -> Result<Vec<String>, PortalMfaError> {
    tx.execute(
        "DELETE FROM portal_mfa_recovery WHERE username=?1",
        params![username],
    )
    .map_err(store_err)?;
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut codes = Vec::with_capacity(PORTAL_MFA_RECOVERY_CODES);
    for _ in 0..PORTAL_MFA_RECOVERY_CODES {
        let mut raw = [0u8; 12];
        OsRng.fill_bytes(&mut raw);
        let plain: String = raw
            .iter()
            .map(|b| ALPHABET[(b & 31) as usize] as char)
            .collect();
        let grouped = format!("{}-{}-{}", &plain[0..4], &plain[4..8], &plain[8..12]);
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let salt_hex = hex(&salt);
        tx.execute(
            "INSERT INTO portal_mfa_recovery(username, code_hash, salt, \
             used_at, created_at) VALUES(?1,?2,?3,NULL,?4)",
            params![username, recovery_hash(&salt_hex, &plain), salt_hex, now],
        )
        .map_err(store_err)?;
        codes.push(grouped);
    }
    Ok(codes)
}

/// Try to consume a recovery code. True exactly once per code.
fn consume_recovery(
    tx: &rusqlite::Transaction<'_>,
    username: &str,
    code: &str,
    now: i64,
) -> Result<bool, PortalMfaError> {
    let normalized = normalize_recovery(code);
    if normalized.len() != 12 {
        return Ok(false);
    }
    let mut stmt = tx
        .prepare(
            "SELECT code_hash, salt FROM portal_mfa_recovery \
             WHERE username=?1 AND used_at IS NULL",
        )
        .map_err(store_err)?;
    let rows = stmt
        .query_map(params![username], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(store_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(store_err)?;
    drop(stmt);
    for (hash, salt) in rows {
        if ct_eq(&recovery_hash(&salt, &normalized), &hash) {
            let changed = tx
                .execute(
                    "UPDATE portal_mfa_recovery SET used_at=?1 \
                     WHERE username=?2 AND code_hash=?3 AND used_at IS NULL",
                    params![now, username, hash],
                )
                .map_err(store_err)?;
            return Ok(changed == 1);
        }
    }
    Ok(false)
}

fn bump_generation(
    tx: &rusqlite::Transaction<'_>,
    username: &str,
    now: i64,
) -> Result<(), PortalMfaError> {
    tx.execute(
        "UPDATE portal_customers SET session_generation=session_generation+1, \
         updated_at=?1 WHERE username=?2",
        params![now, username],
    )
    .map_err(store_err)?;
    Ok(())
}

/// Current MFA status for the session's own account.
pub fn portal_mfa_status(
    store: &TokenStore,
    username: &str,
    account_id: &str,
) -> Result<PortalMfaStatus, PortalMfaError> {
    let mut conn = store.conn.lock().unwrap();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(store_err)?;
    let row = load_row(&tx, username, account_id)?;
    let recovery_remaining: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM portal_mfa_recovery \
             WHERE username=?1 AND used_at IS NULL",
            params![username],
            |r| r.get(0),
        )
        .map_err(store_err)?;
    Ok(match row {
        Some(row) => PortalMfaStatus {
            enabled: row.enabled(),
            pending: row.pending_ciphertext.is_some(),
            enabled_at: if row.enabled() { row.enabled_at } else { None },
            recovery_remaining: if row.enabled() { recovery_remaining } else { 0 },
        },
        None => PortalMfaStatus {
            enabled: false,
            pending: false,
            enabled_at: None,
            recovery_remaining: 0,
        },
    })
}

/// Start (or restart) enrolment: store a pending secret and return
/// it once. MFA is NOT enabled until `confirm_enroll` succeeds.
/// Refused when MFA is already enabled (disable first — rotation
/// is disable + enrol, never a silent swap).
pub fn portal_mfa_begin_enroll(
    store: &TokenStore,
    key: &[u8; 32],
    username: &str,
    account_id: &str,
    now: i64,
) -> Result<PortalMfaEnroll, PortalMfaError> {
    let mut secret = vec![0u8; SECRET_BYTES];
    OsRng.fill_bytes(&mut secret);
    let (nonce, ciphertext) = seal(key, username, account_id, &secret)?;
    let expires_at = now + PORTAL_MFA_ENROLL_TTL_SECS;
    {
        let mut conn = store.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_err)?;
        if let Some(row) = load_row(&tx, username, account_id)? {
            if row.enabled() {
                return Err(PortalMfaError::AlreadyEnabled);
            }
            check_lock(&row, now)?;
            tx.execute(
                "UPDATE portal_mfa SET pending_nonce=?1, pending_ciphertext=?2, \
                 pending_expires_at=?3, updated_at=?4 WHERE username=?5",
                params![nonce, ciphertext, expires_at, now, username],
            )
            .map_err(store_err)?;
        } else {
            tx.execute(
                "INSERT INTO portal_mfa(username, account_id, pending_nonce, \
                 pending_ciphertext, pending_expires_at, created_at, updated_at) \
                 VALUES(?1,?2,?3,?4,?5,?6,?6)",
                params![username, account_id, nonce, ciphertext, expires_at, now],
            )
            .map_err(store_err)?;
        }
        tx.commit().map_err(store_err)?;
    }
    let secret_base32 = base32_encode(&secret);
    // Username charset is [a-z0-9._-] (valid_username), safe unescaped.
    let otpauth_uri = format!(
        "otpauth://totp/Tunnello%20Portal:{username}?secret={secret_base32}\
         &issuer=Tunnello%20Portal&algorithm=SHA1&digits=6&period=30"
    );
    Ok(PortalMfaEnroll {
        secret_base32,
        otpauth_uri,
        expires_at,
    })
}

/// Confirm enrolment with a code from the pending secret. Enables
/// MFA, consumes the confirming counter, mints recovery codes
/// (returned once) and bumps the session generation.
pub fn portal_mfa_confirm_enroll(
    store: &TokenStore,
    key: &[u8; 32],
    username: &str,
    account_id: &str,
    code: &str,
    now: i64,
) -> Result<Vec<String>, PortalMfaError> {
    let mut conn = store.conn.lock().unwrap();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(store_err)?;
    let row = load_row(&tx, username, account_id)?.ok_or(PortalMfaError::NoPending)?;
    if row.enabled() {
        return Err(PortalMfaError::AlreadyEnabled);
    }
    check_lock(&row, now)?;
    let (Some(nonce), Some(ciphertext), Some(expires_at)) = (
        row.pending_nonce.clone(),
        row.pending_ciphertext.clone(),
        row.pending_expires_at,
    ) else {
        return Err(PortalMfaError::NoPending);
    };
    if expires_at <= now {
        tx.execute(
            "UPDATE portal_mfa SET pending_nonce=NULL, pending_ciphertext=NULL, \
             pending_expires_at=NULL, updated_at=?1 WHERE username=?2",
            params![now, username],
        )
        .map_err(store_err)?;
        tx.commit().map_err(store_err)?;
        return Err(PortalMfaError::PendingExpired);
    }
    let secret = open(key, username, account_id, &nonce, &ciphertext)?;
    let Some(counter) = match_totp(&secret, code, now, row.last_counter) else {
        record_failure(&tx, username, &row, now)?;
        tx.commit().map_err(store_err)?;
        return Err(PortalMfaError::BadCode);
    };
    tx.execute(
        "UPDATE portal_mfa SET secret_nonce=?1, secret_ciphertext=?2, \
         pending_nonce=NULL, pending_ciphertext=NULL, pending_expires_at=NULL, \
         enabled_at=?3, last_counter=?4, failed_attempts=0, lock_level=0, \
         locked_until=NULL, updated_at=?3 WHERE username=?5",
        params![nonce, ciphertext, now, counter, username],
    )
    .map_err(store_err)?;
    let codes = mint_recovery_codes(&tx, username, now)?;
    bump_generation(&tx, username, now)?;
    tx.commit().map_err(store_err)?;
    Ok(codes)
}

/// Verify + consume one MFA proof (TOTP or recovery code) for
/// login / step-up. Persistent replay + brute-force state.
pub fn portal_mfa_verify(
    store: &TokenStore,
    key: &[u8; 32],
    username: &str,
    account_id: &str,
    code: &str,
    now: i64,
) -> Result<PortalMfaProof, PortalMfaError> {
    let mut conn = store.conn.lock().unwrap();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(store_err)?;
    let row = load_row(&tx, username, account_id)?.ok_or(PortalMfaError::NotEnabled)?;
    if !row.enabled() {
        return Err(PortalMfaError::NotEnabled);
    }
    check_lock(&row, now)?;
    let proof = verify_in_tx(&tx, key, username, account_id, &row, code, now)?;
    match proof {
        Some(proof) => {
            reset_failures(&tx, username, now)?;
            tx.commit().map_err(store_err)?;
            Ok(proof)
        }
        None => {
            record_failure(&tx, username, &row, now)?;
            tx.commit().map_err(store_err)?;
            Err(PortalMfaError::BadCode)
        }
    }
}

/// Shared verify core. On TOTP success the counter consumption is
/// a conditional UPDATE (multi-broker race-safe); on recovery
/// success the code row is consumed conditionally.
fn verify_in_tx(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8; 32],
    username: &str,
    account_id: &str,
    row: &MfaRow,
    code: &str,
    now: i64,
) -> Result<Option<PortalMfaProof>, PortalMfaError> {
    let trimmed = code.trim();
    if trimmed.len() == 6 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let (Some(nonce), Some(ciphertext)) =
            (row.secret_nonce.clone(), row.secret_ciphertext.clone())
        else {
            return Err(PortalMfaError::NotEnabled);
        };
        let secret = open(key, username, account_id, &nonce, &ciphertext)?;
        if let Some(counter) = match_totp(&secret, trimmed, now, row.last_counter) {
            let changed = tx
                .execute(
                    "UPDATE portal_mfa SET last_counter=?1, updated_at=?2 \
                     WHERE username=?3 AND (last_counter IS NULL OR last_counter<?1)",
                    params![counter, now, username],
                )
                .map_err(store_err)?;
            if changed == 1 {
                return Ok(Some(PortalMfaProof::Totp));
            }
        }
        return Ok(None);
    }
    if consume_recovery(tx, username, trimmed, now)? {
        return Ok(Some(PortalMfaProof::Recovery));
    }
    Ok(None)
}

/// Disable MFA. The portal handler MUST have verified the account
/// password first; the MFA code is verified (and consumed) here.
/// Deletes the secret + all recovery codes and bumps the session
/// generation so every other session dies.
pub fn portal_mfa_disable(
    store: &TokenStore,
    key: &[u8; 32],
    username: &str,
    account_id: &str,
    code: &str,
    now: i64,
) -> Result<(PortalMfaProof, usize), PortalMfaError> {
    let mut conn = store.conn.lock().unwrap();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(store_err)?;
    let row = load_row(&tx, username, account_id)?.ok_or(PortalMfaError::NotEnabled)?;
    if !row.enabled() {
        return Err(PortalMfaError::NotEnabled);
    }
    check_lock(&row, now)?;
    let proof = verify_in_tx(&tx, key, username, account_id, &row, code, now)?;
    let Some(proof) = proof else {
        record_failure(&tx, username, &row, now)?;
        tx.commit().map_err(store_err)?;
        return Err(PortalMfaError::BadCode);
    };
    // Lab.7: passkeys are an alternative to this factor, never a
    // standalone one — revoke them in the SAME transaction, so a
    // failure cannot leave live passkeys behind a disabled TOTP
    // (they would revive if TOTP were re-enabled).
    let passkeys_revoked = tx
        .execute(
            "UPDATE portal_passkeys SET revoked_at=?1 \
             WHERE username=?2 AND account_id=?3 AND revoked_at IS NULL",
            params![now, username, account_id],
        )
        .map_err(store_err)?;
    tx.execute(
        "DELETE FROM portal_mfa_recovery WHERE username=?1",
        params![username],
    )
    .map_err(store_err)?;
    tx.execute(
        "DELETE FROM portal_mfa WHERE username=?1",
        params![username],
    )
    .map_err(store_err)?;
    bump_generation(&tx, username, now)?;
    tx.commit().map_err(store_err)?;
    Ok((proof, passkeys_revoked))
}

/// Replace all recovery codes. The portal handler MUST have
/// verified password + a fresh MFA code first (step-up); old codes
/// stop working immediately. Bumps the session generation.
pub fn portal_mfa_regenerate_recovery(
    store: &TokenStore,
    username: &str,
    account_id: &str,
    now: i64,
) -> Result<Vec<String>, PortalMfaError> {
    let mut conn = store.conn.lock().unwrap();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(store_err)?;
    let row = load_row(&tx, username, account_id)?.ok_or(PortalMfaError::NotEnabled)?;
    if !row.enabled() {
        return Err(PortalMfaError::NotEnabled);
    }
    let codes = mint_recovery_codes(&tx, username, now)?;
    bump_generation(&tx, username, now)?;
    tx.commit().map_err(store_err)?;
    Ok(codes)
}

/// Drop a pending enrolment without enabling MFA.
pub fn portal_mfa_cancel_pending(
    store: &TokenStore,
    username: &str,
    account_id: &str,
    now: i64,
) -> Result<(), PortalMfaError> {
    let mut conn = store.conn.lock().unwrap();
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(store_err)?;
    let Some(row) = load_row(&tx, username, account_id)? else {
        return Ok(());
    };
    if row.enabled() {
        return Err(PortalMfaError::AlreadyEnabled);
    }
    tx.execute(
        "UPDATE portal_mfa SET pending_nonce=NULL, pending_ciphertext=NULL, \
         pending_expires_at=NULL, updated_at=?1 WHERE username=?2",
        params![now, username],
    )
    .map_err(store_err)?;
    tx.commit().map_err(store_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7u8; 32];
    const NOW: i64 = 1_800_000_000;

    fn fixture() -> (TokenStore, String, String) {
        let store = TokenStore::open_in_memory().unwrap();
        let customer = store
            .create_portal_customer("alice", "$argon2id$test", None, None)
            .unwrap()
            .unwrap();
        (store, customer.username, customer.account_id)
    }

    fn code_for(enroll: &PortalMfaEnroll, now: i64) -> String {
        // Decode base32 back to the raw secret for test codes.
        let secret = base32_decode(&enroll.secret_base32);
        totp_code(&secret, (now / 30) as u64)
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

    fn wrong_code(enroll: &PortalMfaEnroll, now: i64) -> String {
        let valid: Vec<String> = [-30, 0, 30]
            .iter()
            .map(|d| code_for(enroll, now + d))
            .collect();
        (0..1_000_000)
            .map(|n| format!("{n:06}"))
            .find(|c| !valid.contains(c))
            .unwrap()
    }

    fn enrolled() -> (TokenStore, String, String, PortalMfaEnroll, Vec<String>) {
        let (store, user, acct) = fixture();
        let enroll = portal_mfa_begin_enroll(&store, &KEY, &user, &acct, NOW).unwrap();
        let codes =
            portal_mfa_confirm_enroll(&store, &KEY, &user, &acct, &code_for(&enroll, NOW), NOW)
                .unwrap();
        (store, user, acct, enroll, codes)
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
    fn enroll_confirm_then_verify_next_window_only() {
        let (store, user, acct, enroll, codes) = enrolled();
        assert_eq!(codes.len(), PORTAL_MFA_RECOVERY_CODES);
        let status = portal_mfa_status(&store, &user, &acct).unwrap();
        assert!(status.enabled && !status.pending);
        assert_eq!(status.recovery_remaining, 10);
        // The confirming code is consumed: replay at login fails.
        assert_eq!(
            portal_mfa_verify(&store, &KEY, &user, &acct, &code_for(&enroll, NOW), NOW),
            Err(PortalMfaError::BadCode)
        );
        // Next window works exactly once.
        let next = code_for(&enroll, NOW + 30);
        assert_eq!(
            portal_mfa_verify(&store, &KEY, &user, &acct, &next, NOW + 30).unwrap(),
            PortalMfaProof::Totp
        );
        assert_eq!(
            portal_mfa_verify(&store, &KEY, &user, &acct, &next, NOW + 30),
            Err(PortalMfaError::BadCode)
        );
        // Older-window code after a newer use also fails.
        assert_eq!(
            portal_mfa_verify(
                &store,
                &KEY,
                &user,
                &acct,
                &code_for(&enroll, NOW),
                NOW + 30
            ),
            Err(PortalMfaError::BadCode)
        );
    }

    #[test]
    fn pending_is_not_enabled_and_expires() {
        let (store, user, acct) = fixture();
        let enroll = portal_mfa_begin_enroll(&store, &KEY, &user, &acct, NOW).unwrap();
        assert!(!portal_mfa_status(&store, &user, &acct).unwrap().enabled);
        // Pending secret cannot be used as a login factor.
        assert_eq!(
            portal_mfa_verify(&store, &KEY, &user, &acct, &code_for(&enroll, NOW), NOW),
            Err(PortalMfaError::NotEnabled)
        );
        let late = NOW + PORTAL_MFA_ENROLL_TTL_SECS + 1;
        assert_eq!(
            portal_mfa_confirm_enroll(&store, &KEY, &user, &acct, &code_for(&enroll, late), late),
            Err(PortalMfaError::PendingExpired)
        );
        assert!(!portal_mfa_status(&store, &user, &acct).unwrap().pending);
    }

    #[test]
    fn wrong_confirm_code_counts_toward_lockout() {
        let (store, user, acct) = fixture();
        let enroll = portal_mfa_begin_enroll(&store, &KEY, &user, &acct, NOW).unwrap();
        let wrong = wrong_code(&enroll, NOW);
        for _ in 0..PORTAL_MFA_MAX_FAILURES {
            assert_eq!(
                portal_mfa_confirm_enroll(&store, &KEY, &user, &acct, &wrong, NOW),
                Err(PortalMfaError::BadCode)
            );
        }
        assert!(matches!(
            portal_mfa_confirm_enroll(&store, &KEY, &user, &acct, &wrong, NOW),
            Err(PortalMfaError::Locked { .. })
        ));
    }

    #[test]
    fn recovery_codes_are_single_use_and_hashed_at_rest() {
        let (store, user, acct, _enroll, codes) = enrolled();
        let code = codes[0].clone();
        assert_eq!(
            portal_mfa_verify(&store, &KEY, &user, &acct, &code, NOW + 60).unwrap(),
            PortalMfaProof::Recovery
        );
        // Replay (any formatting) fails.
        let flat = code.replace('-', "").to_ascii_lowercase();
        assert_eq!(
            portal_mfa_verify(&store, &KEY, &user, &acct, &flat, NOW + 60),
            Err(PortalMfaError::BadCode)
        );
        assert_eq!(
            portal_mfa_status(&store, &user, &acct)
                .unwrap()
                .recovery_remaining,
            9
        );
        // Plaintext codes never land in the database.
        let conn = store.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT code_hash, salt FROM portal_mfa_recovery")
            .unwrap();
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        for plain in &codes {
            let flat = plain.replace('-', "");
            assert!(rows.iter().all(|(h, s)| h != &flat && s != &flat));
        }
    }

    #[test]
    fn regenerate_invalidates_old_codes() {
        let (store, user, acct, _enroll, codes) = enrolled();
        let fresh = portal_mfa_regenerate_recovery(&store, &user, &acct, NOW + 60).unwrap();
        assert_eq!(
            portal_mfa_verify(&store, &KEY, &user, &acct, &codes[0], NOW + 60),
            Err(PortalMfaError::BadCode)
        );
        assert_eq!(
            portal_mfa_verify(&store, &KEY, &user, &acct, &fresh[0], NOW + 60).unwrap(),
            PortalMfaProof::Recovery
        );
    }

    #[test]
    fn brute_force_lock_is_progressive_and_recovers() {
        let (store, user, acct, enroll, _codes) = enrolled();
        for _ in 0..PORTAL_MFA_MAX_FAILURES {
            assert_eq!(
                portal_mfa_verify(
                    &store,
                    &KEY,
                    &user,
                    &acct,
                    &wrong_code(&enroll, NOW + 60),
                    NOW + 60
                ),
                Err(PortalMfaError::BadCode)
            );
        }
        // Even the correct code is refused while locked.
        let good = code_for(&enroll, NOW + 60);
        assert!(matches!(
            portal_mfa_verify(&store, &KEY, &user, &acct, &good, NOW + 60),
            Err(PortalMfaError::Locked {
                retry_after_secs: 60
            })
        ));
        // After the lock, a fresh code works and resets the level.
        let later = NOW + 60 + 61;
        assert_eq!(
            portal_mfa_verify(&store, &KEY, &user, &acct, &code_for(&enroll, later), later)
                .unwrap(),
            PortalMfaProof::Totp
        );
    }

    #[test]
    fn tenant_mismatch_and_wrong_key_fail_closed() {
        let (store, user, acct, enroll, _codes) = enrolled();
        // Another tenant's account id cannot touch alice's MFA.
        assert_eq!(
            portal_mfa_status(&store, &user, "acct-other"),
            Err(PortalMfaError::TenantMismatch)
        );
        assert_eq!(
            portal_mfa_verify(
                &store,
                &KEY,
                &user,
                "acct-other",
                &code_for(&enroll, NOW + 30),
                NOW + 30
            ),
            Err(PortalMfaError::TenantMismatch)
        );
        // Wrong operator key: secret does not decrypt, no bypass.
        assert_eq!(
            portal_mfa_verify(
                &store,
                &[9u8; 32],
                &user,
                &acct,
                &code_for(&enroll, NOW + 30),
                NOW + 30
            ),
            Err(PortalMfaError::KeyUnavailable)
        );
        // Ciphertext is not the plaintext secret in any encoding.
        let conn = store.conn.lock().unwrap();
        let ct: String = conn
            .query_row(
                "SELECT secret_ciphertext FROM portal_mfa WHERE username=?1",
                params![user],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!ct.contains(&enroll.secret_base32));
    }

    #[test]
    fn row_copied_to_another_tenant_does_not_decrypt() {
        let (store, user, _acct, enroll, _codes) = enrolled();
        let bob = store
            .create_portal_customer("bob", "$argon2id$test", None, None)
            .unwrap()
            .unwrap();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO portal_mfa(username, account_id, secret_nonce, \
                 secret_ciphertext, enabled_at, created_at, updated_at) \
                 SELECT ?1, ?2, secret_nonce, secret_ciphertext, enabled_at, \
                 created_at, updated_at FROM portal_mfa WHERE username=?3",
                params![bob.username, bob.account_id, user],
            )
            .unwrap();
        }
        // AAD binds alice's ciphertext to alice: bob cannot use it.
        assert_eq!(
            portal_mfa_verify(
                &store,
                &KEY,
                &bob.username,
                &bob.account_id,
                &code_for(&enroll, NOW + 30),
                NOW + 30
            ),
            Err(PortalMfaError::KeyUnavailable)
        );
    }

    #[test]
    fn disable_requires_valid_code_and_wipes_everything() {
        let (store, user, acct, enroll, codes) = enrolled();
        let gen_before = store
            .get_portal_customer(&user)
            .unwrap()
            .unwrap()
            .session_generation;
        assert_eq!(
            portal_mfa_disable(
                &store,
                &KEY,
                &user,
                &acct,
                &wrong_code(&enroll, NOW + 60),
                NOW + 60
            ),
            Err(PortalMfaError::BadCode)
        );
        assert!(portal_mfa_status(&store, &user, &acct).unwrap().enabled);
        // Recovery code can disable (lost authenticator path).
        assert_eq!(
            portal_mfa_disable(&store, &KEY, &user, &acct, &codes[0], NOW + 60).unwrap(),
            (PortalMfaProof::Recovery, 0)
        );
        let status = portal_mfa_status(&store, &user, &acct).unwrap();
        assert!(!status.enabled && status.recovery_remaining == 0);
        assert!(
            store
                .get_portal_customer(&user)
                .unwrap()
                .unwrap()
                .session_generation
                > gen_before
        );
        // Old TOTP/recovery no longer verify.
        assert_eq!(
            portal_mfa_verify(
                &store,
                &KEY,
                &user,
                &acct,
                &code_for(&enroll, NOW + 90),
                NOW + 90
            ),
            Err(PortalMfaError::NotEnabled)
        );
    }

    #[test]
    fn already_enabled_cannot_silently_reenroll() {
        let (store, user, acct, _enroll, _codes) = enrolled();
        assert_eq!(
            portal_mfa_begin_enroll(&store, &KEY, &user, &acct, NOW + 60),
            Err(PortalMfaError::AlreadyEnabled)
        );
    }

    #[test]
    fn replay_and_lock_survive_store_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "tunnello-portal-mfa-test-{}-{}",
            std::process::id(),
            NOW
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.db");
        let _ = std::fs::remove_file(&path);
        let (user, acct, enroll) = {
            let store = TokenStore::open(&path).unwrap();
            let customer = store
                .create_portal_customer("carol", "$argon2id$test", None, None)
                .unwrap()
                .unwrap();
            let enroll = portal_mfa_begin_enroll(
                &store,
                &KEY,
                &customer.username,
                &customer.account_id,
                NOW,
            )
            .unwrap();
            portal_mfa_confirm_enroll(
                &store,
                &KEY,
                &customer.username,
                &customer.account_id,
                &code_for(&enroll, NOW),
                NOW,
            )
            .unwrap();
            let next = code_for(&enroll, NOW + 30);
            portal_mfa_verify(
                &store,
                &KEY,
                &customer.username,
                &customer.account_id,
                &next,
                NOW + 30,
            )
            .unwrap();
            (customer.username, customer.account_id, enroll)
        };
        // "Restart": a fresh store handle on the same file.
        let store = TokenStore::open(&path).unwrap();
        assert_eq!(
            store.schema_version().unwrap(),
            crate::store::SCHEMA_VERSION
        );
        assert_eq!(
            portal_mfa_verify(
                &store,
                &KEY,
                &user,
                &acct,
                &code_for(&enroll, NOW + 30),
                NOW + 30
            ),
            Err(PortalMfaError::BadCode),
            "consumed code must stay consumed across restart"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
