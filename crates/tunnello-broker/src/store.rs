//! SQLite token/quota/audit store for the Tunnello broker.
//!
//! Design rules (fail-closed, R3 control plane):
//! - Only SHA-256 token hashes are stored, never a raw token. The raw token
//!   is returned exactly once by `create_token` / `rotate_token`.
//! - Schema is versioned with `PRAGMA user_version`. Before migrating an
//!   existing database a consistent backup file is written next to it
//!   (`<db>.bak-v<old>-<unix>`); if any migration step fails, the backup is
//!   restored over the database and the error is returned — the broker
//!   never runs against a half-migrated schema.
//! - A database from a *newer* schema than this build understands is
//!   refused, never downgraded or guessed at.
//! - Audit details are redacted before insert: raw-token shapes, long hex
//!   hashes and IP addresses never land in the audit log.
//! - Revocation is a soft delete (`revoked_at`): usage and audit history
//!   survive, the slug becomes issuable again (subject to slug freeze),
//!   and authentication refuses revoked records exactly like unknown ones.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Serialize;
use tunnello_proto::{generate_slug, generate_token, hash_token, Limits, Token, TunnelKind};

use crate::abuse::{
    valid_reason_code, AbuseReport, Account, AccountStatus, ReportStatus, ReportTargetKind,
    TakedownOutcome,
};
use crate::domain::{
    check_acme_challenge, check_ownership, generate_challenge, new_acme_challenge,
    reverify_delay_secs, validate_custom_domain, AcmeChallenge, AcmeChallengeType, AcmeHttpFetcher,
    CertStatus, CustomDomain, DnsResolver, DnssecStatus, DomainStatus, VerificationMethod,
    DOMAIN_REVOKE_FREEZE_SECS, MAX_DOMAINS_PER_TOKEN, MOCK_CERT_TTL_SECS, PENDING_CLAIM_TTL_SECS,
    REVERIFY_BATCH, REVERIFY_GRACE_SECS, REVERIFY_LEASE_SECS,
};
use crate::{now_unix_secs, validate_fixed_slug_policy, BrokerError, FrozenSlug, TokenRecord};

/// Current schema version this build migrates to.
pub const SCHEMA_VERSION: i64 = 9;

/// Default audit-log retention: entries older than this many days are
/// pruned (broker startup + daily while running, or `audit prune`).
/// Audit rows carry event + token id only — never slug/tenant/session
/// identity (see [`redact_audit_detail`]) — but they are still operator
/// metadata, so they do not accumulate forever by default.
pub const DEFAULT_AUDIT_RETENTION_DAYS: i64 = 90;
/// Accepted retention range. Zero/negative would delete everything and
/// is refused; there is deliberately no "keep forever" value here —
/// an operator who must keep audit longer sets a large explicit value
/// and owns that decision in their own policy.
pub const MAX_AUDIT_RETENTION_DAYS: i64 = 3650;
/// Rows deleted per `prune_audit` batch (lab.28). The connection
/// mutex is released between batches so a huge expired backlog
/// cannot hold every other store user hostage for one unbounded
/// `DELETE`; each batch is still one statement on the `ts` index.
const AUDIT_PRUNE_BATCH: i64 = 1_000;

const MIGRATION_V1: &str = "
CREATE TABLE tokens (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    slug TEXT,
    scopes TEXT NOT NULL,
    max_streams INTEGER NOT NULL,
    max_tunnels INTEGER NOT NULL,
    bandwidth_bps INTEGER,
    monthly_bytes INTEGER,
    initial_window INTEGER NOT NULL,
    expires_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
";

const MIGRATION_V2: &str = "
ALTER TABLE tokens ADD COLUMN tenant TEXT;
ALTER TABLE tokens ADD COLUMN max_sessions INTEGER;
ALTER TABLE tokens ADD COLUMN revoked_at INTEGER;
CREATE UNIQUE INDEX tokens_active_slug
    ON tokens(slug) WHERE slug IS NOT NULL AND revoked_at IS NULL;
CREATE TABLE usage_monthly (
    token_id TEXT NOT NULL REFERENCES tokens(id),
    period TEXT NOT NULL,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (token_id, period)
);
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    event TEXT NOT NULL,
    token_id TEXT,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_log_ts ON audit_log(ts);
CREATE TABLE slug_freezes (
    slug TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL,
    frozen_until_unix INTEGER NOT NULL
);
";

const MIGRATION_V3: &str = "
CREATE TABLE custom_domains (
    domain TEXT PRIMARY KEY,
    token_id TEXT NOT NULL REFERENCES tokens(id),
    status TEXT NOT NULL,
    method TEXT NOT NULL,
    challenge TEXT NOT NULL,
    verified_at INTEGER,
    last_checked_at INTEGER,
    last_error TEXT,
    cert_status TEXT NOT NULL DEFAULT 'none',
    cert_challenge_type TEXT,
    cert_not_after INTEGER,
    acme_token TEXT,
    acme_key_authorization TEXT,
    acme_txt_value TEXT,
    acme_expires_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE INDEX custom_domains_token ON custom_domains(token_id);
CREATE INDEX custom_domains_status ON custom_domains(status);
";

/// Wave 5: hosted accounts (aggregate quota/isolation unit above
/// tokens) + abuse reports. Existing tokens keep `account_id NULL`
/// (legacy/operator tokens keep working exactly as before); the
/// pre-migration backup + rollback machinery above covers v3→v4
/// like every earlier step, and a v4 database opened by an older
/// build is refused by the newer-schema check.
const MIGRATION_V4: &str = "
CREATE TABLE accounts (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    monthly_bytes INTEGER,
    max_sessions INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    suspended_at INTEGER,
    suspend_reason TEXT
);
CREATE UNIQUE INDEX accounts_label_ci ON accounts(lower(label));
ALTER TABLE tokens ADD COLUMN account_id TEXT REFERENCES accounts(id);
CREATE INDEX tokens_account ON tokens(account_id);
CREATE TABLE abuse_reports (
    id TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    target_kind TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    category TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    resolved_at INTEGER,
    action TEXT
);
CREATE INDEX abuse_reports_status ON abuse_reports(status, created_at);
";

/// Wave 6 Track B: dashboard RBAC users, per-user audit attribution
/// and token creator (operator ownership guard). Existing tokens keep
/// `created_by NULL` (legacy/CLI tokens: only admin/owner may modify
/// them from the dashboard); existing audit rows keep `actor NULL`
/// (system/CLI). The pre-migration backup + rollback machinery above
/// covers v4→v5 like every earlier step, and a v5 database opened by
/// an older build is refused by the newer-schema check.
const MIGRATION_V5: &str = "
CREATE TABLE dashboard_users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    disabled_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    created_by TEXT,
    session_generation INTEGER NOT NULL DEFAULT 1
);
ALTER TABLE audit_log ADD COLUMN actor TEXT;
ALTER TABLE audit_log ADD COLUMN actor_role TEXT;
ALTER TABLE tokens ADD COLUMN created_by TEXT;
";

/// Lab.5 customer portal: self-service customers, strictly separate
/// from dashboard RBAC users. Each customer owns exactly one hosted
/// account (the tenant/isolation unit above tokens); portal sessions
/// resolve to that account server-side and every portal query is
/// scoped by it, so a customer can never name another tenant's
/// token/domain/quota into existence. Passwords are Argon2id PHC
/// hashes only. The pre-migration backup + rollback machinery covers
/// v5→v6 like every earlier step, and a v6 database opened by an
/// older build is refused by the newer-schema check.
const MIGRATION_V6: &str = "
CREATE TABLE portal_customers (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    account_id TEXT NOT NULL UNIQUE REFERENCES accounts(id),
    disabled_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    session_generation INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX portal_customers_account ON portal_customers(account_id);
";

/// Lab.5: DNSSEC state + automatic re-verification schedule for
/// custom domains. Existing verified rows get a first re-check one
/// interval after their last known check (backfilled below), so an
/// upgrade never leaves a verified domain un-rechecked forever and
/// never freezes one merely for being old. The pre-migration
/// backup + rollback machinery covers v6→v7 like every earlier
/// step, and a v7 database opened by an older build is refused by
/// the newer-schema check.
const MIGRATION_V7: &str = "
ALTER TABLE custom_domains ADD COLUMN dnssec_status TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE custom_domains ADD COLUMN next_reverify_at INTEGER;
ALTER TABLE custom_domains ADD COLUMN reverify_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE custom_domains ADD COLUMN grace_until INTEGER;
ALTER TABLE custom_domains ADD COLUMN routing_frozen_at INTEGER;
ALTER TABLE custom_domains ADD COLUMN reverify_lease_until INTEGER;
ALTER TABLE custom_domains ADD COLUMN reverify_lease_owner TEXT;
UPDATE custom_domains
   SET next_reverify_at = COALESCE(last_checked_at, verified_at, updated_at) + 86400
 WHERE status = 'verified' AND revoked_at IS NULL;
CREATE INDEX custom_domains_reverify
    ON custom_domains(status, next_reverify_at);
";

/// Lab.6: customer-portal TOTP MFA + email verification /
/// password reset (mock mail only; email NULL for pre-lab.6
/// customers, unique case-insensitively when present,
/// single-use verify/reset tokens stored as SHA-256 only).
/// TOTP MFA: The secret columns hold only
/// AES-256-GCM ciphertext under the operator key file (AAD binds
/// username+account); recovery codes are salted SHA-256 hashes,
/// single-use via `used_at`. `last_counter` + lock columns make
/// replay/brute-force state survive restarts. The pre-migration
/// backup + rollback machinery covers v7->v8 like every earlier
/// step, and a v8 database opened by an older build is refused by
/// the newer-schema check.
const MIGRATION_V8: &str = "
CREATE TABLE portal_mfa (
    username TEXT PRIMARY KEY REFERENCES portal_customers(username),
    account_id TEXT NOT NULL,
    secret_nonce TEXT,
    secret_ciphertext TEXT,
    pending_nonce TEXT,
    pending_ciphertext TEXT,
    pending_expires_at INTEGER,
    enabled_at INTEGER,
    last_counter INTEGER,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    lock_level INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE portal_mfa_recovery (
    username TEXT NOT NULL REFERENCES portal_customers(username),
    code_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    used_at INTEGER,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (username, code_hash)
);
CREATE INDEX portal_mfa_recovery_user ON portal_mfa_recovery(username, used_at);
ALTER TABLE portal_customers ADD COLUMN email TEXT;
ALTER TABLE portal_customers ADD COLUMN email_verified_at INTEGER;
CREATE UNIQUE INDEX portal_customers_email_ci
    ON portal_customers(lower(email)) WHERE email IS NOT NULL;
CREATE TABLE portal_email_tokens (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES portal_customers(username),
    kind TEXT NOT NULL CHECK (kind IN ('verify', 'reset')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);
CREATE INDEX portal_email_tokens_user
    ON portal_email_tokens(username, kind);
";

/// Lab.7: customer-portal WebAuthn/passkey credentials (alternative
/// second factor beside TOTP MFA, `crate::portal_webauthn`).
/// `passkey_json` is the webauthn-rs `Passkey` serialisation (public
/// key material only). `credential_id` (base64url) is globally
/// unique incl. revoked rows, so a credential can never move
/// between customers or be re-registered after revocation.
/// `portal_passkey_users` holds the stable opaque user handle.
/// The pre-migration backup + rollback machinery covers v8->v9
/// like every earlier step, and a v9 database opened by an older
/// build is refused by the newer-schema check.
const MIGRATION_V9: &str = "
CREATE TABLE portal_passkey_users (
    username TEXT PRIMARY KEY REFERENCES portal_customers(username),
    account_id TEXT NOT NULL,
    user_handle TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
);
CREATE TABLE portal_passkeys (
    credential_id TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES portal_customers(username),
    account_id TEXT NOT NULL,
    passkey_json TEXT NOT NULL,
    label TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER,
    revoked_at INTEGER
);
CREATE INDEX portal_passkeys_user
    ON portal_passkeys(username, account_id, revoked_at);
";

const MIGRATIONS: &[(i64, &str)] = &[
    (1, MIGRATION_V1),
    (2, MIGRATION_V2),
    (3, MIGRATION_V3),
    (4, MIGRATION_V4),
    (5, MIGRATION_V5),
    (6, MIGRATION_V6),
    (7, MIGRATION_V7),
    (8, MIGRATION_V8),
    (9, MIGRATION_V9),
];

/// Hard cap on simultaneously open abuse reports. Intake in this
/// core is operator-only (CLI/dashboard), but the cap keeps a future
/// public intake from becoming an unbounded write sink; resolved
/// reports are kept for audit until the operator prunes the DB.
pub const MAX_OPEN_ABUSE_REPORTS: i64 = 5_000;
/// Stored report detail is truncated to this many chars (after
/// redaction).
pub const MAX_REPORT_DETAIL_CHARS: usize = 500;

/// Internal marker so `try_` snapshot reads can tell SQLite
/// BUSY/LOCKED (contention: defer/stale, fail-closed) apart from
/// a real store error after it has been flattened to
/// [`BrokerError`]. Never shown to a client; bounded-wait callers
/// translate it to `None` before it can escape.
const BUSY_MARKER: &str = "sqlite: database is busy (contention)";

fn is_busy(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(f, _)
            if matches!(
                f.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    )
}

fn store_err(e: rusqlite::Error) -> BrokerError {
    if is_busy(&e) {
        return BrokerError::Store(BUSY_MARKER.to_string());
    }
    BrokerError::Store(format!("sqlite: {e}"))
}

fn chmod_600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}

/// Parameters for [`TokenStore::create_token`].
#[derive(Debug, Clone)]
pub struct NewToken {
    pub tenant: Option<String>,
    pub slug: Option<String>,
    pub scopes: Vec<TunnelKind>,
    pub limits: Limits,
    /// Concurrent-session cap for this token; `None` = no per-token cap
    /// (the broker-wide session cap still applies). `Some(0)` is invalid.
    pub max_sessions: Option<u32>,
    pub expires_at: Option<i64>,
    /// Owning hosted account, if any. The account must exist and be
    /// active; its aggregate caps then apply on top of this token's.
    pub account_id: Option<String>,
    /// Dashboard username that created this token, if any. `None`
    /// for CLI/legacy tokens, which only admin/owner may modify
    /// from the dashboard (see `rbac::can_modify_token`).
    pub created_by: Option<String>,
}

impl Default for NewToken {
    fn default() -> Self {
        Self {
            tenant: None,
            slug: None,
            scopes: vec![TunnelKind::Http, TunnelKind::Tcp],
            limits: Limits {
                max_streams: 1024,
                ..Limits::default()
            },
            max_sessions: Some(8),
            expires_at: None,
            account_id: None,
            created_by: None,
        }
    }
}

/// Partial quota update for [`TokenStore::update_quota`]. For the capped
/// fields, `Some(None)` clears the cap (explicitly unlimited) and
/// `Some(Some(n))` sets it; `None` leaves the field unchanged.
#[derive(Debug, Clone, Default)]
pub struct QuotaUpdate {
    pub bandwidth_bps: Option<Option<u64>>,
    pub monthly_bytes: Option<Option<u64>>,
    pub max_sessions: Option<Option<u32>>,
    pub max_streams: Option<u32>,
    pub max_tunnels: Option<u32>,
}

/// Transferred bytes for one token in one UTC month (`period` = `YYYY-MM`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Usage {
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl Usage {
    pub fn total(&self) -> u64 {
        self.bytes_in.saturating_add(self.bytes_out)
    }
}

/// One audit-log row. `detail` is already redacted (see
/// [`redact_audit_detail`]); it never contains a raw token or an IP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: i64,
    pub event: String,
    pub token_id: Option<String>,
    pub detail: String,
    /// Dashboard username that performed the action; `None` for
    /// system/CLI events and rows written before schema v5.
    pub actor: Option<String>,
    /// Role of `actor` at the time of the action.
    pub actor_role: Option<String>,
}

/// One dashboard user (RBAC). `password_hash` is an Argon2id PHC
/// string, never a password; it is skipped in JSON output so a
/// user listing can never leak hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DashboardUser {
    pub username: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: crate::rbac::Role,
    pub disabled_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub created_by: Option<String>,
    /// Bumped on every role/disable/password change. Dashboard
    /// sessions carry the generation they were minted under and are
    /// refused once it moves, so a CLI change (separate process)
    /// revokes live sessions on the next request, on every broker
    /// sharing this store (Wave 6 QC F-CLI-DEMOTE).
    #[serde(skip_serializing)]
    pub session_generation: i64,
}

/// One self-service portal customer (lab.5). Deliberately NOT a
/// dashboard user: no role, no admin route access; the linked
/// `account_id` is the tenant boundary for every portal action.
/// `password_hash` is an Argon2id PHC string, skipped in JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PortalCustomer {
    pub username: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub account_id: String,
    pub disabled_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    /// Bumped on disable/password change; portal sessions minted
    /// under an older generation are refused on the next request
    /// (same revocation shape as dashboard users).
    #[serde(skip_serializing)]
    pub session_generation: i64,
    /// Lab.6: mailbox for verification / password reset, stored
    /// normalized (trimmed, lowercased). `None` for customers
    /// registered before lab.6; they add one after login. Never
    /// serialized into audit detail (see `redact_audit_detail`).
    pub email: Option<String>,
    /// When the mailbox proved control via a single-use verify
    /// token. Password reset mail is issued only to a verified
    /// mailbox, so an unverified claim on someone else's address
    /// can never reset that account's password.
    pub email_verified_at: Option<i64>,
}

/// Which single-use portal email token is being issued/consumed.
/// The two kinds are never interchangeable: a verify token cannot
/// reset a password and a reset token cannot verify an email.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortalEmailTokenKind {
    Verify,
    Reset,
}

impl PortalEmailTokenKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            PortalEmailTokenKind::Verify => "verify",
            PortalEmailTokenKind::Reset => "reset",
        }
    }
}

/// Normalize + validate a portal email address. Returns the stored
/// form (trimmed, lowercased) or `None` for anything malformed.
/// Deliberately stricter than the audit redactor's shape check:
/// one `@`, bounded lengths, no spaces/controls (header-injection
/// proof), dotted domain with an alphabetic TLD. This is a syntax
/// gate only — deliverability is what the verify token proves.
pub fn normalize_portal_email(raw: &str) -> Option<String> {
    let email = raw.trim().to_ascii_lowercase();
    if email.len() < 3 || email.len() > 254 {
        return None;
    }
    let (local, domain) = email.split_once('@')?;
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
    {
        return None;
    }
    if domain.len() < 4 || domain.len() > 253 || !domain.contains('.') {
        return None;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    let tld = labels.last()?;
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    Some(email)
}

/// Outcome of a legacy JSON import.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ImportReport {
    pub imported: usize,
    pub skipped_duplicates: usize,
}

/// Validate a record strictly before it enters the store. Unlike broker
/// startup (which tolerates one bad record so other tenants still start),
/// the store refuses anything ambiguous: empty scope, malformed hash,
/// reserved/invalid slug, zero caps, empty tenant.
pub fn validate_token_record(record: &TokenRecord) -> Result<(), BrokerError> {
    validate_token_record_with_allowlist(record, &[])
}

/// As [`validate_token_record`], honouring the operator allowlist of
/// exact ordinary slugs (never a reserved/extra-blocked name).
pub fn validate_token_record_with_allowlist(
    record: &TokenRecord,
    allowed: &[String],
) -> Result<(), BrokerError> {
    if record.id.trim().is_empty() {
        return Err(BrokerError::Store("token id must not be empty".into()));
    }
    let hash_ok = record.token_hash.len() == 64
        && record
            .token_hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !hash_ok {
        return Err(BrokerError::Store(format!(
            "token {}: token_hash must be 64-char lowercase SHA-256 hex",
            record.id
        )));
    }
    if record.scopes.is_empty() {
        return Err(BrokerError::Store(format!(
            "token {}: scope must include at least one of http,tcp",
            record.id
        )));
    }
    if let Some(slug) = &record.slug {
        validate_fixed_slug_policy(slug, &[], allowed)?;
    }
    record
        .limits
        .validate()
        .map_err(|e| BrokerError::Store(format!("token {}: {e}", record.id)))?;
    if record.max_sessions == Some(0) {
        return Err(BrokerError::Store(format!(
            "token {}: max_sessions must be > 0 when set (0 is not unlimited)",
            record.id
        )));
    }
    if let Some(account_id) = &record.account_id {
        if account_id.trim().is_empty() || account_id.len() > 128 {
            return Err(BrokerError::Store(format!(
                "token {}: account_id must be 1..=128 chars",
                record.id
            )));
        }
    }
    if record.account_max_sessions == Some(0) {
        return Err(BrokerError::Store(format!(
            "token {}: account max_sessions must be > 0 when set",
            record.id
        )));
    }
    if let Some(tenant) = &record.tenant {
        if tenant.trim().is_empty() || tenant.len() > 128 {
            return Err(BrokerError::Store(format!(
                "token {}: tenant must be 1..=128 chars",
                record.id
            )));
        }
    }
    Ok(())
}

/// Redact secrets and tenant identity from an audit / abuse-report
/// detail string: raw-token shapes (`tnl_…`), 64-char hex hashes
/// (kept as an 8-char prefix), IPv4/IPv6 addresses, email addresses,
/// phone numbers (grouped or compact, `0…` or `+…` form), and the
/// value of any identity key (`slug=`, `tenant=`, `session=`,
/// `session_id=`, `hostname=`, `email=`, `phone=`, …) so a caller
/// cannot put tenant or reporter identity into stored detail even
/// by mistake. Applied to every audit insert and abuse report,
/// whoever the caller is.
pub fn redact_audit_detail(detail: &str) -> String {
    let detail = redact_phone_numbers(detail);
    let detail = detail.as_str();
    let mut out = String::with_capacity(detail.len());
    for word in detail.split_inclusive(|c: char| c.is_whitespace()) {
        let trimmed = word.trim_end();
        let suffix = &word[trimmed.len()..];
        // Split `key=value` so the value can be checked on its own.
        let (prefix, value) = match trimmed.split_once('=') {
            Some((k, v))
                if !k.is_empty()
                    && k.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') =>
            {
                (format!("{k}="), v)
            }
            _ => (String::new(), trimmed),
        };
        let identity_key = matches!(
            prefix.trim_end_matches('=').to_ascii_lowercase().as_str(),
            "slug"
                | "tenant"
                | "session"
                | "session_id"
                | "hostname"
                | "host"
                | "domain"
                | "challenge"
                | "account"
                | "target"
                | "label"
                | "email"
                | "token"
                | "token_hash"
                | "password"
                | "phone"
                | "contact"
                | "reporter"
        );
        out.push_str(&prefix);
        if identity_key {
            out.push_str("[redacted-identity]");
        } else {
            out.push_str(&redact_value(value));
        }
        out.push_str(suffix);
    }
    out
}

/// Replace phone-number shapes anywhere in `detail`, including
/// grouped forms a word-at-a-time pass would miss (`090 123 4567`,
/// `+84 901 234 567`, `090-123-4567`). A candidate must start at a
/// word boundary with `0` (9–11 digits total) or `+` (9–15 digits);
/// ordinary counts, dates, times and version strings do not match.
fn redact_phone_numbers(detail: &str) -> String {
    let chars: Vec<char> = detail.chars().collect();
    let mut out = String::with_capacity(detail.len());
    let mut i = 0;
    while i < chars.len() {
        let boundary = i == 0
            || matches!(
                chars[i - 1],
                ' ' | '\t' | '\n' | '=' | '(' | '[' | '{' | ':' | ';' | ',' | '"' | '\''
            );
        let starts = boundary
            && ((chars[i] == '+' && chars.get(i + 1).is_some_and(|c| c.is_ascii_digit()))
                || (chars[i] == '0' && chars.get(i + 1).is_some_and(|c| c.is_ascii_digit())));
        if starts {
            let mut digits = 0usize;
            let mut last_digit = i;
            let mut j = if chars[i] == '+' { i + 1 } else { i };
            while j < chars.len()
                && (chars[j].is_ascii_digit()
                    || (j > i && matches!(chars[j], ' ' | '.' | '-' | '(' | ')')))
            {
                if chars[j].is_ascii_digit() {
                    digits += 1;
                    last_digit = j;
                }
                j += 1;
            }
            let valid = if chars[i] == '+' {
                (9..=15).contains(&digits)
            } else {
                (9..=11).contains(&digits)
            };
            if valid {
                out.push_str("[redacted-phone]");
                i = last_digit + 1;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn is_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
        && domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && domain
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
}

fn redact_value(value: &str) -> String {
    // Email, preserving surrounding punctuation: `(a@b.example),`
    let core = value.trim_matches(|c| matches!(c, '(' | ')' | '<' | '>' | '[' | ']' | '"' | '\''));
    let core = core.trim_end_matches(['.', ',', ';', ':']);
    if is_email(core) {
        let start = value.find(core).unwrap_or(0);
        return format!(
            "{}[redacted-email]{}",
            &value[..start],
            &value[start + core.len()..]
        );
    }
    if value.starts_with("tnl_") && value.len() > 12 {
        return "[redacted-token]".to_string();
    }
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return format!("{}…", &value[..8]);
    }
    if is_ipv4(value)
        || (value.contains("::")
            && value
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.'))
    {
        return "[redacted-ip]".to_string();
    }
    value.to_string()
}

fn is_ipv4(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// A clonable handle to the SQLite store. Writes are serialised
/// through one connection; the broker, CLI and dashboard share this
/// type. Bounded snapshot reads (`data_version`, `list_tokens`,
/// `list_usage` and their `try_` variants) go through a dedicated
/// read-only connection when the store is a file (lab.26): the file
/// is WAL, so the snapshot reader sees the last committed state
/// without queueing on the writer mutex — a hung admission/cleanup
/// therefore no longer defers auth reload into a fatal 401 or
/// forces quota scrapes stale. In-memory stores have no second
/// connection to snapshot from and keep the writer-mutex path.
#[derive(Clone)]
pub struct TokenStore {
    /// `pub(crate)` so `ha.rs` can run lease transactions on the same
    /// connection; never exposed outside the broker crate.
    pub(crate) conn: Arc<Mutex<Connection>>,
    /// Read-only WAL snapshot connection (file stores only).
    reader: Option<Arc<Mutex<Connection>>>,
    path: Option<PathBuf>,
    /// Operator allowlist of exact ordinary slugs; set by the CLI /
    /// serve startup from `--allowed-slug-file`. Empty by default.
    allowed_slugs: Arc<RwLock<Vec<String>>>,
}

impl std::fmt::Debug for TokenStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl TokenStore {
    /// Open (creating if needed) the store at `path`, migrating the schema
    /// with a pre-migration backup and rollback on failure. The file is
    /// mode 600 on Unix.
    pub fn open(path: &Path) -> Result<Self, BrokerError> {
        Self::open_with_migrations(path, MIGRATIONS)
    }

    /// In-memory store (tests, demos). Nothing is persisted.
    pub fn open_in_memory() -> Result<Self, BrokerError> {
        let conn = Connection::open_in_memory().map_err(store_err)?;
        Self::init_conn(&conn)?;
        migrate(&conn, MIGRATIONS)?;
        Self::ensure_session_generation_column(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            reader: None,
            path: None,
            allowed_slugs: Arc::new(RwLock::new(Vec::new())),
        })
    }

    fn open_with_migrations(path: &Path, migrations: &[(i64, &str)]) -> Result<Self, BrokerError> {
        let target = migrations.last().map(|(v, _)| *v).unwrap_or(0);
        let exists = path.exists()
            && std::fs::metadata(path)
                .map(|m| m.len() > 0)
                .unwrap_or(false);
        let mut backup: Option<PathBuf> = None;
        if exists {
            // Inspect the current version before touching anything.
            let probe = Connection::open(path).map_err(store_err)?;
            let current = user_version(&probe)?;
            if current > target {
                return Err(BrokerError::Store(format!(
                    "token store {} has schema v{current}, newer than this build (v{target}); refusing to open",
                    path.display()
                )));
            }
            if current > 0 && current < target {
                let backup_path = backup_path_for(path, current);
                // VACUUM INTO writes a consistent copy even under WAL.
                probe
                    .execute("VACUUM INTO ?1", params![backup_path.to_string_lossy()])
                    .map_err(store_err)?;
                chmod_600(&backup_path);
                backup = Some(backup_path);
            }
            drop(probe);
        }
        let conn = Connection::open(path).map_err(store_err)?;
        let result = (|| -> Result<(), BrokerError> {
            Self::init_conn(&conn)?;
            migrate(&conn, migrations)?;
            Self::ensure_session_generation_column(&conn)
        })();
        if let Err(e) = result {
            drop(conn);
            if let Some(backup_path) = &backup {
                // Roll back: restore the pre-migration backup byte-for-byte.
                let _ = std::fs::remove_file(path.with_extension("db-wal"));
                for suffix in ["-wal", "-shm"] {
                    let side = PathBuf::from(format!("{}{suffix}", path.display()));
                    let _ = std::fs::remove_file(side);
                }
                std::fs::copy(backup_path, path).map_err(|io| {
                    BrokerError::Store(format!(
                        "migration failed ({e}) and rollback restore from {} also failed: {io}",
                        backup_path.display()
                    ))
                })?;
                chmod_600(path);
                return Err(BrokerError::Store(format!(
                    "migration failed, restored backup {}: {e}",
                    backup_path.display()
                )));
            }
            return Err(e);
        }
        chmod_600(path);
        // Opened only after migration/backup-rollback settled, so
        // the snapshot can never observe a half-migrated schema.
        let reader = Self::open_reader(path);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            reader,
            path: Some(path.to_path_buf()),
            allowed_slugs: Arc::new(RwLock::new(Vec::new())),
        })
    }

    /// Schema v5 shipped only in unreleased Wave 6 builds; a store
    /// migrated by an early build lacks `session_generation`. Add it
    /// idempotently instead of refusing to open such a store.
    fn ensure_session_generation_column(conn: &Connection) -> Result<(), BrokerError> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(dashboard_users)")
            .map_err(store_err)?;
        let columns = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        if !columns.is_empty() && !columns.iter().any(|c| c == "session_generation") {
            conn.execute(
                "ALTER TABLE dashboard_users ADD COLUMN \
                 session_generation INTEGER NOT NULL DEFAULT 1",
                [],
            )
            .map_err(store_err)?;
        }
        Ok(())
    }

    fn init_conn(conn: &Connection) -> Result<(), BrokerError> {
        conn.busy_timeout(std::time::Duration::from_millis(5000))
            .map_err(store_err)?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(store_err)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(store_err)?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(store_err)?;
        Ok(())
    }

    /// Open the read-only snapshot connection (lab.26). Failure is
    /// not fatal: bounded reads fall back to the writer mutex and
    /// defer/stale exactly as before lab.26 (fail-closed), but it
    /// is logged so the operator knows the stronger contract is
    /// not in force. `busy_timeout` is zero: a snapshot that
    /// cannot be read right now (SQLite BUSY, e.g. a
    /// locking_mode=EXCLUSIVE holder or WAL recovery)
    /// must surface as contention immediately, never queue a
    /// bounded-wait caller on an async task.
    fn open_reader(path: &Path) -> Option<Arc<Mutex<Connection>>> {
        let opened = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .and_then(|conn| {
                conn.busy_timeout(std::time::Duration::ZERO)?;
                conn.execute_batch("PRAGMA query_only=ON")?;
                // Prove the snapshot is readable now, not on first use.
                conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?;
                Ok(conn)
            });
        match opened {
            Ok(conn) => Some(Arc::new(Mutex::new(conn))),
            Err(e) => {
                eprintln!(
                    "tunnello-broker: WARNING cannot open read-only snapshot \
                     connection for {} ({e}); bounded store reads will defer \
                     under writer contention",
                    path.display()
                );
                None
            }
        }
    }

    /// Connection for bounded snapshot reads: the read-only WAL
    /// reader when present, else the writer connection.
    fn snapshot_conn(&self) -> &Arc<Mutex<Connection>> {
        self.reader.as_ref().unwrap_or(&self.conn)
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// SQLite `PRAGMA data_version` on the snapshot connection:
    /// bumps when any other connection commits (a CLI `token
    /// create`, or this store's own writer), so it is a cheap
    /// change marker for reload-on-auth-miss (lab.20 lane C).
    /// Marker and token list must come from the same connection —
    /// the counter is per-connection — which is why both this and
    /// [`Self::list_tokens`] read through the snapshot reader.
    pub fn data_version(&self) -> Result<i64, BrokerError> {
        let conn = self.snapshot_conn().lock().unwrap();
        conn.query_row("PRAGMA data_version", [], |r| r.get(0))
            .map_err(store_err)
    }

    /// Non-queueing [`Self::data_version`] (lab.25, snapshot
    /// reader lab.26): `None` on contention — the snapshot mutex
    /// is taken, or SQLite reports BUSY/LOCKED (external
    /// locking_mode=EXCLUSIVE holder) — so a bounded-wait caller
    /// on an async task can defer instead of queueing behind a
    /// hung store.
    /// Writer-mutex contention alone no longer defers: the WAL
    /// snapshot stays readable while a writer waits.
    pub fn try_data_version(&self) -> Option<Result<i64, BrokerError>> {
        let conn = self.snapshot_conn().try_lock().ok()?;
        match conn.query_row("PRAGMA data_version", [], |r| r.get(0)) {
            Ok(v) => Some(Ok(v)),
            Err(e) if is_busy(&e) => None,
            Err(e) => Some(Err(store_err(e))),
        }
    }

    /// Set the operator allowlist of exact ordinary slugs honoured
    /// when validating token records in this store.
    pub fn set_allowed_slugs(&self, allowed: Vec<String>) {
        *self.allowed_slugs.write().unwrap() = allowed;
    }

    fn allowed_slugs(&self) -> Vec<String> {
        self.allowed_slugs.read().unwrap().clone()
    }

    pub fn schema_version(&self) -> Result<i64, BrokerError> {
        let conn = self.conn.lock().unwrap();
        user_version(&conn)
    }

    /// Create a token: returns the stored record (hash only) and the raw
    /// token, shown to the operator exactly once.
    pub fn create_token(&self, new: NewToken) -> Result<(TokenRecord, Token), BrokerError> {
        let token = generate_token();
        let now = now_unix_secs();
        let mut record = TokenRecord {
            id: format!("tok-{}", generate_slug()),
            token_hash: hash_token(&token),
            slug: new.slug,
            scopes: new.scopes,
            limits: new.limits,
            expires_at: new.expires_at,
            tenant: new.tenant,
            max_sessions: new.max_sessions,
            revoked_at: None,
            created_at: Some(now),
            account_id: new.account_id.clone(),
            account_suspended: false,
            account_monthly_bytes: None,
            account_max_sessions: None,
        };
        validate_token_record_with_allowlist(&record, &self.allowed_slugs())?;
        if let Some(account_id) = &new.account_id {
            match self.get_account(account_id)? {
                Some(account) if account.status == AccountStatus::Active => {
                    record.account_monthly_bytes = account.monthly_bytes;
                    record.account_max_sessions = account.max_sessions;
                }
                Some(_) => {
                    return Err(BrokerError::Store(
                        "account is suspended; reactivate it before issuing tokens".into(),
                    ));
                }
                None => {
                    return Err(BrokerError::Store(format!(
                        "account {account_id:?} does not exist"
                    )));
                }
            }
        }
        // Retry on the astronomically unlikely id collision.
        for _ in 0..8 {
            match self.insert_record_inner(&record, new.created_by.as_deref()) {
                Ok(()) => {
                    match &new.created_by {
                        Some(actor) => self.audit_as(
                            "token_create",
                            Some(&record.id),
                            &describe(&record),
                            Some((actor, "")),
                        )?,
                        None => self.audit("token_create", Some(&record.id), &describe(&record))?,
                    }
                    return Ok((record, token));
                }
                Err(BrokerError::Store(msg))
                    if msg.contains("UNIQUE constraint failed: tokens.id") =>
                {
                    record.id = format!("tok-{}", generate_slug());
                }
                Err(e) => return Err(e),
            }
        }
        Err(BrokerError::Store("could not allocate a token id".into()))
    }

    /// Insert an existing record (legacy import, tests). Strictly validated.
    pub fn insert_record(&self, record: &TokenRecord) -> Result<(), BrokerError> {
        validate_token_record_with_allowlist(record, &self.allowed_slugs())?;
        self.insert_record_inner(record, None)
    }

    fn insert_record_inner(
        &self,
        record: &TokenRecord,
        created_by: Option<&str>,
    ) -> Result<(), BrokerError> {
        let conn = self.conn.lock().unwrap();
        insert_record_conn(&conn, record, created_by)
    }

    /// Dashboard username that created a token (`None` = legacy/CLI
    /// token or unknown id). The RBAC ownership guard reads this;
    /// knowing a token id alone never grants modification rights.
    pub fn token_created_by(
        &self,
        id_or_hash: &str,
    ) -> Result<Option<Option<String>>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT created_by FROM tokens WHERE id=?1 OR token_hash=?1",
                params![id_or_hash],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map_err(store_err)?;
        Ok(row)
    }

    pub fn get_token(&self, id_or_hash: &str) -> Result<Option<TokenRecord>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {COLUMNS} FROM tokens t LEFT JOIN accounts a ON a.id = t.account_id \
                 WHERE t.id = ?1 OR t.token_hash = ?1"
            ))
            .map_err(store_err)?;
        let record = stmt
            .query_row(params![id_or_hash], row_to_record)
            .optional()
            .map_err(store_err)?;
        Ok(record)
    }

    /// All tokens, oldest first. Revoked rows are included only when
    /// `include_revoked` is set (dashboard history); the broker loads
    /// active rows only.
    pub fn list_tokens(&self, include_revoked: bool) -> Result<Vec<TokenRecord>, BrokerError> {
        let conn = self.snapshot_conn().lock().unwrap();
        Self::list_tokens_conn(&conn, include_revoked)
    }

    /// Non-queueing [`Self::list_tokens`] (lab.25): `None` on
    /// contention; see [`Self::try_data_version`].
    pub fn try_list_tokens(
        &self,
        include_revoked: bool,
    ) -> Option<Result<Vec<TokenRecord>, BrokerError>> {
        let conn = self.snapshot_conn().try_lock().ok()?;
        match Self::list_tokens_conn(&conn, include_revoked) {
            Err(BrokerError::Store(msg)) if msg == BUSY_MARKER => None,
            other => Some(other),
        }
    }

    fn list_tokens_conn(
        conn: &Connection,
        include_revoked: bool,
    ) -> Result<Vec<TokenRecord>, BrokerError> {
        let sql = if include_revoked {
            format!(
                "SELECT {COLUMNS} FROM tokens t LEFT JOIN accounts a ON a.id = t.account_id \
                 ORDER BY t.created_at, t.id"
            )
        } else {
            format!(
                "SELECT {COLUMNS} FROM tokens t LEFT JOIN accounts a ON a.id = t.account_id \
                 WHERE t.revoked_at IS NULL ORDER BY t.created_at, t.id"
            )
        };
        let mut stmt = conn.prepare(&sql).map_err(store_err)?;
        let rows = stmt
            .query_map([], row_to_record)
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        Ok(rows)
    }

    /// Soft-revoke a token by id or hash. Returns false when nothing
    /// matched an active token. Live sessions are closed by the broker
    /// (handle call or store reload), not by this write alone.
    pub fn revoke_token(&self, id_or_hash: &str) -> Result<bool, BrokerError> {
        let now = now_unix_secs();
        let id = {
            let conn = self.conn.lock().unwrap();
            let id: Option<String> = conn
                .query_row(
                    "SELECT id FROM tokens WHERE (id = ?1 OR token_hash = ?1) AND revoked_at IS NULL",
                    params![id_or_hash],
                    |r| r.get(0),
                )
                .optional()
                .map_err(store_err)?;
            let Some(id) = id else { return Ok(false) };
            conn.execute(
                "UPDATE tokens SET revoked_at = ?1, updated_at = ?1 WHERE id = ?2",
                params![now, id],
            )
            .map_err(store_err)?;
            // Revoking a token closes routing for its custom domains
            // in the same write: no window where the token is dead
            // but its domains still route. The rows stay (revoked)
            // so the anti-takeover freeze applies to other tokens.
            conn.execute(
                "UPDATE custom_domains SET revoked_at = ?1, updated_at = ?1, \
                 cert_status = 'none', cert_challenge_type = NULL, \
                 acme_token = NULL, acme_key_authorization = NULL, \
                 acme_txt_value = NULL, acme_expires_at = NULL \
                 WHERE token_id = ?2 AND revoked_at IS NULL",
                params![now, id],
            )
            .map_err(store_err)?;
            id
        };
        self.audit("token_revoke", Some(&id), "")?;
        Ok(true)
    }

    /// Rotate a token's secret in place: same id, slug, scope, quota and
    /// usage history; the old secret stops authenticating immediately and
    /// the new raw token is returned exactly once. `Ok(None)` when no
    /// active token matched.
    pub fn rotate_token(&self, id_or_hash: &str) -> Result<Option<Token>, BrokerError> {
        let token = generate_token();
        let now = now_unix_secs();
        let id = {
            let conn = self.conn.lock().unwrap();
            let id: Option<String> = conn
                .query_row(
                    "SELECT id FROM tokens WHERE (id = ?1 OR token_hash = ?1) AND revoked_at IS NULL",
                    params![id_or_hash],
                    |r| r.get(0),
                )
                .optional()
                .map_err(store_err)?;
            let Some(id) = id else { return Ok(None) };
            conn.execute(
                "UPDATE tokens SET token_hash = ?1, updated_at = ?2 WHERE id = ?3",
                params![hash_token(&token), now, id],
            )
            .map_err(store_err)?;
            id
        };
        self.audit("token_rotate", Some(&id), "")?;
        Ok(Some(token))
    }

    /// Apply a partial quota update. The resulting record is revalidated;
    /// an invalid result (e.g. a zero cap) changes nothing.
    pub fn update_quota(
        &self,
        id_or_hash: &str,
        update: &QuotaUpdate,
    ) -> Result<bool, BrokerError> {
        let Some(mut record) = self.get_token(id_or_hash)? else {
            return Ok(false);
        };
        if record.revoked_at.is_some() {
            return Ok(false);
        }
        let mut changed: Vec<&str> = Vec::new();
        if let Some(v) = update.bandwidth_bps {
            record.limits.bandwidth_bps = v;
            changed.push("bandwidth_bps");
        }
        if let Some(v) = update.monthly_bytes {
            record.limits.monthly_bytes = v;
            changed.push("monthly_bytes");
        }
        if let Some(v) = update.max_sessions {
            record.max_sessions = v;
            changed.push("max_sessions");
        }
        if let Some(v) = update.max_streams {
            record.limits.max_streams = v;
            changed.push("max_streams");
        }
        if let Some(v) = update.max_tunnels {
            record.limits.max_tunnels = v;
            changed.push("max_tunnels");
        }
        validate_token_record_with_allowlist(&record, &self.allowed_slugs())?;
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "UPDATE tokens SET max_streams=?1, max_tunnels=?2, bandwidth_bps=?3, \
                 monthly_bytes=?4, max_sessions=?5, updated_at=?6 WHERE id=?7",
                params![
                    record.limits.max_streams,
                    record.limits.max_tunnels,
                    record.limits.bandwidth_bps.map(|v| v as i64),
                    record.limits.monthly_bytes.map(|v| v as i64),
                    record.max_sessions,
                    now_unix_secs(),
                    record.id,
                ],
            )
            .map_err(store_err)?;
        }
        self.audit(
            "quota_set",
            Some(&record.id),
            &format!("fields={}", changed.join(",")),
        )?;
        Ok(true)
    }

    /// Add transferred bytes to a token's UTC-month meter.
    pub fn record_usage(
        &self,
        token_id: &str,
        period: &str,
        bytes_in: u64,
        bytes_out: u64,
    ) -> Result<(), BrokerError> {
        validate_period(period)?;
        if bytes_in == 0 && bytes_out == 0 {
            return Ok(());
        }
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO usage_monthly(token_id, period, bytes_in, bytes_out) VALUES(?1,?2,?3,?4) \
             ON CONFLICT(token_id, period) DO UPDATE SET \
             bytes_in = bytes_in + excluded.bytes_in, \
             bytes_out = bytes_out + excluded.bytes_out",
            params![token_id, period, bytes_in as i64, bytes_out as i64],
        )
        .map_err(store_err)?;
        Ok(())
    }

    /// Like [`Self::record_usage`] but returns the authoritative
    /// post-increment totals (`RETURNING`), so a broker sharing the
    /// store with a peer (Wave 6 HA) syncs its in-memory month meter
    /// to the combined total instead of its stale local base. The
    /// increment itself is one atomic upsert: concurrent writers on
    /// two brokers serialise on the SQLite writer lock and no bytes
    /// are lost or double-counted.
    pub fn record_usage_total(
        &self,
        token_id: &str,
        period: &str,
        bytes_in: u64,
        bytes_out: u64,
    ) -> Result<Usage, BrokerError> {
        validate_period(period)?;
        if bytes_in == 0 && bytes_out == 0 {
            return self.usage(token_id, period);
        }
        let conn = self.conn.lock().unwrap();
        let (total_in, total_out) = conn
            .query_row(
                "INSERT INTO usage_monthly(token_id, period, bytes_in, bytes_out) VALUES(?1,?2,?3,?4) \
                 ON CONFLICT(token_id, period) DO UPDATE SET \
                 bytes_in = bytes_in + excluded.bytes_in, \
                 bytes_out = bytes_out + excluded.bytes_out \
                 RETURNING bytes_in, bytes_out",
                params![token_id, period, bytes_in as i64, bytes_out as i64],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )
            .map_err(store_err)?;
        Ok(Usage {
            bytes_in: total_in.max(0) as u64,
            bytes_out: total_out.max(0) as u64,
        })
    }

    pub fn usage(&self, token_id: &str, period: &str) -> Result<Usage, BrokerError> {
        validate_period(period)?;
        let conn = self.conn.lock().unwrap();
        let usage = conn
            .query_row(
                "SELECT bytes_in, bytes_out FROM usage_monthly WHERE token_id=?1 AND period=?2",
                params![token_id, period],
                |r| {
                    Ok(Usage {
                        bytes_in: r.get::<_, i64>(0)? as u64,
                        bytes_out: r.get::<_, i64>(1)? as u64,
                    })
                },
            )
            .optional()
            .map_err(store_err)?
            .unwrap_or_default();
        Ok(usage)
    }

    /// Usage for every token in one period (dashboard overview).
    pub fn list_usage(&self, period: &str) -> Result<Vec<(String, Usage)>, BrokerError> {
        validate_period(period)?;
        let conn = self.snapshot_conn().lock().unwrap();
        Self::list_usage_conn(&conn, period)
    }

    /// Non-queueing [`Self::list_usage`] (lab.25): `None` on
    /// contention; see [`Self::try_data_version`]. An invalid
    /// period is still an error, never masked as contention.
    pub fn try_list_usage(
        &self,
        period: &str,
    ) -> Option<Result<Vec<(String, Usage)>, BrokerError>> {
        if let Err(e) = validate_period(period) {
            return Some(Err(e));
        }
        let conn = self.snapshot_conn().try_lock().ok()?;
        match Self::list_usage_conn(&conn, period) {
            Err(BrokerError::Store(msg)) if msg == BUSY_MARKER => None,
            other => Some(other),
        }
    }

    fn list_usage_conn(
        conn: &Connection,
        period: &str,
    ) -> Result<Vec<(String, Usage)>, BrokerError> {
        let mut stmt = conn
            .prepare(
                "SELECT token_id, bytes_in, bytes_out FROM usage_monthly \
                 WHERE period=?1 ORDER BY token_id",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map(params![period], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    Usage {
                        bytes_in: r.get::<_, i64>(1)? as u64,
                        bytes_out: r.get::<_, i64>(2)? as u64,
                    },
                ))
            })
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        Ok(rows)
    }

    /// Aggregate usage of every token of one account in one period
    /// (the account meter seed; see `quota::AccountRuntime`).
    pub fn account_usage(&self, account_id: &str, period: &str) -> Result<Usage, BrokerError> {
        validate_period(period)?;
        let conn = self.conn.lock().unwrap();
        let usage = conn
            .query_row(
                "SELECT COALESCE(SUM(u.bytes_in),0), COALESCE(SUM(u.bytes_out),0) \
                 FROM usage_monthly u JOIN tokens t ON t.id = u.token_id \
                 WHERE t.account_id = ?1 AND u.period = ?2",
                params![account_id, period],
                |r| {
                    Ok(Usage {
                        bytes_in: r.get::<_, i64>(0)? as u64,
                        bytes_out: r.get::<_, i64>(1)? as u64,
                    })
                },
            )
            .map_err(store_err)?;
        Ok(usage)
    }

    // -- Accounts (Wave 5) -------------------------------------------

    /// Create a hosted account. Labels are unique case-insensitively
    /// (operator-facing name); the id is the stable key tokens use.
    pub fn create_account(
        &self,
        label: &str,
        monthly_bytes: Option<u64>,
        max_sessions: Option<u32>,
    ) -> Result<Account, BrokerError> {
        let label = label.trim();
        if label.is_empty() || label.len() > 128 || label.chars().any(|c| c.is_control()) {
            return Err(BrokerError::Store(
                "account label must be 1..=128 chars without control characters".into(),
            ));
        }
        if max_sessions == Some(0) {
            return Err(BrokerError::Store(
                "account max_sessions must be > 0 when set (0 is not unlimited)".into(),
            ));
        }
        let now = now_unix_secs();
        let account = Account {
            id: format!("acct-{}", generate_slug()),
            label: label.to_string(),
            status: AccountStatus::Active,
            monthly_bytes,
            max_sessions,
            created_at: now,
            suspended_at: None,
            suspend_reason: None,
        };
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO accounts(id, label, status, monthly_bytes, max_sessions, \
                 created_at, updated_at) VALUES(?1,?2,'active',?3,?4,?5,?5)",
                params![
                    account.id,
                    account.label,
                    monthly_bytes.map(|v| v as i64),
                    max_sessions,
                    now
                ],
            )
            .map_err(|e| {
                if e.to_string().contains("UNIQUE constraint failed") {
                    BrokerError::Store(format!("account label {label:?} already exists"))
                } else {
                    store_err(e)
                }
            })?;
        }
        self.audit("account_create", None, "via=store")?;
        Ok(account)
    }

    pub fn get_account(&self, id_or_label: &str) -> Result<Option<Account>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let account = conn
            .query_row(
                &format!(
                    "SELECT {ACCOUNT_COLUMNS} FROM accounts \
                     WHERE id = ?1 OR lower(label) = lower(?1)"
                ),
                params![id_or_label],
                row_to_account,
            )
            .optional()
            .map_err(store_err)?;
        Ok(account)
    }

    pub fn list_accounts(&self) -> Result<Vec<Account>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {ACCOUNT_COLUMNS} FROM accounts ORDER BY created_at, id"
            ))
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], row_to_account)
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        Ok(rows)
    }

    /// Suspend or reactivate an account. Suspension is fail-closed
    /// and immediate at the next store reload: every token of the
    /// account stops authenticating and live sessions are closed by
    /// the broker reload path (dashboard suspend closes them at
    /// once). `reason` must be an allowlisted code.
    pub fn set_account_status(
        &self,
        id_or_label: &str,
        status: AccountStatus,
        reason: Option<&str>,
    ) -> Result<Option<Account>, BrokerError> {
        if let Some(reason) = reason {
            if !valid_reason_code(reason) {
                return Err(BrokerError::Store(format!(
                    "reason must be one of abuse|phishing|spam|fraud|malware|impersonation|other, got {reason:?}"
                )));
            }
        }
        let Some(account) = self.get_account(id_or_label)? else {
            return Ok(None);
        };
        let now = now_unix_secs();
        {
            let conn = self.conn.lock().unwrap();
            match status {
                AccountStatus::Suspended => conn.execute(
                    "UPDATE accounts SET status='suspended', suspended_at=?1, \
                     suspend_reason=?2, updated_at=?1 WHERE id=?3",
                    params![now, reason.unwrap_or("abuse"), account.id],
                ),
                AccountStatus::Active => conn.execute(
                    "UPDATE accounts SET status='active', suspended_at=NULL, \
                     suspend_reason=NULL, updated_at=?1 WHERE id=?2",
                    params![now, account.id],
                ),
            }
            .map_err(store_err)?;
        }
        self.audit(
            match status {
                AccountStatus::Suspended => "account_suspend",
                AccountStatus::Active => "account_reactivate",
            },
            None,
            &format!("reason={}", reason.unwrap_or("other")),
        )?;
        self.get_account(&account.id)
    }

    /// Move a token to another account (or detach with `None`).
    /// Refuses a suspended/missing target account.
    pub fn assign_token_account(
        &self,
        token_id_or_hash: &str,
        account_id: Option<&str>,
    ) -> Result<bool, BrokerError> {
        let Some(record) = self.get_token(token_id_or_hash)? else {
            return Ok(false);
        };
        if let Some(account_id) = account_id {
            match self.get_account(account_id)? {
                Some(a) if a.status == AccountStatus::Active => {}
                Some(_) => {
                    return Err(BrokerError::Store("account is suspended".into()));
                }
                None => {
                    return Err(BrokerError::Store(format!(
                        "account {account_id:?} does not exist"
                    )));
                }
            }
        }
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "UPDATE tokens SET account_id=?1, updated_at=?2 WHERE id=?3",
                params![account_id, now_unix_secs(), record.id],
            )
            .map_err(store_err)?;
        }
        self.audit("token_account_assign", Some(&record.id), "")?;
        Ok(true)
    }

    // -- Abuse reports + takedown (Wave 5) ----------------------------

    /// File an abuse report (operator intake: CLI/dashboard).
    /// Category must be an allowlisted code; detail is redacted and
    /// truncated; no reporter identity is accepted or stored.
    pub fn create_abuse_report(
        &self,
        target_kind: ReportTargetKind,
        target_ref: &str,
        category: &str,
        detail: &str,
    ) -> Result<AbuseReport, BrokerError> {
        if !valid_reason_code(category) {
            return Err(BrokerError::Store(format!(
                "category must be one of abuse|phishing|spam|fraud|malware|impersonation|other, got {category:?}"
            )));
        }
        let target_ref = validate_report_target(target_kind, target_ref)?;
        let detail: String = redact_audit_detail(detail)
            .chars()
            .filter(|c| !c.is_control() || *c == ' ')
            .take(MAX_REPORT_DETAIL_CHARS)
            .collect();
        let report = AbuseReport {
            id: format!("rep-{}", generate_slug()),
            created_at: now_unix_secs(),
            target_kind,
            target_ref,
            category: category.to_string(),
            detail,
            status: ReportStatus::Open,
            resolved_at: None,
            action: None,
        };
        {
            let conn = self.conn.lock().unwrap();
            let open: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM abuse_reports WHERE status='open'",
                    [],
                    |r| r.get(0),
                )
                .map_err(store_err)?;
            if open >= MAX_OPEN_ABUSE_REPORTS {
                return Err(BrokerError::Store(
                    "too many open abuse reports; resolve some before filing more".into(),
                ));
            }
            conn.execute(
                "INSERT INTO abuse_reports(id, created_at, target_kind, target_ref, \
                 category, detail, status) VALUES(?1,?2,?3,?4,?5,?6,'open')",
                params![
                    report.id,
                    report.created_at,
                    report.target_kind.as_str(),
                    report.target_ref,
                    report.category,
                    report.detail
                ],
            )
            .map_err(store_err)?;
        }
        // Audit carries kind+category only, never the target ref.
        self.audit(
            "abuse_report_open",
            None,
            &format!(
                "target_kind={} category={}",
                report.target_kind.as_str(),
                report.category
            ),
        )?;
        Ok(report)
    }

    pub fn list_abuse_reports(
        &self,
        status: Option<ReportStatus>,
        limit: usize,
    ) -> Result<Vec<AbuseReport>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let (sql, filter) = match status {
            Some(s) => (
                format!(
                    "SELECT {REPORT_COLUMNS} FROM abuse_reports WHERE status=?1 \
                     ORDER BY created_at DESC, id DESC LIMIT ?2"
                ),
                Some(s.as_str()),
            ),
            None => (
                format!(
                    "SELECT {REPORT_COLUMNS} FROM abuse_reports \
                     ORDER BY created_at DESC, id DESC LIMIT ?2"
                ),
                None,
            ),
        };
        let mut stmt = conn.prepare(&sql).map_err(store_err)?;
        let rows = stmt
            .query_map(params![filter, limit as i64], row_to_report)
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        Ok(rows)
    }

    pub fn open_abuse_report_count(&self) -> Result<i64, BrokerError> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM abuse_reports WHERE status='open'",
            [],
            |r| r.get(0),
        )
        .map_err(store_err)
    }

    fn resolve_report(
        &self,
        report_id: &str,
        status: ReportStatus,
        action: &str,
    ) -> Result<bool, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let changed = conn
            .execute(
                "UPDATE abuse_reports SET status=?1, resolved_at=?2, action=?3 \
                 WHERE id=?4 AND status='open'",
                params![status.as_str(), now_unix_secs(), action, report_id],
            )
            .map_err(store_err)?;
        Ok(changed > 0)
    }

    pub fn dismiss_abuse_report(&self, report_id: &str) -> Result<bool, BrokerError> {
        let done = self.resolve_report(report_id, ReportStatus::Dismissed, "dismiss")?;
        if done {
            self.audit("abuse_report_dismiss", None, "")?;
        }
        Ok(done)
    }

    /// Takedown: revoke the token(s) behind a slug/token/domain, or
    /// suspend an account (all its tokens stop authenticating).
    /// Optionally marks a report actioned in the same workflow.
    /// Live sessions are closed by the broker (dashboard/handle at
    /// once, CLI within one serve poll reload). Idempotent: a
    /// target that is already down reports `did_anything() == false`
    /// for the revocation part but still resolves the report.
    pub fn takedown(
        &self,
        target_kind: ReportTargetKind,
        target_ref: &str,
        reason: &str,
        report_id: Option<&str>,
    ) -> Result<TakedownOutcome, BrokerError> {
        if !valid_reason_code(reason) {
            return Err(BrokerError::Store(format!(
                "reason must be an allowlisted code, got {reason:?}"
            )));
        }
        let target_ref = validate_report_target(target_kind, target_ref)?;
        let mut outcome = TakedownOutcome {
            report_id: report_id.map(|s| s.to_string()),
            ..TakedownOutcome::default()
        };
        match target_kind {
            ReportTargetKind::Account => {
                if let Some(account) =
                    self.set_account_status(&target_ref, AccountStatus::Suspended, Some(reason))?
                {
                    outcome.suspended_account_id = Some(account.id);
                }
            }
            ReportTargetKind::Slug | ReportTargetKind::Token | ReportTargetKind::Domain => {
                let token_ids: Vec<String> = {
                    let conn = self.conn.lock().unwrap();
                    let (sql, key) = match target_kind {
                        ReportTargetKind::Slug => (
                            "SELECT id FROM tokens WHERE slug=?1 AND revoked_at IS NULL",
                            target_ref.clone(),
                        ),
                        ReportTargetKind::Token => (
                            "SELECT id FROM tokens WHERE (id=?1 OR token_hash=?1) \
                             AND revoked_at IS NULL",
                            target_ref.clone(),
                        ),
                        _ => (
                            "SELECT token_id FROM custom_domains WHERE domain=?1 \
                             AND revoked_at IS NULL",
                            target_ref.clone(),
                        ),
                    };
                    let mut stmt = conn.prepare(sql).map_err(store_err)?;
                    let ids = stmt
                        .query_map(params![key], |r| r.get::<_, String>(0))
                        .map_err(store_err)?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(store_err)?;
                    ids
                };
                for token_id in token_ids {
                    if self.revoke_token(&token_id)? {
                        outcome.revoked_token_ids.push(token_id);
                    }
                }
            }
        }
        if let Some(report_id) = report_id {
            self.resolve_report(report_id, ReportStatus::Actioned, "takedown")?;
        }
        self.audit(
            "abuse_takedown",
            outcome.revoked_token_ids.first().map(|s| s.as_str()),
            &format!(
                "target_kind={} reason={} revoked={}",
                target_kind.as_str(),
                reason,
                outcome.revoked_token_ids.len()
            ),
        )?;
        Ok(outcome)
    }

    /// Append an audit entry. `detail` is redacted here, always.
    pub fn audit(
        &self,
        event: &str,
        token_id: Option<&str>,
        detail: &str,
    ) -> Result<(), BrokerError> {
        self.audit_as(event, token_id, detail, None)
    }

    /// Append an audit entry attributed to a dashboard user.
    /// `actor` is `(username, role)`; an empty role stores NULL.
    /// Usernames are validated by the caller against
    /// `rbac::valid_username` (or the reserved bootstrap owner), so
    /// the actor column can never carry free-form identity text.
    pub fn audit_as(
        &self,
        event: &str,
        token_id: Option<&str>,
        detail: &str,
        actor: Option<(&str, &str)>,
    ) -> Result<(), BrokerError> {
        let conn = self.conn.lock().unwrap();
        audit_conn_as(&conn, event, token_id, detail, actor)
    }

    /// Newest audit entries first, at most `limit`.
    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditEntry>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, ts, event, token_id, detail, actor, actor_role FROM audit_log \
                 ORDER BY id DESC LIMIT ?1",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(AuditEntry {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    event: r.get(2)?,
                    token_id: r.get(3)?,
                    detail: r.get(4)?,
                    actor: r.get(5)?,
                    actor_role: r.get(6)?,
                })
            })
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        Ok(rows)
    }

    // -- Dashboard users (RBAC, Wave 6 Track B) -------------------------
    //
    // Passwords are stored only as Argon2id PHC hashes (hashed by the
    // caller via `dashboard::hash_admin_password`). Role strings are
    // validated on write and parsed fail-closed on read: a hand-edited
    // row with an unknown role makes the user unusable, never
    // privileged. The bootstrap owner (`rbac::BOOTSTRAP_OWNER`) is not
    // a row here and the name is reserved.

    fn validate_dashboard_user(username: &str, password_hash: &str) -> Result<(), BrokerError> {
        if !crate::rbac::valid_username(username) || username == crate::rbac::BOOTSTRAP_OWNER {
            return Err(BrokerError::Store(format!(
                "username must be 3..=32 chars of [a-z0-9._-] and not {:?}",
                crate::rbac::BOOTSTRAP_OWNER
            )));
        }
        if !password_hash.starts_with("$argon2") {
            return Err(BrokerError::Store(
                "dashboard user password must be an Argon2id PHC hash".into(),
            ));
        }
        Ok(())
    }

    pub fn create_dashboard_user(
        &self,
        username: &str,
        password_hash: &str,
        role: crate::rbac::Role,
        created_by: Option<&str>,
    ) -> Result<DashboardUser, BrokerError> {
        Self::validate_dashboard_user(username, password_hash)?;
        let now = now_unix_secs();
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO dashboard_users(username, password_hash, role, disabled_at, \
                 created_at, updated_at, created_by) VALUES(?1,?2,?3,NULL,?4,?4,?5)",
                params![username, password_hash, role.as_str(), now, created_by],
            )
            .map_err(|e| {
                if e.to_string().contains("UNIQUE constraint failed") {
                    BrokerError::Store(format!("dashboard user {username:?} already exists"))
                } else {
                    store_err(e)
                }
            })?;
        }
        self.audit_as(
            "dashboard_user_create",
            None,
            &format!("role={}", role.as_str()),
            created_by.map(|a| (a, "")),
        )?;
        self.get_dashboard_user(username)?
            .ok_or_else(|| BrokerError::Store("dashboard user vanished after create".into()))
    }

    pub fn get_dashboard_user(&self, username: &str) -> Result<Option<DashboardUser>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT username, password_hash, role, disabled_at, created_at, \
                 updated_at, created_by, session_generation FROM dashboard_users \
                 WHERE username=?1",
                params![username],
                row_to_dashboard_user,
            )
            .optional()
            .map_err(store_err)?;
        // Fail-closed: an unparseable stored role means no user
        // (row_to_dashboard_user blanks the hash in that case).
        Ok(row.filter(|u| !u.password_hash.is_empty()))
    }

    pub fn list_dashboard_users(&self) -> Result<Vec<DashboardUser>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT username, password_hash, role, disabled_at, created_at, \
                 updated_at, created_by, session_generation FROM dashboard_users \
                 ORDER BY username",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], row_to_dashboard_user)
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        Ok(rows)
    }

    pub fn set_dashboard_user_role(
        &self,
        username: &str,
        role: crate::rbac::Role,
        actor: Option<(&str, &str)>,
    ) -> Result<bool, BrokerError> {
        let changed = {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "UPDATE dashboard_users SET role=?1, updated_at=?2, \
                 session_generation=session_generation+1 WHERE username=?3",
                params![role.as_str(), now_unix_secs(), username],
            )
            .map_err(store_err)?
        };
        if changed > 0 {
            self.audit_as(
                "dashboard_user_role",
                None,
                &format!("role={}", role.as_str()),
                actor,
            )?;
        }
        Ok(changed > 0)
    }

    pub fn set_dashboard_user_disabled(
        &self,
        username: &str,
        disabled: bool,
        actor: Option<(&str, &str)>,
    ) -> Result<bool, BrokerError> {
        let now = now_unix_secs();
        let changed = {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "UPDATE dashboard_users SET disabled_at=?1, updated_at=?2, \
                 session_generation=session_generation+1 WHERE username=?3",
                params![disabled.then_some(now), now, username],
            )
            .map_err(store_err)?
        };
        if changed > 0 {
            self.audit_as(
                if disabled {
                    "dashboard_user_disable"
                } else {
                    "dashboard_user_enable"
                },
                None,
                "",
                actor,
            )?;
        }
        Ok(changed > 0)
    }

    pub fn set_dashboard_user_password(
        &self,
        username: &str,
        password_hash: &str,
        actor: Option<(&str, &str)>,
    ) -> Result<bool, BrokerError> {
        Self::validate_dashboard_user(username, password_hash)?;
        let changed = {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "UPDATE dashboard_users SET password_hash=?1, updated_at=?2, \
                 session_generation=session_generation+1 WHERE username=?3",
                params![password_hash, now_unix_secs(), username],
            )
            .map_err(store_err)?
        };
        if changed > 0 {
            self.audit_as("dashboard_user_password", None, "", actor)?;
        }
        Ok(changed > 0)
    }

    // -- Portal customers (lab.5, schema v6) -------------------------
    //
    // Self-service customers, separate from dashboard RBAC users.
    // Registration creates the customer and its hosted account (the
    // tenant boundary) in ONE transaction: a duplicate username
    // creates neither row and returns `Ok(None)`, so the portal can
    // answer duplicates and fresh signups identically
    // (anti-enumeration) without leaking which happened. The account
    // label is `portal:<username>` — the `portal:` prefix can never
    // collide with a dashboard username in `created_by`/audit, and
    // the case-insensitive label index makes the pair atomic.

    fn validate_portal_customer(username: &str, password_hash: &str) -> Result<(), BrokerError> {
        if !crate::rbac::valid_username(username) || username == crate::rbac::BOOTSTRAP_OWNER {
            return Err(BrokerError::Store(format!(
                "portal username must be 3..=32 chars of [a-z0-9._-] and not {:?}",
                crate::rbac::BOOTSTRAP_OWNER
            )));
        }
        if !password_hash.starts_with("$argon2") {
            return Err(BrokerError::Store(
                "portal customer password must be an Argon2id PHC hash".into(),
            ));
        }
        Ok(())
    }

    /// Register a portal customer + its account atomically.
    /// `Ok(None)` = username already taken (nothing was created);
    /// the caller must not reveal that distinction to the client.
    pub fn create_portal_customer(
        &self,
        username: &str,
        password_hash: &str,
        monthly_bytes: Option<u64>,
        max_sessions: Option<u32>,
    ) -> Result<Option<PortalCustomer>, BrokerError> {
        self.create_portal_customer_with_email(
            username,
            password_hash,
            None,
            monthly_bytes,
            max_sessions,
        )
    }

    /// Lab.6: as [`Self::create_portal_customer`], with the
    /// customer's email (already normalized by
    /// [`normalize_portal_email`]; re-validated here so no caller
    /// can store a malformed or un-normalized address). A duplicate
    /// username OR a duplicate email both return `Ok(None)` and
    /// create nothing — the portal answers every duplicate with
    /// the identical page and sends no mail, so registration can
    /// neither enumerate accounts nor mail-bomb a mailbox.
    pub fn create_portal_customer_with_email(
        &self,
        username: &str,
        password_hash: &str,
        email: Option<&str>,
        monthly_bytes: Option<u64>,
        max_sessions: Option<u32>,
    ) -> Result<Option<PortalCustomer>, BrokerError> {
        Self::validate_portal_customer(username, password_hash)?;
        let email =
            match email {
                Some(raw) => Some(normalize_portal_email(raw).ok_or_else(|| {
                    BrokerError::Store("portal customer email is malformed".into())
                })?),
                None => None,
            };
        if max_sessions == Some(0) {
            return Err(BrokerError::Store(
                "portal account max_sessions must be > 0 when set".into(),
            ));
        }
        let now = now_unix_secs();
        let customer = PortalCustomer {
            username: username.to_string(),
            password_hash: password_hash.to_string(),
            account_id: format!("acct-{}", generate_slug()),
            disabled_at: None,
            created_at: now,
            updated_at: now,
            session_generation: 1,
            email: email.clone(),
            email_verified_at: None,
        };
        {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(store_err)?;
            let exists: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM portal_customers WHERE username=?1)",
                    params![username],
                    |r| r.get(0),
                )
                .map_err(store_err)?;
            if exists {
                return Ok(None);
            }
            if let Some(email) = &email {
                let email_taken: bool = tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM portal_customers \
                         WHERE lower(email)=?1)",
                        params![email],
                        |r| r.get(0),
                    )
                    .map_err(store_err)?;
                if email_taken {
                    return Ok(None);
                }
            }
            match tx.execute(
                "INSERT INTO accounts(id, label, status, monthly_bytes, max_sessions, \
                 created_at, updated_at) VALUES(?1,?2,'active',?3,?4,?5,?5)",
                params![
                    customer.account_id,
                    format!("portal:{username}"),
                    monthly_bytes.map(|v| v as i64),
                    max_sessions,
                    now
                ],
            ) {
                Ok(_) => {}
                Err(e) if e.to_string().contains("UNIQUE constraint failed") => {
                    // Label race with an operator-created account of
                    // the same portal: name: read exactly like a
                    // duplicate signup (Ok(None), identical page) —
                    // an error here would enumerate the label
                    // (lab.5 pentest). Transaction rolls back on drop.
                    return Ok(None);
                }
                Err(e) => return Err(store_err(e)),
            }
            match tx.execute(
                "INSERT INTO portal_customers(username, password_hash, account_id, \
                 disabled_at, created_at, updated_at, session_generation, \
                 email, email_verified_at) \
                 VALUES(?1,?2,?3,NULL,?4,?4,1,?5,NULL)",
                params![username, password_hash, customer.account_id, now, email],
            ) {
                Ok(_) => {}
                // Unique-email race: read exactly like a duplicate
                // signup (Ok(None), identical page, no mail).
                Err(e) if e.to_string().contains("UNIQUE constraint failed") => {
                    return Ok(None);
                }
                Err(e) => return Err(store_err(e)),
            }
            tx.commit().map_err(store_err)?;
        }
        // Audit carries no username/account identity (same rule as
        // account_create): the event alone is the operator signal.
        self.audit("portal_register", None, "via=portal")?;
        Ok(Some(customer))
    }

    pub fn get_portal_customer(
        &self,
        username: &str,
    ) -> Result<Option<PortalCustomer>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let customer = conn
            .query_row(
                "SELECT username, password_hash, account_id, disabled_at, \
                 created_at, updated_at, session_generation, email, \
                 email_verified_at \
                 FROM portal_customers WHERE username=?1",
                params![username],
                row_to_portal_customer,
            )
            .optional()
            .map_err(store_err)?;
        Ok(customer)
    }

    /// Look a portal customer up by normalized email (lab.6
    /// password-reset request). The caller must answer identically
    /// whether this returns a customer or not.
    pub fn get_portal_customer_by_email(
        &self,
        email: &str,
    ) -> Result<Option<PortalCustomer>, BrokerError> {
        let Some(email) = normalize_portal_email(email) else {
            return Ok(None);
        };
        let conn = self.conn.lock().unwrap();
        let customer = conn
            .query_row(
                "SELECT username, password_hash, account_id, disabled_at, \
                 created_at, updated_at, session_generation, email, \
                 email_verified_at \
                 FROM portal_customers WHERE lower(email)=?1",
                params![email],
                row_to_portal_customer,
            )
            .optional()
            .map_err(store_err)?;
        Ok(customer)
    }

    /// Disable/enable a portal customer. Bumps the session
    /// generation either way, so live portal sessions die on their
    /// next request. Operator action (CLI/dashboard future); the
    /// portal itself never calls this.
    pub fn set_portal_customer_disabled(
        &self,
        username: &str,
        disabled: bool,
    ) -> Result<bool, BrokerError> {
        let changed = {
            let conn = self.conn.lock().unwrap();
            if disabled {
                // A disabled customer must not be able to verify or
                // reset their way back in with a mailed link.
                let _ = conn.execute(
                    "DELETE FROM portal_email_tokens WHERE username=?1",
                    params![username],
                );
            }
            conn.execute(
                "UPDATE portal_customers SET disabled_at=?1, updated_at=?2, \
                 session_generation=session_generation+1 WHERE username=?3",
                params![
                    if disabled {
                        Some(now_unix_secs())
                    } else {
                        None
                    },
                    now_unix_secs(),
                    username
                ],
            )
            .map_err(store_err)?
        };
        if changed > 0 {
            self.audit(
                if disabled {
                    "portal_customer_disable"
                } else {
                    "portal_customer_enable"
                },
                None,
                "via=store",
            )?;
        }
        Ok(changed > 0)
    }

    // -- Portal email tokens (lab.6, schema v8) ----------------------
    //
    // Single-use, short-lived, hash-only. The raw token (256-bit,
    // minted by the portal) exists only in the mock mail body and
    // the customer's browser; the store keeps its SHA-256. Issuing
    // supersedes every earlier unused token of the same kind, so
    // only the newest mailed link works. Consuming is one guarded
    // transaction: replay, expiry, wrong kind, disabled customer
    // and (for reset) unverified mailbox all read as the same
    // `false`, and a successful reset bumps the session generation
    // so every live portal session dies on its next request.

    fn validate_email_token_hash(token_hash: &str) -> Result<(), BrokerError> {
        let ok = token_hash.len() == 64
            && token_hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !ok {
            return Err(BrokerError::Store(
                "portal email token must be stored as 64-char lowercase SHA-256 hex".into(),
            ));
        }
        Ok(())
    }

    /// Issue one verify/reset token for a customer. Returns
    /// `false` (issuing nothing) when the customer is unknown,
    /// disabled, has no email, or — for reset — has not verified
    /// the mailbox yet. The caller must not reveal which.
    pub fn issue_portal_email_token(
        &self,
        username: &str,
        kind: PortalEmailTokenKind,
        token_hash: &str,
        ttl_secs: i64,
        now: i64,
    ) -> Result<bool, BrokerError> {
        Self::validate_email_token_hash(token_hash)?;
        if ttl_secs <= 0 {
            return Err(BrokerError::Store(
                "portal email token ttl must be > 0".into(),
            ));
        }
        let issued = {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(store_err)?;
            let eligible: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM portal_customers \
                     WHERE username=?1 AND disabled_at IS NULL \
                       AND email IS NOT NULL \
                       AND (?2='verify' OR email_verified_at IS NOT NULL))",
                    params![username, kind.as_str()],
                    |r| r.get(0),
                )
                .map_err(store_err)?;
            if !eligible {
                return Ok(false);
            }
            // Supersede earlier links of this kind and prune spent
            // rows so the table stays bounded per customer.
            tx.execute(
                "DELETE FROM portal_email_tokens \
                 WHERE username=?1 AND (kind=?2 OR used_at IS NOT NULL \
                                        OR expires_at<=?3)",
                params![username, kind.as_str(), now],
            )
            .map_err(store_err)?;
            tx.execute(
                "INSERT INTO portal_email_tokens(token_hash, username, kind, \
                 created_at, expires_at, used_at) VALUES(?1,?2,?3,?4,?5,NULL)",
                params![token_hash, username, kind.as_str(), now, now + ttl_secs],
            )
            .map_err(store_err)?;
            tx.commit().map_err(store_err)?;
            true
        };
        if issued {
            // Event only: no username, email or token material.
            self.audit(
                match kind {
                    PortalEmailTokenKind::Verify => "portal_email_verify_issued",
                    PortalEmailTokenKind::Reset => "portal_password_reset_issued",
                },
                None,
                "via=portal",
            )?;
        }
        Ok(issued)
    }

    /// Consume a verify token: marks the mailbox verified exactly
    /// once. Every failure shape returns the same `false`.
    pub fn consume_portal_email_verify(
        &self,
        token_hash: &str,
        now: i64,
    ) -> Result<bool, BrokerError> {
        Self::validate_email_token_hash(token_hash)?;
        let consumed = {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(store_err)?;
            let username: Option<String> = tx
                .query_row(
                    "SELECT t.username FROM portal_email_tokens t \
                     JOIN portal_customers c ON c.username=t.username \
                     WHERE t.token_hash=?1 AND t.kind='verify' \
                       AND t.used_at IS NULL AND t.expires_at>?2 \
                       AND c.disabled_at IS NULL AND c.email IS NOT NULL",
                    params![token_hash, now],
                    |r| r.get(0),
                )
                .optional()
                .map_err(store_err)?;
            let Some(username) = username else {
                return Ok(false);
            };
            let marked = tx
                .execute(
                    "UPDATE portal_email_tokens SET used_at=?1 \
                     WHERE token_hash=?2 AND used_at IS NULL",
                    params![now, token_hash],
                )
                .map_err(store_err)?;
            if marked != 1 {
                return Ok(false);
            }
            tx.execute(
                "UPDATE portal_customers SET email_verified_at=?1, updated_at=?1 \
                 WHERE username=?2",
                params![now, username],
            )
            .map_err(store_err)?;
            tx.execute(
                "DELETE FROM portal_email_tokens \
                 WHERE username=?1 AND kind='verify' AND used_at IS NULL",
                params![username],
            )
            .map_err(store_err)?;
            tx.commit().map_err(store_err)?;
            true
        };
        if consumed {
            self.audit("portal_email_verified", None, "via=portal")?;
        }
        Ok(consumed)
    }

    /// Consume a reset token and set the new password hash in the
    /// same transaction: the token burns exactly once, every other
    /// outstanding email token for the customer dies with it, and
    /// the session generation bump revokes all live portal
    /// sessions. Every failure shape returns the same `false` and
    /// changes nothing.
    pub fn consume_portal_password_reset(
        &self,
        token_hash: &str,
        new_password_hash: &str,
        now: i64,
    ) -> Result<bool, BrokerError> {
        Self::validate_email_token_hash(token_hash)?;
        if !new_password_hash.starts_with("$argon2") {
            return Err(BrokerError::Store(
                "portal customer password must be an Argon2id PHC hash".into(),
            ));
        }
        let consumed = {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(store_err)?;
            let username: Option<String> = tx
                .query_row(
                    "SELECT t.username FROM portal_email_tokens t \
                     JOIN portal_customers c ON c.username=t.username \
                     WHERE t.token_hash=?1 AND t.kind='reset' \
                       AND t.used_at IS NULL AND t.expires_at>?2 \
                       AND c.disabled_at IS NULL \
                       AND c.email_verified_at IS NOT NULL",
                    params![token_hash, now],
                    |r| r.get(0),
                )
                .optional()
                .map_err(store_err)?;
            let Some(username) = username else {
                return Ok(false);
            };
            let marked = tx
                .execute(
                    "UPDATE portal_email_tokens SET used_at=?1 \
                     WHERE token_hash=?2 AND used_at IS NULL",
                    params![now, token_hash],
                )
                .map_err(store_err)?;
            if marked != 1 {
                return Ok(false);
            }
            tx.execute(
                "UPDATE portal_customers SET password_hash=?1, updated_at=?2, \
                 session_generation=session_generation+1 WHERE username=?3",
                params![new_password_hash, now, username],
            )
            .map_err(store_err)?;
            tx.execute(
                "DELETE FROM portal_email_tokens \
                 WHERE username=?1 AND used_at IS NULL",
                params![username],
            )
            .map_err(store_err)?;
            tx.commit().map_err(store_err)?;
            true
        };
        if consumed {
            self.audit("portal_password_reset", None, "via=portal")?;
        }
        Ok(consumed)
    }

    /// Set/change a customer's email (logged-in action). Resets
    /// verification and kills every outstanding email token, so a
    /// link mailed to the old address can never verify or reset
    /// against the new one. `false` = unknown customer or the
    /// address belongs to another customer; the caller shows one
    /// generic message for both.
    pub fn set_portal_customer_email(
        &self,
        username: &str,
        email: &str,
    ) -> Result<bool, BrokerError> {
        let email = normalize_portal_email(email)
            .ok_or_else(|| BrokerError::Store("portal customer email is malformed".into()))?;
        let changed = {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(store_err)?;
            let taken: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM portal_customers \
                     WHERE lower(email)=?1 AND username<>?2)",
                    params![email, username],
                    |r| r.get(0),
                )
                .map_err(store_err)?;
            if taken {
                return Ok(false);
            }
            let updated = tx
                .execute(
                    "UPDATE portal_customers SET email=?1, \
                     email_verified_at=NULL, updated_at=?2 WHERE username=?3",
                    params![email, now_unix_secs(), username],
                )
                .map_err(store_err)?;
            if updated != 1 {
                return Ok(false);
            }
            tx.execute(
                "DELETE FROM portal_email_tokens WHERE username=?1",
                params![username],
            )
            .map_err(store_err)?;
            tx.commit().map_err(store_err)?;
            true
        };
        if changed {
            self.audit("portal_email_changed", None, "via=portal")?;
        }
        Ok(changed)
    }

    /// Tokens of exactly one account (the portal tenant scope).
    /// Revoked rows only when `include_revoked` (portal history).
    pub fn list_tokens_for_account(
        &self,
        account_id: &str,
        include_revoked: bool,
    ) -> Result<Vec<TokenRecord>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let sql = if include_revoked {
            format!(
                "SELECT {COLUMNS} FROM tokens t LEFT JOIN accounts a ON a.id = t.account_id \
                 WHERE t.account_id = ?1 ORDER BY t.created_at, t.id"
            )
        } else {
            format!(
                "SELECT {COLUMNS} FROM tokens t LEFT JOIN accounts a ON a.id = t.account_id \
                 WHERE t.account_id = ?1 AND t.revoked_at IS NULL \
                 ORDER BY t.created_at, t.id"
            )
        };
        let mut stmt = conn.prepare(&sql).map_err(store_err)?;
        let rows = stmt
            .query_map(params![account_id], row_to_record)
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        Ok(rows)
    }

    /// Active-token count of one account (portal creation cap).
    pub fn count_active_tokens_for_account(&self, account_id: &str) -> Result<i64, BrokerError> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM tokens WHERE account_id=?1 AND revoked_at IS NULL",
            params![account_id],
            |r| r.get(0),
        )
        .map_err(store_err)
    }

    /// Custom domains whose owning token belongs to one account.
    pub fn list_domains_for_account(
        &self,
        account_id: &str,
        include_revoked: bool,
    ) -> Result<Vec<CustomDomain>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        // DOMAIN_COLUMNS is unqualified; qualify via a subquery join
        // shape that keeps column order for row_to_domain.
        let sql = if include_revoked {
            format!(
                "SELECT {DOMAIN_COLUMNS} FROM custom_domains \
                 WHERE token_id IN (SELECT id FROM tokens WHERE account_id=?1) \
                 ORDER BY created_at DESC, domain"
            )
        } else {
            format!(
                "SELECT {DOMAIN_COLUMNS} FROM custom_domains \
                 WHERE token_id IN (SELECT id FROM tokens WHERE account_id=?1) \
                 AND revoked_at IS NULL ORDER BY created_at DESC, domain"
            )
        };
        let mut stmt = conn.prepare(&sql).map_err(store_err)?;
        let rows = stmt
            .query_map(params![account_id], row_to_domain)
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        Ok(rows)
    }

    /// Delete audit entries strictly older than `retention_days`
    /// relative to `now_unix`; returns how many rows were removed.
    /// Only `audit_log` is touched — tokens, usage and slug freezes
    /// are never pruned here. Retention outside
    /// `1..=MAX_AUDIT_RETENTION_DAYS` is refused and deletes nothing,
    /// so a misconfigured zero can never wipe the audit trail.
    pub fn prune_audit(&self, retention_days: i64, now_unix: i64) -> Result<usize, BrokerError> {
        if !(1..=MAX_AUDIT_RETENTION_DAYS).contains(&retention_days) {
            return Err(BrokerError::Store(format!(
                "audit retention must be within 1..={MAX_AUDIT_RETENTION_DAYS} days, got {retention_days}"
            )));
        }
        let cutoff = now_unix.saturating_sub(retention_days.saturating_mul(86_400));
        // Batched (lab.28): release the connection mutex between
        // batches so admission/cleanup/audit writers queued on it
        // get a turn during a huge backlog prune. The cutoff is
        // fixed and audit inserts carry current timestamps, so
        // the loop terminates; a mid-prune error leaves earlier
        // batches deleted (retention-expired rows only) and is
        // reported, never claimed as a complete prune.
        let mut removed = 0usize;
        loop {
            let batch = {
                let conn = self.conn.lock().unwrap();
                conn.execute(
                    "DELETE FROM audit_log WHERE id IN \
                     (SELECT id FROM audit_log WHERE ts < ?1 \
                      ORDER BY ts, id LIMIT ?2)",
                    params![cutoff, AUDIT_PRUNE_BATCH],
                )
                .map_err(store_err)?
            };
            removed += batch;
            if (batch as i64) < AUDIT_PRUNE_BATCH {
                return Ok(removed);
            }
        }
    }

    /// Import records from a legacy JSON token store file. All-or-nothing
    /// for invalid records (nothing is imported, error names the record);
    /// records whose id/hash/active-slug already exist are skipped and
    /// counted, so re-running an import is idempotent.
    pub fn import_legacy_json(&self, path: &Path) -> Result<ImportReport, BrokerError> {
        let records = crate::load_token_store(path)?;
        self.import_records(&records)
    }

    pub fn import_records(&self, records: &[TokenRecord]) -> Result<ImportReport, BrokerError> {
        for record in records {
            validate_token_record_with_allowlist(record, &self.allowed_slugs())?;
        }
        let mut report = ImportReport::default();
        {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction().map_err(store_err)?;
            for record in records {
                let duplicate: bool = tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM tokens WHERE id=?1 OR token_hash=?2 \
                         OR (?3 IS NOT NULL AND slug=?3 AND revoked_at IS NULL))",
                        params![record.id, record.token_hash, record.slug],
                        |r| r.get(0),
                    )
                    .map_err(store_err)?;
                if duplicate {
                    report.skipped_duplicates += 1;
                    continue;
                }
                insert_record_conn(&tx, record, None)?;
                report.imported += 1;
            }
            tx.commit().map_err(store_err)?;
        }
        self.audit(
            "store_import_legacy",
            None,
            &format!(
                "imported={} skipped_duplicates={}",
                report.imported, report.skipped_duplicates
            ),
        )?;
        Ok(report)
    }

    /// Write a consistent backup copy to `path` (must not exist), mode 600.
    pub fn backup_to(&self, path: &Path) -> Result<(), BrokerError> {
        if path.exists() {
            return Err(BrokerError::Store(format!(
                "backup target {} already exists; refusing to overwrite",
                path.display()
            )));
        }
        let conn = self.conn.lock().unwrap();
        conn.execute("VACUUM INTO ?1", params![path.to_string_lossy()])
            .map_err(store_err)?;
        chmod_600(path);
        Ok(())
    }

    /// Persisted slug freezes (same semantics as the legacy freeze file).
    pub fn list_frozen_slugs(&self) -> Result<Vec<FrozenSlug>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT slug, token_hash, frozen_until_unix FROM slug_freezes ORDER BY slug")
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(FrozenSlug {
                    slug: r.get(0)?,
                    token_hash: r.get(1)?,
                    frozen_until_unix: r.get(2)?,
                })
            })
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        Ok(rows)
    }

    /// Merge freeze entries into the shared table (Wave 6 HA: two
    /// brokers persist freezes into the same store, so a whole-table
    /// replace by one broker would erase freezes the other just
    /// wrote — a split-brain hole in SEC-10). Merge is upsert-keep-
    /// latest-expiry per slug plus pruning of expired rows; a freeze
    /// is never shortened or deleted early by a peer's snapshot.
    /// Trade-off: a freeze consumed by a same-token reclaim stays in
    /// the table until expiry, which only ever *extends* protection
    /// against a different token claiming the slug.
    pub fn merge_frozen_slugs(&self, entries: &[FrozenSlug]) -> Result<(), BrokerError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(store_err)?;
        tx.execute(
            "DELETE FROM slug_freezes WHERE frozen_until_unix <= ?1",
            params![now_unix_secs()],
        )
        .map_err(store_err)?;
        for entry in entries {
            tx.execute(
                "INSERT INTO slug_freezes(slug, token_hash, frozen_until_unix) VALUES(?1,?2,?3) \
                 ON CONFLICT(slug) DO UPDATE SET \
                     token_hash = CASE WHEN excluded.frozen_until_unix >= slug_freezes.frozen_until_unix \
                                       THEN excluded.token_hash ELSE slug_freezes.token_hash END, \
                     frozen_until_unix = MAX(slug_freezes.frozen_until_unix, excluded.frozen_until_unix)",
                params![entry.slug, entry.token_hash, entry.frozen_until_unix],
            )
            .map_err(store_err)?;
        }
        tx.commit().map_err(store_err)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Custom domains (Wave 4 Track B)
// ---------------------------------------------------------------------------

/// Outcome counts of one automatic re-verification sweep. Counts
/// only — no domain, token or challenge identity — so the report is
/// safe to log and audit verbatim.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ReverifyReport {
    /// Domains claimed and checked this sweep.
    pub checked: usize,
    /// Proof still valid (grace/freeze cleared if present).
    pub ok: usize,
    /// Recovered from grace/freeze this sweep.
    pub recovered: usize,
    /// Proof lost, grace period started (routing still open).
    pub grace_started: usize,
    /// Routing frozen this sweep (grace expired or bogus).
    pub frozen: usize,
    /// Bogus DNSSEC answers (fail-closed, frozen immediately).
    pub bogus: usize,
    /// Transient resolver failures (timeout/server): proof state
    /// unknown, retry scheduled with backoff, no grace started.
    pub transient: usize,
    /// Results discarded because the domain changed mid-check
    /// (revoke / re-register / manual verify / lease takeover).
    pub skipped_race: usize,
}

impl ReverifyReport {
    /// Anything an operator should be alerted about.
    pub fn alerts(&self) -> usize {
        self.grace_started + self.frozen + self.bogus
    }
}

const DOMAIN_COLUMNS: &str = "domain, token_id, status, method, challenge, verified_at, \
    last_checked_at, last_error, cert_status, cert_challenge_type, cert_not_after, \
    created_at, updated_at, revoked_at, dnssec_status, next_reverify_at, \
    reverify_failures, grace_until, routing_frozen_at";

fn row_to_domain(row: &rusqlite::Row<'_>) -> rusqlite::Result<CustomDomain> {
    let status_raw: String = row.get(2)?;
    let method_raw: String = row.get(3)?;
    let cert_raw: String = row.get(8)?;
    let cert_type_raw: Option<String> = row.get(9)?;
    let dnssec_raw: String = row.get(14)?;
    Ok(CustomDomain {
        domain: row.get(0)?,
        token_id: row.get(1)?,
        // Unknown stored values fail closed: never verified, never
        // routed, until an operator re-registers the domain.
        status: DomainStatus::parse(&status_raw).unwrap_or(DomainStatus::Failed),
        method: VerificationMethod::parse(&method_raw).unwrap_or(VerificationMethod::Txt),
        challenge: row.get(4)?,
        verified_at: row.get(5)?,
        last_checked_at: row.get(6)?,
        last_error: row.get(7)?,
        cert_status: CertStatus::parse(&cert_raw).unwrap_or(CertStatus::Failed),
        cert_challenge_type: cert_type_raw.as_deref().and_then(AcmeChallengeType::parse),
        cert_not_after: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
        revoked_at: row.get(13)?,
        // Unknown stored values fail closed to Unknown, never to
        // Authenticated.
        dnssec_status: DnssecStatus::parse(&dnssec_raw).unwrap_or(DnssecStatus::Unknown),
        next_reverify_at: row.get(15)?,
        reverify_failures: row.get(16)?,
        grace_until: row.get(17)?,
        routing_frozen_at: row.get(18)?,
    })
}

fn audit_conn(
    conn: &Connection,
    event: &str,
    token_id: Option<&str>,
    detail: &str,
) -> Result<(), BrokerError> {
    audit_conn_as(conn, event, token_id, detail, None)
}

fn audit_conn_as(
    conn: &Connection,
    event: &str,
    token_id: Option<&str>,
    detail: &str,
    actor: Option<(&str, &str)>,
) -> Result<(), BrokerError> {
    let (actor_name, actor_role) = match actor {
        Some((name, role)) => (Some(name), if role.is_empty() { None } else { Some(role) }),
        None => (None, None),
    };
    conn.execute(
        "INSERT INTO audit_log(ts, event, token_id, detail, actor, actor_role) \
         VALUES(?1,?2,?3,?4,?5,?6)",
        params![
            now_unix_secs(),
            event,
            token_id,
            redact_audit_detail(detail),
            actor_name,
            actor_role
        ],
    )
    .map_err(store_err)?;
    Ok(())
}

impl TokenStore {
    /// Register a custom domain for a token, pending ownership proof.
    ///
    /// Anti-takeover, all inside one `BEGIN IMMEDIATE` transaction so
    /// concurrent registrations (CLI vs dashboard vs another broker
    /// process on the same DB) serialise and exactly one wins:
    /// - a verified (or recently pending/failed) domain owned by a
    ///   different token is refused;
    /// - a pending/failed claim older than
    ///   [`PENDING_CLAIM_TTL_SECS`] may be claimed by another token
    ///   (anti-squatting), with a fresh challenge;
    /// - a revoked domain is frozen against other tokens for
    ///   [`DOMAIN_REVOKE_FREEZE_SECS`]; the same token may
    ///   re-register immediately but must re-verify from scratch;
    /// - the token must exist, be active (not revoked/expired) and
    ///   hold the HTTP scope — custom domains route HTTP only.
    pub fn register_domain(
        &self,
        token_id: &str,
        domain_raw: &str,
        method: VerificationMethod,
        base_domain: &str,
    ) -> Result<CustomDomain, BrokerError> {
        let domain = validate_custom_domain(domain_raw, base_domain)?;
        let now = now_unix_secs();
        let challenge = generate_challenge();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_err)?;
        // Token must be active with HTTP scope.
        let token: Option<(String, Option<i64>, Option<i64>)> = tx
            .query_row(
                "SELECT scopes, expires_at, revoked_at FROM tokens WHERE id = ?1",
                params![token_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(store_err)?;
        let Some((scopes, expires_at, revoked_at)) = token else {
            return Err(BrokerError::Store(format!(
                "custom domain: token {token_id} does not exist"
            )));
        };
        if revoked_at.is_some() || matches!(expires_at, Some(exp) if now >= exp) {
            return Err(BrokerError::Store(
                "custom domain: token is revoked or expired".into(),
            ));
        }
        if !scopes.split(',').any(|s| s == "http") {
            return Err(BrokerError::Store(
                "custom domain: token scope must include http".into(),
            ));
        }
        let existing: Option<CustomDomain> = tx
            .query_row(
                &format!("SELECT {DOMAIN_COLUMNS} FROM custom_domains WHERE domain = ?1"),
                params![domain],
                row_to_domain,
            )
            .optional()
            .map_err(store_err)?;
        let reclaim = match &existing {
            None => false,
            Some(row) if row.token_id == token_id && !row.is_revoked() => {
                return Err(BrokerError::Store(format!(
                    "custom domain: {domain} is already registered to this token \
                     (status {}); verify it or revoke it first",
                    row.status.as_str()
                )));
            }
            Some(row) if row.is_revoked() => {
                let frozen_until = row.revoked_at.unwrap_or(now) + DOMAIN_REVOKE_FREEZE_SECS;
                if row.token_id != token_id && now < frozen_until {
                    return Err(BrokerError::Store(format!(
                        "custom domain: {domain} was recently revoked and is frozen \
                         against other tokens until unix {frozen_until}"
                    )));
                }
                true
            }
            Some(row) => {
                // Owned by a different token, not revoked.
                let stale_pending = row.status != DomainStatus::Verified
                    && now - row.updated_at >= PENDING_CLAIM_TTL_SECS;
                if !stale_pending {
                    return Err(BrokerError::Store(format!(
                        "custom domain: {domain} is already registered to another token"
                    )));
                }
                true
            }
        };
        // Per-token cap (a reclaim of the token's own revoked row or
        // a stale claim counts as a new active domain).
        let active: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM custom_domains \
                 WHERE token_id = ?1 AND revoked_at IS NULL",
                params![token_id],
                |r| r.get(0),
            )
            .map_err(store_err)?;
        if active as usize >= MAX_DOMAINS_PER_TOKEN {
            return Err(BrokerError::Store(format!(
                "custom domain: token already holds {MAX_DOMAINS_PER_TOKEN} domains (cap)"
            )));
        }
        if reclaim {
            tx.execute(
                "UPDATE custom_domains SET token_id=?1, status='pending', method=?2, \
                 challenge=?3, verified_at=NULL, last_checked_at=NULL, last_error=NULL, \
                 dnssec_status='unknown', next_reverify_at=NULL, reverify_failures=0, \
                 grace_until=NULL, routing_frozen_at=NULL, \
                 reverify_lease_until=NULL, reverify_lease_owner=NULL, \
                 cert_status='none', cert_challenge_type=NULL, cert_not_after=NULL, \
                 acme_token=NULL, acme_key_authorization=NULL, acme_txt_value=NULL, \
                 acme_expires_at=NULL, created_at=?4, updated_at=?4, revoked_at=NULL \
                 WHERE domain=?5",
                params![token_id, method.as_str(), challenge, now, domain],
            )
            .map_err(store_err)?;
        } else {
            tx.execute(
                "INSERT INTO custom_domains(domain, token_id, status, method, challenge, \
                 cert_status, created_at, updated_at) \
                 VALUES(?1,?2,'pending',?3,?4,'none',?5,?5)",
                params![domain, token_id, method.as_str(), challenge, now],
            )
            .map_err(store_err)?;
        }
        // Audit detail carries method/status only — the domain and
        // challenge are customer identity and stay out (redact would
        // strip them anyway; not writing them is the first line).
        audit_conn(
            &tx,
            "domain_register",
            Some(token_id),
            &format!("method={} status=pending", method.as_str()),
        )?;
        let row = tx
            .query_row(
                &format!("SELECT {DOMAIN_COLUMNS} FROM custom_domains WHERE domain = ?1"),
                params![domain],
                row_to_domain,
            )
            .map_err(store_err)?;
        tx.commit().map_err(store_err)?;
        Ok(row)
    }

    pub fn get_domain(&self, domain: &str) -> Result<Option<CustomDomain>, BrokerError> {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                &format!("SELECT {DOMAIN_COLUMNS} FROM custom_domains WHERE domain = ?1"),
                params![domain],
                row_to_domain,
            )
            .optional()
            .map_err(store_err)?;
        Ok(row)
    }

    /// Domains newest first; `token_id` scopes the list to one token
    /// (customer self-service view), `None` is the operator view.
    /// Revoked rows are included only when asked.
    pub fn list_domains(
        &self,
        token_id: Option<&str>,
        include_revoked: bool,
    ) -> Result<Vec<CustomDomain>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let mut sql = format!("SELECT {DOMAIN_COLUMNS} FROM custom_domains WHERE 1=1");
        if token_id.is_some() {
            sql.push_str(" AND token_id = ?1");
        }
        if !include_revoked {
            sql.push_str(" AND revoked_at IS NULL");
        }
        sql.push_str(" ORDER BY created_at DESC, domain");
        let mut stmt = conn.prepare(&sql).map_err(store_err)?;
        let rows = match token_id {
            Some(id) => stmt
                .query_map(params![id], row_to_domain)
                .map_err(store_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(store_err)?,
            None => stmt
                .query_map([], row_to_domain)
                .map_err(store_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(store_err)?,
        };
        Ok(rows)
    }

    /// Verified, non-revoked, non-frozen `(domain, token_id)` pairs
    /// for the broker routing cache. A domain frozen by
    /// re-verification (grace expired / bogus) keeps its claim but
    /// routes nothing until a fresh proof succeeds.
    pub fn list_verified_domains(&self) -> Result<Vec<(String, String)>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT domain, token_id FROM custom_domains \
                 WHERE status='verified' AND revoked_at IS NULL \
                 AND routing_frozen_at IS NULL ORDER BY domain",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        Ok(rows)
    }

    /// In-flight HTTP-01 mock challenges `(token, domain,
    /// key_authorization, expires_at)` for the broker challenge
    /// responder cache.
    pub fn list_http01_challenges(
        &self,
    ) -> Result<Vec<(String, String, String, i64)>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT acme_token, domain, acme_key_authorization, acme_expires_at \
                 FROM custom_domains WHERE cert_status='challenge_pending' \
                 AND cert_challenge_type='http-01' AND revoked_at IS NULL \
                 AND acme_token IS NOT NULL",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        Ok(rows)
    }

    /// Run the ownership check for a domain owned by `token_id`
    /// (manual verify / operator re-check). The DNS lookup happens
    /// without the DB lock held; the result is applied with a guard
    /// on `(domain, token_id, challenge)` so a concurrent
    /// revoke/re-register cannot be overwritten by a stale check,
    /// and any re-verification lease is cleared so a stale worker
    /// cannot overwrite the manual result either. Manual re-check
    /// is authoritative and immediate: proof gone demotes to
    /// `failed` at once (the grace period belongs to the automatic
    /// schedule, not to an operator pressing re-check). Success
    /// clears grace/freeze/failures and schedules the next
    /// automatic re-verification. A bogus answer fails closed.
    pub fn verify_domain(
        &self,
        token_id: &str,
        domain_raw: &str,
        base_domain: &str,
        resolver: &dyn DnsResolver,
    ) -> Result<CustomDomain, BrokerError> {
        let domain = validate_custom_domain(domain_raw, base_domain)?;
        let row = self
            .get_domain(&domain)?
            .ok_or_else(|| BrokerError::Store(format!("custom domain: {domain} not found")))?;
        if row.token_id != token_id {
            return Err(BrokerError::Store(
                "custom domain: domain belongs to a different token".into(),
            ));
        }
        if row.is_revoked() {
            return Err(BrokerError::Store(
                "custom domain: domain is revoked; register it again to re-verify".into(),
            ));
        }
        let outcome = check_ownership(resolver, &row, base_domain);
        let now = now_unix_secs();
        let (status, verified_at, last_error, dnssec, next_reverify) = match &outcome {
            Ok(dnssec) => (
                DomainStatus::Verified,
                Some(now),
                None,
                Some(*dnssec),
                Some(now + reverify_delay_secs(&domain, 0)),
            ),
            Err(failure) => (
                DomainStatus::Failed,
                None,
                Some(failure.code.to_string()),
                failure.dnssec,
                None,
            ),
        };
        let changed = {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "UPDATE custom_domains SET status=?1, verified_at=?2, \
                 last_checked_at=?3, last_error=?4, updated_at=?3, \
                 dnssec_status=COALESCE(?8, dnssec_status), \
                 next_reverify_at=?9, reverify_failures=0, \
                 grace_until=NULL, routing_frozen_at=NULL, \
                 reverify_lease_until=NULL, reverify_lease_owner=NULL \
                 WHERE domain=?5 AND token_id=?6 AND challenge=?7 AND revoked_at IS NULL",
                params![
                    status.as_str(),
                    verified_at,
                    now,
                    last_error,
                    domain,
                    token_id,
                    row.challenge,
                    dnssec.map(|d| d.as_str()),
                    next_reverify
                ],
            )
            .map_err(store_err)?
        };
        if changed == 0 {
            return Err(BrokerError::Store(
                "custom domain: domain changed during verification; check its current state".into(),
            ));
        }
        self.audit(
            if outcome.is_ok() {
                "domain_verify_ok"
            } else {
                "domain_verify_fail"
            },
            Some(token_id),
            &format!(
                "method={} status={} dnssec={} code={}",
                row.method.as_str(),
                status.as_str(),
                dnssec.map(|d| d.as_str()).unwrap_or("unknown"),
                last_error.as_deref().unwrap_or("none")
            ),
        )?;
        self.get_domain(&domain)?
            .ok_or_else(|| BrokerError::Store("custom domain: vanished after verification".into()))
    }

    /// Automatic re-verification sweep at wall-clock now. See
    /// [`Self::reverify_due_domains_at`].
    pub fn reverify_due_domains(
        &self,
        base_domain: &str,
        resolver: &dyn DnsResolver,
        worker_id: &str,
    ) -> Result<ReverifyReport, BrokerError> {
        self.reverify_due_domains_at(
            now_unix_secs(),
            base_domain,
            resolver,
            worker_id,
            REVERIFY_BATCH,
        )
    }

    /// Claim and re-check every verified domain whose schedule is
    /// due at `now` (explicit clock for tests and operator runs).
    ///
    /// Race/takeover rules:
    /// - Claiming is one `BEGIN IMMEDIATE` transaction stamping a
    ///   lease (`worker_id` + expiry) on due rows; a second worker
    ///   (peer broker, CLI) sees the live lease and skips the
    ///   domain. A crashed worker's lease expires after
    ///   [`REVERIFY_LEASE_SECS`] and the domain is retried.
    /// - The DNS check runs with no DB lock held. Applying the
    ///   result is guarded on `(domain, token_id, challenge,
    ///   lease owner, status='verified', not revoked)`: a revoke,
    ///   re-register (new challenge), manual verify (clears the
    ///   lease) or lease takeover during the check makes the stale
    ///   result a no-op counted in `skipped_race` — it can never
    ///   resurrect routing for a previous owner.
    /// - Status stays `verified` through grace and freeze, so the
    ///   anti-takeover rule (another token can never register a
    ///   verified domain) holds even while frozen.
    ///
    /// Outcomes: success clears grace/freeze/failures and
    /// reschedules one interval out; proof loss (mismatch /
    /// not-found) starts a [`REVERIFY_GRACE_SECS`] grace with
    /// backoff retries, then freezes routing; bogus freezes
    /// immediately (fail-closed); transient resolver failure only
    /// backs off — it neither starts grace nor extends it, but a
    /// grace that expires while the resolver is unreachable still
    /// freezes (proof could not be re-established in time).
    /// Every transition is audited with method/status/dnssec/code
    /// only — never the domain or challenge.
    pub fn reverify_due_domains_at(
        &self,
        now: i64,
        base_domain: &str,
        resolver: &dyn DnsResolver,
        worker_id: &str,
        limit: usize,
    ) -> Result<ReverifyReport, BrokerError> {
        if worker_id.trim().is_empty() {
            return Err(BrokerError::Store(
                "custom domain: re-verification worker id must not be empty".into(),
            ));
        }
        let limit = limit.clamp(1, 256);
        // Claim due rows under a lease, atomically.
        let claimed: Vec<CustomDomain> = {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(store_err)?;
            let due: Vec<CustomDomain> = {
                let mut stmt = tx
                    .prepare(&format!(
                        "SELECT {DOMAIN_COLUMNS} FROM custom_domains \
                         WHERE status='verified' AND revoked_at IS NULL \
                         AND next_reverify_at IS NOT NULL AND next_reverify_at <= ?1 \
                         AND (reverify_lease_until IS NULL OR reverify_lease_until <= ?1) \
                         ORDER BY next_reverify_at, domain LIMIT ?2"
                    ))
                    .map_err(store_err)?;
                let rows = stmt
                    .query_map(params![now, limit as i64], row_to_domain)
                    .map_err(store_err)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(store_err)?;
                rows
            };
            let mut claimed = Vec::new();
            for row in due {
                let changed = tx
                    .execute(
                        "UPDATE custom_domains \
                         SET reverify_lease_owner=?1, reverify_lease_until=?2 \
                         WHERE domain=?3 AND status='verified' AND revoked_at IS NULL \
                         AND (reverify_lease_until IS NULL OR reverify_lease_until <= ?4)",
                        params![worker_id, now + REVERIFY_LEASE_SECS, row.domain, now],
                    )
                    .map_err(store_err)?;
                if changed == 1 {
                    claimed.push(row);
                }
            }
            tx.commit().map_err(store_err)?;
            claimed
        };

        let mut report = ReverifyReport::default();
        for row in &claimed {
            report.checked += 1;
            let outcome = check_ownership(resolver, row, base_domain);
            // Compute the transition from the claimed snapshot; the
            // guarded UPDATE below proves the row did not change
            // underneath us before any of it lands.
            let mut events: Vec<(&'static str, String)> = Vec::new();
            let detail = |status: &str, dnssec: Option<DnssecStatus>, code: &str| {
                format!(
                    "method={} status={} dnssec={} code={}",
                    row.method.as_str(),
                    status,
                    dnssec.map(|d| d.as_str()).unwrap_or("unknown"),
                    code
                )
            };
            let (verified_at, last_error, dnssec, failures, grace_until, frozen_at, next) =
                match &outcome {
                    Ok(dnssec) => {
                        let recovered =
                            row.grace_until.is_some() || row.routing_frozen_at.is_some();
                        events.push((
                            "domain_reverify_ok",
                            format!(
                                "{} recovered={}",
                                detail("verified", Some(*dnssec), "none"),
                                recovered
                            ),
                        ));
                        (
                            Some(now),
                            None,
                            Some(*dnssec),
                            0,
                            None,
                            None,
                            now + reverify_delay_secs(&row.domain, 0),
                        )
                    }
                    Err(failure) => {
                        let failures = row.reverify_failures + 1;
                        let next = now + reverify_delay_secs(&row.domain, failures);
                        if failure.is_bogus() {
                            // Fail-closed: freeze now, no grace
                            // routing on a bogus answer.
                            events.push((
                                "domain_reverify_bogus",
                                detail("verified", failure.dnssec, failure.code),
                            ));
                            if row.routing_frozen_at.is_none() {
                                events.push((
                                    "domain_routing_frozen",
                                    detail("frozen", failure.dnssec, failure.code),
                                ));
                            }
                            (
                                row.verified_at,
                                Some(failure.code.to_string()),
                                failure.dnssec,
                                failures,
                                row.grace_until.or(Some(now + REVERIFY_GRACE_SECS)),
                                row.routing_frozen_at.or(Some(now)),
                                next,
                            )
                        } else if failure.is_proof_loss() {
                            let grace_until = row.grace_until.unwrap_or(now + REVERIFY_GRACE_SECS);
                            let expired = row.grace_until.is_some() && now >= grace_until;
                            if row.grace_until.is_none() {
                                events.push((
                                    "domain_reverify_grace",
                                    detail("grace", failure.dnssec, failure.code),
                                ));
                            }
                            let frozen_at = if expired {
                                if row.routing_frozen_at.is_none() {
                                    events.push((
                                        "domain_routing_frozen",
                                        detail("frozen", failure.dnssec, failure.code),
                                    ));
                                }
                                row.routing_frozen_at.or(Some(now))
                            } else {
                                row.routing_frozen_at
                            };
                            (
                                row.verified_at,
                                Some(failure.code.to_string()),
                                failure.dnssec,
                                failures,
                                Some(grace_until),
                                frozen_at,
                                next,
                            )
                        } else {
                            // Transient: proof state unknown. No
                            // grace started or extended; an already
                            // expired grace still freezes.
                            events.push((
                                "domain_reverify_transient",
                                detail("verified", failure.dnssec, failure.code),
                            ));
                            let expired = matches!(row.grace_until, Some(until) if now >= until);
                            let frozen_at = if expired {
                                if row.routing_frozen_at.is_none() {
                                    events.push((
                                        "domain_routing_frozen",
                                        detail("frozen", failure.dnssec, failure.code),
                                    ));
                                }
                                row.routing_frozen_at.or(Some(now))
                            } else {
                                row.routing_frozen_at
                            };
                            (
                                row.verified_at,
                                Some(failure.code.to_string()),
                                failure.dnssec,
                                failures,
                                row.grace_until,
                                frozen_at,
                                next,
                            )
                        }
                    }
                };
            // Apply + audit atomically, guarded against every race.
            let applied = {
                let mut conn = self.conn.lock().unwrap();
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(store_err)?;
                let changed = tx
                    .execute(
                        "UPDATE custom_domains SET verified_at=?1, \
                         last_checked_at=?2, last_error=?3, updated_at=?2, \
                         dnssec_status=COALESCE(?4, dnssec_status), \
                         next_reverify_at=?5, reverify_failures=?6, \
                         grace_until=?7, routing_frozen_at=?8, \
                         reverify_lease_until=NULL, reverify_lease_owner=NULL \
                         WHERE domain=?9 AND token_id=?10 AND challenge=?11 \
                         AND status='verified' AND revoked_at IS NULL \
                         AND reverify_lease_owner=?12",
                        params![
                            verified_at,
                            now,
                            last_error,
                            dnssec.map(|d| d.as_str()),
                            next,
                            failures,
                            grace_until,
                            frozen_at,
                            row.domain,
                            row.token_id,
                            row.challenge,
                            worker_id
                        ],
                    )
                    .map_err(store_err)?;
                if changed == 1 {
                    for (event, detail) in &events {
                        audit_conn(&tx, event, Some(&row.token_id), detail)?;
                    }
                }
                tx.commit().map_err(store_err)?;
                changed == 1
            };
            if !applied {
                report.skipped_race += 1;
                continue;
            }
            match &outcome {
                Ok(_) => {
                    report.ok += 1;
                    if row.grace_until.is_some() || row.routing_frozen_at.is_some() {
                        report.recovered += 1;
                    }
                }
                Err(failure) if failure.is_bogus() => {
                    report.bogus += 1;
                    if row.routing_frozen_at.is_none() {
                        report.frozen += 1;
                    }
                }
                Err(failure) if failure.is_proof_loss() => {
                    if row.grace_until.is_none() {
                        report.grace_started += 1;
                    } else if row.routing_frozen_at.is_none() && frozen_at.is_some() {
                        report.frozen += 1;
                    }
                }
                Err(_) => {
                    report.transient += 1;
                    if row.routing_frozen_at.is_none() && frozen_at.is_some() {
                        report.frozen += 1;
                    }
                }
            }
        }
        Ok(report)
    }

    /// Revoke a domain owned by `token_id`: routing closes (the row
    /// leaves the verified set), any mock challenge is cleared, and
    /// the anti-takeover freeze starts. Returns false when no active
    /// domain of this token matched — a wrong-token revoke changes
    /// nothing and reveals nothing beyond "not yours".
    pub fn revoke_domain(&self, token_id: &str, domain_raw: &str) -> Result<bool, BrokerError> {
        let domain = domain_raw.trim().trim_end_matches('.').to_ascii_lowercase();
        let now = now_unix_secs();
        let changed = {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "UPDATE custom_domains SET revoked_at=?1, updated_at=?1, \
                 next_reverify_at=NULL, grace_until=NULL, \
                 reverify_lease_until=NULL, reverify_lease_owner=NULL, \
                 cert_status='none', cert_challenge_type=NULL, cert_not_after=NULL, \
                 acme_token=NULL, acme_key_authorization=NULL, acme_txt_value=NULL, \
                 acme_expires_at=NULL \
                 WHERE domain=?2 AND token_id=?3 AND revoked_at IS NULL",
                params![now, domain, token_id],
            )
            .map_err(store_err)?
        };
        if changed == 0 {
            return Ok(false);
        }
        self.audit("domain_revoke", Some(token_id), "status=revoked")?;
        Ok(true)
    }

    /// Begin a mock ACME challenge for a verified domain. Mock only:
    /// no CA is contacted and completion stamps `issued_mock`.
    pub fn begin_acme_mock(
        &self,
        token_id: &str,
        domain_raw: &str,
        challenge_type: AcmeChallengeType,
    ) -> Result<AcmeChallenge, BrokerError> {
        let domain = domain_raw.trim().trim_end_matches('.').to_ascii_lowercase();
        let row = self
            .get_domain(&domain)?
            .ok_or_else(|| BrokerError::Store(format!("custom domain: {domain} not found")))?;
        if row.token_id != token_id {
            return Err(BrokerError::Store(
                "custom domain: domain belongs to a different token".into(),
            ));
        }
        if !row.routes() {
            return Err(BrokerError::Store(
                "custom domain: ACME challenge needs a verified, non-revoked domain".into(),
            ));
        }
        let challenge = new_acme_challenge(&domain, challenge_type);
        let now = now_unix_secs();
        let changed = {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "UPDATE custom_domains SET cert_status='challenge_pending', \
                 cert_challenge_type=?1, acme_token=?2, acme_key_authorization=?3, \
                 acme_txt_value=?4, acme_expires_at=?5, updated_at=?6 \
                 WHERE domain=?7 AND token_id=?8 AND status='verified' \
                 AND revoked_at IS NULL",
                params![
                    challenge_type.as_str(),
                    challenge.token,
                    challenge.key_authorization,
                    challenge.txt_value,
                    challenge.expires_at,
                    now,
                    domain,
                    token_id
                ],
            )
            .map_err(store_err)?
        };
        if changed == 0 {
            return Err(BrokerError::Store(
                "custom domain: domain changed before the challenge could start".into(),
            ));
        }
        self.audit(
            "domain_acme_begin",
            Some(token_id),
            &format!("type={} mock=true", challenge_type.as_str()),
        )?;
        Ok(challenge)
    }

    /// The domain row when it already holds an unexpired
    /// `issued_mock` for exactly this token (lab.30 D4 retry
    /// observation); `None` for pending/failed/expired/revoked
    /// rows and for another token's domain.
    fn issued_mock_row(
        &self,
        token_id: &str,
        domain: &str,
    ) -> Result<Option<CustomDomain>, BrokerError> {
        let now = now_unix_secs();
        Ok(self.get_domain(domain)?.filter(|row| {
            row.token_id == token_id
                && !row.is_revoked()
                && row.status == DomainStatus::Verified
                && row.cert_status == CertStatus::IssuedMock
                && matches!(row.cert_not_after, Some(not_after) if not_after > now)
        }))
    }

    /// True when this token's domain holds an `issued_mock`
    /// whose mock validity has already ended (lab.31 D): the
    /// retry error names the expiry and the fresh `begin`
    /// instead of the generic no-pending-challenge error, so a
    /// caller is never left guessing whether it must re-begin.
    /// Another token's row, a revoked row, or a non-issued row
    /// is not expiry evidence and stays generic.
    fn expired_issued_mock(&self, token_id: &str, domain: &str) -> Result<bool, BrokerError> {
        let now = now_unix_secs();
        Ok(self.get_domain(domain)?.is_some_and(|row| {
            row.token_id == token_id
                && !row.is_revoked()
                && row.status == DomainStatus::Verified
                && row.cert_status == CertStatus::IssuedMock
                && matches!(row.cert_not_after, Some(not_after) if not_after <= now)
        }))
    }

    /// True when this token's domain holds an `issued_mock`
    /// with no validity stamp (`cert_not_after IS NULL`, a
    /// corrupt row; lab.32 D): the retry error names the
    /// missing validity and the fresh `begin` instead of the
    /// generic no-pending-challenge error. Fail-closed: the
    /// row is never returned as success and never silently
    /// re-issued. Another token's row, a revoked row, or a
    /// non-issued row is not evidence and stays generic.
    fn missing_validity_issued_mock(
        &self,
        token_id: &str,
        domain: &str,
    ) -> Result<bool, BrokerError> {
        Ok(self.get_domain(domain)?.is_some_and(|row| {
            row.token_id == token_id
                && !row.is_revoked()
                && row.status == DomainStatus::Verified
                && row.cert_status == CertStatus::IssuedMock
                && row.cert_not_after.is_none()
        }))
    }

    /// True when this token's own domain row is revoked
    /// (lab.35 D): the completion error names the revocation
    /// and the re-register/verify recovery instead of the
    /// generic race/retry errors, which would send the owner
    /// to a fresh `begin` that a revoked row always refuses.
    /// Another token's row is not revocation evidence and
    /// stays generic, so a wrong token learns nothing.
    fn revoked_domain(&self, token_id: &str, domain: &str) -> Result<bool, BrokerError> {
        Ok(self
            .get_domain(domain)?
            .is_some_and(|row| row.token_id == token_id && row.is_revoked()))
    }

    /// True when this token's own verified domain holds a
    /// `failed` mock challenge (lab.36 D): the completion error
    /// names the failed validation and the fresh `begin`
    /// instead of the generic race/retry errors, so a concurrent
    /// loser (or a plain retry) observes the same outcome the
    /// completing caller saw. Another token's row, a revoked
    /// row, or a non-failed row is not failure evidence and
    /// stays generic, so a wrong token learns nothing.
    fn failed_challenge(&self, token_id: &str, domain: &str) -> Result<bool, BrokerError> {
        Ok(self.get_domain(domain)?.is_some_and(|row| {
            row.token_id == token_id
                && !row.is_revoked()
                && row.status == DomainStatus::Verified
                && row.cert_status == CertStatus::Failed
        }))
    }

    /// True when this token's own verified domain holds a
    /// `challenge_pending` row whose challenge expiry has passed
    /// (lab.38 D): a completion parked past the TTL (or a plain
    /// retry after it) names the expiry and the fresh `begin`
    /// instead of the generic race error. Another token's row
    /// is not expiry evidence and stays generic, so a wrong
    /// token learns nothing.
    fn expired_pending_challenge(&self, token_id: &str, domain: &str) -> Result<bool, BrokerError> {
        let now = now_unix_secs();
        let conn = self.conn.lock().unwrap();
        let found = conn
            .query_row(
                "SELECT 1 FROM custom_domains \
                 WHERE domain=?1 AND token_id=?2 AND revoked_at IS NULL \
                 AND status='verified' AND cert_status='challenge_pending' \
                 AND acme_expires_at IS NOT NULL AND acme_expires_at <= ?3",
                params![domain, token_id, now],
                |_| Ok(()),
            )
            .optional()
            .map_err(store_err)?;
        Ok(found.is_some())
    }

    /// Complete a mock ACME challenge. DNS-01 is checked through the
    /// resolver; HTTP-01 through the injected fetcher (absent fetcher
    /// fails honestly). Success stamps `issued_mock` — never a real
    /// certificate.
    ///
    /// Idempotent under retry (lab.30 D4): a caller that saw the
    /// domain-task deadline (503) while the blocking completion
    /// landed late, or a concurrent second completion of the same
    /// challenge, observes the same unexpired `issued_mock` row as
    /// success — no re-issue, no second audit row. An expired
    /// `issued_mock` errors by name (lab.31 D: never returned as
    /// success, never silently re-issued); an `issued_mock`
    /// with `cert_not_after IS NULL` (corrupt row) likewise
    /// errors by name (lab.32 D), the owner's own revoked row
    /// errors by name with the re-register recovery (lab.35 D),
    /// and the owner's own failed challenge errors by name with
    /// the fresh `begin` (lab.36 D); another token's row still
    /// errors generically, so nothing about it leaks. The final
    /// UPDATE only stamps the exact challenge that was checked
    /// and only while it is still unexpired (lab.38 D): a proof
    /// returned after the TTL, or for a challenge superseded by
    /// a re-`begin` while checking, stamps nothing — the owner
    /// observes the named expiry (or the generic race error for
    /// a superseded challenge) and recovers by fresh `begin`.
    pub fn complete_acme_mock(
        &self,
        token_id: &str,
        domain_raw: &str,
        resolver: &dyn DnsResolver,
        fetcher: Option<&dyn AcmeHttpFetcher>,
    ) -> Result<CustomDomain, BrokerError> {
        let domain = domain_raw.trim().trim_end_matches('.').to_ascii_lowercase();
        let challenge = {
            let conn = self.conn.lock().unwrap();
            conn.query_row(
                "SELECT cert_challenge_type, acme_token, acme_key_authorization, \
                 acme_txt_value, acme_expires_at FROM custom_domains \
                 WHERE domain=?1 AND token_id=?2 AND revoked_at IS NULL \
                 AND cert_status='challenge_pending'",
                params![domain, token_id],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(store_err)?
        };
        let Some((type_raw, token, key_authorization, txt_value, expires_at)) = challenge else {
            if let Some(row) = self.issued_mock_row(token_id, &domain)? {
                return Ok(row);
            }
            if self.expired_issued_mock(token_id, &domain)? {
                return Err(BrokerError::Store(
                    "custom domain: issued_mock certificate expired; begin a new ACME challenge"
                        .into(),
                ));
            }
            if self.missing_validity_issued_mock(token_id, &domain)? {
                return Err(BrokerError::Store(
                    "custom domain: issued_mock certificate validity missing; begin a new ACME challenge"
                        .into(),
                ));
            }
            if self.revoked_domain(token_id, &domain)? {
                return Err(BrokerError::Store(
                    "custom domain: domain revoked; re-register and verify the domain \
                     before beginning a new ACME challenge"
                        .into(),
                ));
            }
            if self.failed_challenge(token_id, &domain)? {
                return Err(BrokerError::Store(
                    "custom domain: mock ACME validation failed; begin a new ACME challenge".into(),
                ));
            }
            return Err(BrokerError::Store(
                "custom domain: no pending ACME challenge for this domain and token".into(),
            ));
        };
        let challenge = AcmeChallenge {
            domain: domain.clone(),
            challenge_type: type_raw
                .as_deref()
                .and_then(AcmeChallengeType::parse)
                .unwrap_or(AcmeChallengeType::Dns01),
            token: token.unwrap_or_default(),
            key_authorization: key_authorization.unwrap_or_default(),
            txt_name: crate::domain::acme_txt_record_name(&domain),
            txt_value: txt_value.unwrap_or_default(),
            expires_at: expires_at.unwrap_or(0),
        };
        let outcome = check_acme_challenge(&challenge, resolver, fetcher);
        let now = now_unix_secs();
        let (cert_status, not_after) = match &outcome {
            Ok(()) => (CertStatus::IssuedMock, Some(now + MOCK_CERT_TTL_SECS)),
            Err(_) => (CertStatus::Failed, None),
        };
        let changed = {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "UPDATE custom_domains SET cert_status=?1, cert_not_after=?2, \
                 acme_token=NULL, acme_key_authorization=NULL, acme_txt_value=NULL, \
                 acme_expires_at=NULL, updated_at=?3 \
                 WHERE domain=?4 AND token_id=?5 AND cert_status='challenge_pending' \
                 AND revoked_at IS NULL AND acme_token=?6 \
                 AND acme_expires_at IS NOT NULL AND acme_expires_at > ?3",
                params![
                    cert_status.as_str(),
                    not_after,
                    now,
                    domain,
                    token_id,
                    challenge.token
                ],
            )
            .map_err(store_err)?
        };
        if changed == 0 {
            // A concurrent completion of the same challenge won:
            // observe its issued_mock instead of erroring (D4).
            if let Some(row) = self.issued_mock_row(token_id, &domain)? {
                return Ok(row);
            }
            if self.expired_issued_mock(token_id, &domain)? {
                return Err(BrokerError::Store(
                    "custom domain: issued_mock certificate expired; begin a new ACME challenge"
                        .into(),
                ));
            }
            if self.missing_validity_issued_mock(token_id, &domain)? {
                return Err(BrokerError::Store(
                    "custom domain: issued_mock certificate validity missing; begin a new ACME challenge"
                        .into(),
                ));
            }
            if self.revoked_domain(token_id, &domain)? {
                return Err(BrokerError::Store(
                    "custom domain: domain revoked; re-register and verify the domain \
                     before beginning a new ACME challenge"
                        .into(),
                ));
            }
            if self.failed_challenge(token_id, &domain)? {
                return Err(BrokerError::Store(
                    "custom domain: mock ACME validation failed; begin a new ACME challenge".into(),
                ));
            }
            if self.expired_pending_challenge(token_id, &domain)? {
                return Err(BrokerError::Store(
                    "custom domain: ACME challenge expired; begin a new ACME challenge".into(),
                ));
            }
            return Err(BrokerError::Store(
                "custom domain: challenge changed during completion".into(),
            ));
        }
        self.audit(
            if outcome.is_ok() {
                "domain_acme_issued_mock"
            } else {
                "domain_acme_failed"
            },
            Some(token_id),
            &format!(
                "type={} mock=true cert_status={}",
                challenge.challenge_type.as_str(),
                cert_status.as_str()
            ),
        )?;
        if let Err(code) = outcome {
            return Err(BrokerError::Store(format!(
                "custom domain: mock ACME validation failed ({code})"
            )));
        }
        self.get_domain(&domain)?.ok_or_else(|| {
            BrokerError::Store("custom domain: vanished after ACME completion".into())
        })
    }
}

const COLUMNS: &str = "t.id, t.token_hash, t.slug, t.scopes, t.max_streams, t.max_tunnels, \
    t.bandwidth_bps, t.monthly_bytes, t.initial_window, t.expires_at, t.tenant, \
    t.max_sessions, t.revoked_at, t.created_at, t.account_id, a.status, \
    a.monthly_bytes, a.max_sessions";

const ACCOUNT_COLUMNS: &str = "id, label, status, monthly_bytes, max_sessions, \
    created_at, suspended_at, suspend_reason";

fn row_to_dashboard_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<DashboardUser> {
    let role_raw: String = row.get(2)?;
    let (role, password_hash) = match crate::rbac::Role::parse(&role_raw) {
        Some(role) => (role, row.get::<_, String>(1)?),
        // Fail-closed: unknown stored role => viewer with no usable
        // hash; login and get_dashboard_user both refuse it.
        None => (crate::rbac::Role::Viewer, String::new()),
    };
    Ok(DashboardUser {
        username: row.get(0)?,
        password_hash,
        role,
        disabled_at: row.get(3)?,
        created_at: row.get(4)?,
        updated_at: row.get(5)?,
        created_by: row.get(6)?,
        session_generation: row.get(7)?,
    })
}

fn row_to_portal_customer(row: &rusqlite::Row<'_>) -> rusqlite::Result<PortalCustomer> {
    Ok(PortalCustomer {
        username: row.get(0)?,
        password_hash: row.get(1)?,
        account_id: row.get(2)?,
        disabled_at: row.get(3)?,
        created_at: row.get(4)?,
        updated_at: row.get(5)?,
        session_generation: row.get(6)?,
        email: row.get(7)?,
        email_verified_at: row.get(8)?,
    })
}

fn row_to_account(row: &rusqlite::Row<'_>) -> rusqlite::Result<Account> {
    Ok(Account {
        id: row.get(0)?,
        label: row.get(1)?,
        status: AccountStatus::parse(&row.get::<_, String>(2)?),
        monthly_bytes: row.get::<_, Option<i64>>(3)?.map(|v| v as u64),
        max_sessions: row.get::<_, Option<i64>>(4)?.map(|v| v as u32),
        created_at: row.get(5)?,
        suspended_at: row.get(6)?,
        suspend_reason: row.get(7)?,
    })
}

const REPORT_COLUMNS: &str = "id, created_at, target_kind, target_ref, category, \
    detail, status, resolved_at, action";

fn row_to_report(row: &rusqlite::Row<'_>) -> rusqlite::Result<AbuseReport> {
    Ok(AbuseReport {
        id: row.get(0)?,
        created_at: row.get(1)?,
        target_kind: ReportTargetKind::parse(&row.get::<_, String>(2)?)
            .unwrap_or(ReportTargetKind::Slug),
        target_ref: row.get(3)?,
        category: row.get(4)?,
        detail: row.get(5)?,
        status: ReportStatus::parse(&row.get::<_, String>(6)?),
        resolved_at: row.get(7)?,
        action: row.get(8)?,
    })
}

/// Shape-check a report/takedown target so junk (or a raw token,
/// or an IP) can never be stored as a target ref. Returns the
/// normalised ref.
fn validate_report_target(kind: ReportTargetKind, raw: &str) -> Result<String, BrokerError> {
    let raw = raw.trim().to_ascii_lowercase();
    let label_ok = |s: &str| {
        (1..=63).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !s.starts_with('-')
            && !s.ends_with('-')
    };
    let ok = match kind {
        ReportTargetKind::Slug => label_ok(&raw),
        ReportTargetKind::Domain => {
            raw.len() <= 253 && raw.contains('.') && raw.split('.').all(label_ok)
        }
        ReportTargetKind::Token => {
            (raw.starts_with("tok-") && raw.len() <= 80)
                || (raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()))
        }
        ReportTargetKind::Account => {
            (raw.starts_with("acct-") && raw.len() <= 80)
                || (!raw.is_empty()
                    && raw.len() <= 128
                    && raw.chars().all(|c| !c.is_control() && !c.is_whitespace()))
        }
    };
    if !ok {
        return Err(BrokerError::Store(format!(
            "invalid {} target reference",
            kind.as_str()
        )));
    }
    Ok(raw)
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<TokenRecord> {
    let scopes_raw: String = row.get(3)?;
    let scopes = scopes_raw
        .split(',')
        .filter_map(|s| match s {
            "http" => Some(TunnelKind::Http),
            "tcp" => Some(TunnelKind::Tcp),
            "udp" => Some(TunnelKind::Udp),
            _ => None,
        })
        .collect();
    Ok(TokenRecord {
        id: row.get(0)?,
        token_hash: row.get(1)?,
        slug: row.get(2)?,
        scopes,
        limits: Limits {
            max_streams: row.get::<_, i64>(4)? as u32,
            max_tunnels: row.get::<_, i64>(5)? as u32,
            bandwidth_bps: row.get::<_, Option<i64>>(6)?.map(|v| v as u64),
            monthly_bytes: row.get::<_, Option<i64>>(7)?.map(|v| v as u64),
            initial_window: row.get::<_, i64>(8)? as u32,
        },
        expires_at: row.get(9)?,
        tenant: row.get(10)?,
        max_sessions: row.get::<_, Option<i64>>(11)?.map(|v| v as u32),
        revoked_at: row.get(12)?,
        created_at: row.get(13)?,
        account_id: row.get(14)?,
        // A token pointing at a missing/suspended account row fails
        // closed: account_id set but no joined status = suspended.
        account_suspended: match row.get::<_, Option<String>>(15)? {
            Some(status) => AccountStatus::parse(&status) == AccountStatus::Suspended,
            None => row.get::<_, Option<String>>(14)?.is_some(),
        },
        account_monthly_bytes: row.get::<_, Option<i64>>(16)?.map(|v| v as u64),
        account_max_sessions: row.get::<_, Option<i64>>(17)?.map(|v| v as u32),
    })
}

fn insert_record_conn(
    conn: &Connection,
    record: &TokenRecord,
    created_by: Option<&str>,
) -> Result<(), BrokerError> {
    let scopes: Vec<&str> = record
        .scopes
        .iter()
        .map(|k| match k {
            TunnelKind::Http => "http",
            TunnelKind::Tcp => "tcp",
            TunnelKind::Udp => "udp",
        })
        .collect();
    let now = now_unix_secs();
    conn.execute(
        "INSERT INTO tokens(id, token_hash, slug, scopes, max_streams, max_tunnels, \
         bandwidth_bps, monthly_bytes, initial_window, expires_at, tenant, \
         max_sessions, revoked_at, created_at, updated_at, account_id, created_by) \
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
        params![
            record.id,
            record.token_hash,
            record.slug,
            scopes.join(","),
            record.limits.max_streams,
            record.limits.max_tunnels,
            record.limits.bandwidth_bps.map(|v| v as i64),
            record.limits.monthly_bytes.map(|v| v as i64),
            record.limits.initial_window,
            record.expires_at,
            record.tenant,
            record.max_sessions,
            record.revoked_at,
            record.created_at.unwrap_or(now),
            now,
            record.account_id,
            created_by,
        ],
    )
    .map_err(store_err)?;
    Ok(())
}

fn describe(record: &TokenRecord) -> String {
    let scopes: Vec<&str> = record
        .scopes
        .iter()
        .map(|k| match k {
            TunnelKind::Http => "http",
            TunnelKind::Tcp => "tcp",
            TunnelKind::Udp => "udp",
        })
        .collect();
    // No slug/tenant in audit detail (identity-free audit contract);
    // the token id column already links the row for the operator.
    format!("scope={}", scopes.join(","))
}

fn validate_period(period: &str) -> Result<(), BrokerError> {
    let ok = period.len() == 7
        && period.as_bytes()[4] == b'-'
        && period[..4].bytes().all(|b| b.is_ascii_digit())
        && period[5..].bytes().all(|b| b.is_ascii_digit())
        && (1..=12).contains(&period[5..].parse::<u32>().unwrap_or(0));
    if ok {
        Ok(())
    } else {
        Err(BrokerError::Store(format!(
            "invalid usage period {period:?} (expected YYYY-MM, UTC)"
        )))
    }
}

fn user_version(conn: &Connection) -> Result<i64, BrokerError> {
    conn.query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(store_err)
}

fn migrate(conn: &Connection, migrations: &[(i64, &str)]) -> Result<(), BrokerError> {
    let current = user_version(conn)?;
    for (version, sql) in migrations {
        if *version <= current {
            continue;
        }
        // One transaction per step, user_version included: a step either
        // lands completely or not at all.
        let tx = conn.unchecked_transaction().map_err(store_err)?;
        tx.execute_batch(sql).map_err(store_err)?;
        tx.pragma_update(None, "user_version", version)
            .map_err(store_err)?;
        tx.commit().map_err(store_err)?;
    }
    Ok(())
}

fn backup_path_for(path: &Path, from_version: i64) -> PathBuf {
    PathBuf::from(format!(
        "{}.bak-v{}-{}",
        path.display(),
        from_version,
        now_unix_secs()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tunnello-store-test-{}-{}",
            std::process::id(),
            generate_slug()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    #[test]
    fn fresh_store_migrates_to_current_and_roundtrips_token() {
        let path = temp_db("fresh.db");
        let store = TokenStore::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        let (record, token) = store
            .create_token(NewToken {
                tenant: Some("demo-a".into()),
                slug: Some("demo-app".into()),
                ..NewToken::default()
            })
            .unwrap();
        let listed = store.list_tokens(false).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, record.id);
        assert_eq!(listed[0].tenant.as_deref(), Some("demo-a"));
        assert_eq!(listed[0].max_sessions, Some(8));
        // The raw token is nowhere in the database file.
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            !bytes
                .windows(token.as_str().len())
                .any(|w| w == token.as_str().as_bytes()),
            "raw token must never be persisted"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn v1_database_migrates_with_backup_and_preserves_tokens() {
        let path = temp_db("v1.db");
        // Build a genuine v1 database with only the v1 migration.
        {
            let store = TokenStore::open_with_migrations(&path, &MIGRATIONS[..1]).unwrap();
            assert_eq!(store.schema_version().unwrap(), 1);
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO tokens(id, token_hash, slug, scopes, max_streams, max_tunnels, \
                 initial_window, created_at, updated_at) VALUES('tok-legacy', ?1, 'legacy-app', \
                 'http,tcp', 128, 2, 262144, 100, 100)",
                params!["a".repeat(64)],
            )
            .unwrap();
        }
        let store = TokenStore::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        let listed = store.list_tokens(false).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "tok-legacy");
        assert_eq!(listed[0].slug.as_deref(), Some("legacy-app"));
        // A pre-migration backup file exists next to the database.
        let dir = path.parent().unwrap();
        let backups: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".bak-v1-"))
            .collect();
        assert_eq!(backups.len(), 1, "exactly one pre-migration backup");
    }

    #[test]
    fn failed_migration_restores_backup_and_errors() {
        let path = temp_db("fail.db");
        {
            let store = TokenStore::open_with_migrations(&path, &MIGRATIONS[..1]).unwrap();
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO tokens(id, token_hash, scopes, max_streams, max_tunnels, \
                 initial_window, created_at, updated_at) VALUES('tok-keep', ?1, 'http', \
                 128, 2, 262144, 100, 100)",
                params!["b".repeat(64)],
            )
            .unwrap();
        }
        let broken: &[(i64, &str)] = &[
            MIGRATIONS[0],
            (
                2,
                "ALTER TABLE tokens ADD COLUMN tenant TEXT; THIS IS NOT SQL;",
            ),
        ];
        let err = TokenStore::open_with_migrations(&path, broken).unwrap_err();
        assert!(err.to_string().contains("restored backup"), "{err}");
        // Rolled back: still a working v1 database with the row intact.
        let store = TokenStore::open_with_migrations(&path, &MIGRATIONS[..1]).unwrap();
        assert_eq!(store.schema_version().unwrap(), 1);
        let conn = store.conn.lock().unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM tokens WHERE id='tok-keep'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn newer_schema_is_refused() {
        let path = temp_db("newer.db");
        {
            let store = TokenStore::open(&path).unwrap();
            let conn = store.conn.lock().unwrap();
            conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
                .unwrap();
        }
        let err = TokenStore::open(&path).unwrap_err();
        assert!(err.to_string().contains("newer than this build"), "{err}");
    }

    #[test]
    fn duplicate_active_slug_rejected_but_reissuable_after_revoke() {
        let store = TokenStore::open_in_memory().unwrap();
        let (first, _) = store
            .create_token(NewToken {
                slug: Some("demo-app".into()),
                ..NewToken::default()
            })
            .unwrap();
        let dup = store.create_token(NewToken {
            slug: Some("demo-app".into()),
            ..NewToken::default()
        });
        assert!(dup.is_err(), "duplicate active slug must be refused");
        assert!(store.revoke_token(&first.id).unwrap());
        // Revoked rows stay for history but leave the active list.
        assert_eq!(store.list_tokens(false).unwrap().len(), 0);
        assert_eq!(store.list_tokens(true).unwrap().len(), 1);
        let (second, _) = store
            .create_token(NewToken {
                slug: Some("demo-app".into()),
                ..NewToken::default()
            })
            .unwrap();
        assert_ne!(second.id, first.id);
        // Revoking twice / unknown ids report false, never error open.
        assert!(!store.revoke_token(&first.id).unwrap());
        assert!(!store.revoke_token("tok-nope").unwrap());
    }

    #[test]
    fn rotate_replaces_hash_preserves_usage_and_quota() {
        let store = TokenStore::open_in_memory().unwrap();
        let (record, old_token) = store
            .create_token(NewToken {
                limits: Limits {
                    monthly_bytes: Some(1_000_000),
                    ..NewToken::default().limits
                },
                ..NewToken::default()
            })
            .unwrap();
        store.record_usage(&record.id, "2026-12", 100, 200).unwrap();
        let new_token = store.rotate_token(&record.id).unwrap().unwrap();
        assert_ne!(new_token.as_str(), old_token.as_str());
        let after = store.get_token(&record.id).unwrap().unwrap();
        assert_eq!(after.token_hash, hash_token(&new_token));
        assert_ne!(after.token_hash, hash_token(&old_token));
        assert_eq!(after.limits.monthly_bytes, Some(1_000_000));
        assert_eq!(
            store.usage(&record.id, "2026-12").unwrap(),
            Usage {
                bytes_in: 100,
                bytes_out: 200
            }
        );
        assert!(store.rotate_token("tok-nope").unwrap().is_none());
    }

    #[test]
    fn update_quota_validates_and_audits_field_names_only() {
        let store = TokenStore::open_in_memory().unwrap();
        let (record, _) = store.create_token(NewToken::default()).unwrap();
        assert!(store
            .update_quota(
                &record.id,
                &QuotaUpdate {
                    monthly_bytes: Some(Some(5000)),
                    max_sessions: Some(Some(2)),
                    ..QuotaUpdate::default()
                },
            )
            .unwrap());
        let after = store.get_token(&record.id).unwrap().unwrap();
        assert_eq!(after.limits.monthly_bytes, Some(5000));
        assert_eq!(after.max_sessions, Some(2));
        // Zero caps are invalid, never "unlimited"; nothing changes.
        assert!(store
            .update_quota(
                &record.id,
                &QuotaUpdate {
                    monthly_bytes: Some(Some(0)),
                    ..QuotaUpdate::default()
                },
            )
            .is_err());
        assert_eq!(
            store
                .get_token(&record.id)
                .unwrap()
                .unwrap()
                .limits
                .monthly_bytes,
            Some(5000)
        );
        // Clearing a cap is explicit Some(None).
        assert!(store
            .update_quota(
                &record.id,
                &QuotaUpdate {
                    monthly_bytes: Some(None),
                    ..QuotaUpdate::default()
                },
            )
            .unwrap());
        assert_eq!(
            store
                .get_token(&record.id)
                .unwrap()
                .unwrap()
                .limits
                .monthly_bytes,
            None
        );
        let audit = store.list_audit(10).unwrap();
        assert!(audit.iter().any(|a| a.event == "quota_set"));
    }

    #[test]
    fn import_legacy_is_idempotent_and_invalid_rolls_back() {
        let store = TokenStore::open_in_memory().unwrap();
        let (mut record, _) =
            crate::create_token_record(Some("legacy-app".into()), vec![TunnelKind::Http]).unwrap();
        record.max_sessions = None; // legacy JSON has no such field
        let report = store.import_records(std::slice::from_ref(&record)).unwrap();
        assert_eq!(report.imported, 1);
        let again = store.import_records(std::slice::from_ref(&record)).unwrap();
        assert_eq!(again.imported, 0);
        assert_eq!(again.skipped_duplicates, 1);
        // One invalid record poisons the whole import (all-or-nothing).
        let (good, _) = crate::create_token_record(None, vec![TunnelKind::Tcp]).unwrap();
        let mut bad = good.clone();
        bad.id = "tok-bad".into();
        bad.token_hash = "not-a-hash".into();
        assert!(store.import_records(&[good.clone(), bad]).is_err());
        assert!(store.get_token(&good.id).unwrap().is_none());
    }

    #[test]
    fn audit_redacts_token_hash_and_ips() {
        let store = TokenStore::open_in_memory().unwrap();
        let (_, token) = store.create_token(NewToken::default()).unwrap();
        store
            .audit(
                "test_event",
                None,
                &format!(
                    "presented={} from=203.0.113.7 peer=2001:db8::1 hash={}",
                    token.as_str(),
                    "c".repeat(64)
                ),
            )
            .unwrap();
        let entries = store.list_audit(5).unwrap();
        let detail = &entries[0].detail;
        assert!(!detail.contains(token.as_str()), "{detail}");
        assert!(!detail.contains("203.0.113.7"), "{detail}");
        assert!(!detail.contains("2001:db8::1"), "{detail}");
        assert!(!detail.contains(&"c".repeat(64)), "{detail}");
        assert!(detail.contains("[redacted-token]"), "{detail}");
        assert!(detail.contains("[redacted-ip]"), "{detail}");
        // Identity keys are redacted even if a caller passes them.
        store
            .audit(
                "session_open",
                None,
                "slug=demo-secret-shop tenant=DemoShop session_id=sess-abc tunnels=[Http]",
            )
            .unwrap();
        let entries = store.list_audit(5).unwrap();
        let detail = &entries[0].detail;
        assert!(!detail.contains("demo-secret-shop"), "{detail}");
        assert!(!detail.contains("DemoShop"), "{detail}");
        assert!(!detail.contains("sess-abc"), "{detail}");
        assert!(detail.contains("[redacted-identity]"), "{detail}");
        // Email + phone (compact, grouped, international) redact too.
        store
            .audit(
                "abuse_report",
                None,
                "reporter victim@example.com phone 0901234567 alt +84 901 234 567 \
                 grouped 090 123 4567 dashed 090-123-4567 contact=other@example.org",
            )
            .unwrap();
        let entries = store.list_audit(5).unwrap();
        let detail = &entries[0].detail;
        for leaked in [
            "victim@example.com",
            "other@example.org",
            "0901234567",
            "901 234 567",
            "090 123 4567",
            "090-123-4567",
        ] {
            assert!(!detail.contains(leaked), "{leaked} leaked in {detail}");
        }
        assert!(detail.contains("[redacted-email]"), "{detail}");
        assert!(detail.contains("[redacted-phone]"), "{detail}");
        // Ordinary numbers/dates/versions are not phone numbers.
        let plain =
            redact_audit_detail("count=42 at 2026-12-26 08:30 version v0.1.0 bytes=12345678");
        assert_eq!(
            plain,
            "count=42 at 2026-12-26 08:30 version v0.1.0 bytes=12345678"
        );
    }

    #[test]
    fn audit_retention_prunes_only_old_audit_rows() {
        let store = TokenStore::open_in_memory().unwrap();
        let (record, _) = store.create_token(NewToken::default()).unwrap();
        store.record_usage(&record.id, "2026-12", 10, 20).unwrap();
        let now: i64 = 1_800_000_000;
        {
            let conn = store.conn.lock().unwrap();
            for (ts, event) in [
                (now - 91 * 86_400, "old_event"),
                (now - 90 * 86_400, "boundary_event"),
                (now - 86_400, "recent_event"),
            ] {
                conn.execute(
                    "INSERT INTO audit_log(ts, event, token_id, detail) VALUES(?1,?2,NULL,'')",
                    params![ts, event],
                )
                .unwrap();
            }
        }
        // Invalid retention deletes nothing.
        assert!(store.prune_audit(0, now).is_err());
        assert!(store.prune_audit(-1, now).is_err());
        assert!(store
            .prune_audit(MAX_AUDIT_RETENTION_DAYS + 1, now)
            .is_err());
        let removed = store
            .prune_audit(DEFAULT_AUDIT_RETENTION_DAYS, now)
            .unwrap();
        assert_eq!(removed, 1, "only the 91-day-old row is pruned");
        let events: Vec<String> = store
            .list_audit(50)
            .unwrap()
            .into_iter()
            .map(|e| e.event)
            .collect();
        assert!(!events.iter().any(|e| e == "old_event"), "{events:?}");
        assert!(events.iter().any(|e| e == "boundary_event"), "{events:?}");
        assert!(events.iter().any(|e| e == "recent_event"), "{events:?}");
        // Tokens and usage are never touched by audit pruning.
        assert!(store.get_token(&record.id).unwrap().is_some());
        assert_eq!(store.usage(&record.id, "2026-12").unwrap().total(), 30);
        // Pruning again is a no-op.
        assert_eq!(
            store
                .prune_audit(DEFAULT_AUDIT_RETENTION_DAYS, now)
                .unwrap(),
            0
        );
    }

    #[test]
    fn audit_prune_batches_across_a_large_backlog() {
        // Lab.28: prune deletes in AUDIT_PRUNE_BATCH batches,
        // releasing the connection mutex between them. A backlog
        // larger than one batch must still prune completely,
        // boundary/recent rows must survive every batch, and a
        // second prune must be a no-op.
        let store = TokenStore::open_in_memory().unwrap();
        let now: i64 = 1_800_000_000;
        let old_rows = (AUDIT_PRUNE_BATCH * 2 + 17) as usize;
        {
            let mut conn = store.conn.lock().unwrap();
            let tx = conn.transaction().unwrap();
            for _ in 0..old_rows {
                tx.execute(
                    "INSERT INTO audit_log(ts, event, token_id, detail) VALUES(?1,'old_event',NULL,'')",
                    params![now - 91 * 86_400],
                )
                .unwrap();
            }
            for (ts, event) in [
                (now - 90 * 86_400, "boundary_event"),
                (now - 86_400, "recent_event"),
            ] {
                tx.execute(
                    "INSERT INTO audit_log(ts, event, token_id, detail) VALUES(?1,?2,NULL,'')",
                    params![ts, event],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        let removed = store
            .prune_audit(DEFAULT_AUDIT_RETENTION_DAYS, now)
            .unwrap();
        assert_eq!(removed, old_rows, "every expired row pruned across batches");
        let events: Vec<String> = store
            .list_audit(50)
            .unwrap()
            .into_iter()
            .map(|e| e.event)
            .collect();
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(events.iter().any(|e| e == "boundary_event"), "{events:?}");
        assert!(events.iter().any(|e| e == "recent_event"), "{events:?}");
        assert_eq!(
            store
                .prune_audit(DEFAULT_AUDIT_RETENTION_DAYS, now)
                .unwrap(),
            0
        );
    }

    #[test]
    fn usage_periods_are_isolated_and_validated() {
        let store = TokenStore::open_in_memory().unwrap();
        let (record, _) = store.create_token(NewToken::default()).unwrap();
        store.record_usage(&record.id, "2026-12", 10, 20).unwrap();
        store.record_usage(&record.id, "2027-01", 1, 2).unwrap();
        store.record_usage(&record.id, "2026-12", 5, 5).unwrap();
        assert_eq!(store.usage(&record.id, "2026-12").unwrap().total(), 40);
        assert_eq!(store.usage(&record.id, "2027-01").unwrap().total(), 3);
        assert!(store.record_usage(&record.id, "2026-13", 1, 1).is_err());
        assert!(store.usage(&record.id, "Dec 2026").is_err());
        assert_eq!(store.list_usage("2026-12").unwrap().len(), 1);
    }

    #[test]
    fn backup_to_writes_openable_copy_and_refuses_overwrite() {
        let path = temp_db("main.db");
        let backup = temp_db("backup.db");
        let store = TokenStore::open(&path).unwrap();
        let (record, _) = store.create_token(NewToken::default()).unwrap();
        store.backup_to(&backup).unwrap();
        assert!(store.backup_to(&backup).is_err());
        let restored = TokenStore::open(&backup).unwrap();
        assert_eq!(restored.list_tokens(false).unwrap()[0].id, record.id);
    }

    #[test]
    fn frozen_slugs_roundtrip_through_store() {
        let store = TokenStore::open_in_memory().unwrap();
        store
            .merge_frozen_slugs(&[FrozenSlug {
                slug: "demo-app".into(),
                token_hash: "d".repeat(64),
                frozen_until_unix: 1_900_000_000,
            }])
            .unwrap();
        let frozen = store.list_frozen_slugs().unwrap();
        assert_eq!(frozen.len(), 1);
        assert_eq!(frozen[0].slug, "demo-app");
        // Merge semantics (HA): an empty snapshot from a peer broker
        // must NOT erase this freeze.
        store.merge_frozen_slugs(&[]).unwrap();
        assert_eq!(store.list_frozen_slugs().unwrap().len(), 1);
        // A later expiry wins; an earlier one never shortens it.
        store
            .merge_frozen_slugs(&[FrozenSlug {
                slug: "demo-app".into(),
                token_hash: "e".repeat(64),
                frozen_until_unix: 1_800_000_000,
            }])
            .unwrap();
        let frozen = store.list_frozen_slugs().unwrap();
        assert_eq!(frozen[0].frozen_until_unix, 1_900_000_000);
    }

    #[test]
    fn invalid_records_are_refused_by_store() {
        let store = TokenStore::open_in_memory().unwrap();
        let (mut record, _) = crate::create_token_record(None, vec![TunnelKind::Http]).unwrap();
        record.scopes.clear();
        assert!(store.insert_record(&record).is_err());
        let (mut record, _) = crate::create_token_record(None, vec![TunnelKind::Http]).unwrap();
        record.max_sessions = Some(0);
        assert!(store.insert_record(&record).is_err());
        let (mut record, _) =
            crate::create_token_record(Some("admin".into()), vec![TunnelKind::Http])
                .unwrap_or_else(|_| {
                    // create_token_record itself refuses reserved slugs.
                    crate::create_token_record(None, vec![TunnelKind::Http]).unwrap()
                });
        record.slug = Some("admin".into());
        assert!(store.insert_record(&record).is_err());
    }

    /// Lab.26: bounded snapshot reads must not queue on the
    /// writer mutex. With the writer mutex held (a hung
    /// admission/cleanup), the WAL snapshot reader still sees
    /// externally committed tokens/usage and a bumped marker.
    #[test]
    fn snapshot_reads_see_external_commit_while_writer_mutex_held() {
        let path = temp_db("reader.db");
        let store = TokenStore::open(&path).unwrap();
        let (a, _token) = store
            .create_token(NewToken {
                slug: Some("reader-a".into()),
                ..NewToken::default()
            })
            .unwrap();
        let marker_before = store.data_version().unwrap();

        let external = TokenStore::open(&path).unwrap();
        let (b, _token) = external
            .create_token(NewToken {
                slug: Some("reader-b".into()),
                ..NewToken::default()
            })
            .unwrap();
        external.record_usage(&a.id, "2026-12", 10, 20).unwrap();
        drop(external);

        // Hold the writer mutex for the whole read set.
        let _writer = store.conn.lock().unwrap();
        let marker_after = store
            .try_data_version()
            .expect("snapshot marker must not defer on writer contention")
            .unwrap();
        assert_ne!(marker_before, marker_after, "external commit bumps marker");
        let listed = store
            .try_list_tokens(false)
            .expect("snapshot token list must not defer on writer contention")
            .unwrap();
        assert!(
            listed.iter().any(|r| r.id == b.id),
            "just-created external token is in the snapshot"
        );
        let usage = store
            .try_list_usage("2026-12")
            .expect("snapshot usage must not defer on writer contention")
            .unwrap();
        assert_eq!(usage.len(), 1);
        assert_eq!(usage[0].1.total(), 30);
    }

    /// Lab.26 fallback: an in-memory store has no snapshot
    /// connection, so bounded reads keep the lab.25 contract —
    /// contention returns `None` (defer/stale, fail-closed),
    /// never a queued read and never invented data.
    #[test]
    fn in_memory_snapshot_reads_still_defer_on_contention() {
        let store = TokenStore::open_in_memory().unwrap();
        let _writer = store.conn.lock().unwrap();
        assert!(store.try_data_version().is_none());
        assert!(store.try_list_tokens(false).is_none());
        assert!(store.try_list_usage("2026-12").is_none());
        // An invalid period is an error, never masked as contention.
        assert!(matches!(store.try_list_usage("2026-13"), Some(Err(_))));
    }
}
