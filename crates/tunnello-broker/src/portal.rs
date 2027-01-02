//! Customer self-service portal (lab.5, staging).
//!
//! A second, strictly separate surface on the dashboard listener:
//! customers register, sign in, create/revoke their own scoped
//! tokens, see their quota, register custom domains and file abuse
//! reports — without any admin right. Separation is structural, not
//! cosmetic:
//!
//! - Portal accounts live in `portal_customers` (schema v6), never
//!   in `dashboard_users`; a portal customer has no RBAC role and
//!   the admin dispatcher never reads the portal cookie, so a
//!   portal session cannot reach any admin route (and an admin
//!   session cannot reach portal pages).
//! - Each customer owns exactly one hosted account (the tenant
//!   boundary). The account id is taken only from the server-side
//!   session, re-validated against the store on every request
//!   (disabled/generation/account), and every list/action is scoped
//!   by it. Naming another tenant's token id yields the same 404 as
//!   a nonexistent id (no IDOR, no existence oracle).
//! - Login lockout is keyed by source address AND username, live
//!   sessions are capped per customer (oldest evicted), manual
//!   domain verification is rate-limited per customer, and the
//!   active-token cap is checked under a lock (lab.5 pentest).
//! - Registration is anti-enumeration: fresh and duplicate usernames
//!   get the identical response after the identical Argon2 work;
//!   login verifies unknown/disabled users against a dummy hash and
//!   returns one generic error. Registration and login are
//!   rate-limited per source address, abuse intake per customer.
//! - Every Argon2 operation goes through the dashboard's shared
//!   bounded gate (lab.4 memory budget): portal load can never
//!   allocate past the same cap, and a busy gate fails closed 429.
//! - Optional TOTP MFA per customer (lab.6, `crate::portal_mfa`):
//!   enrol (password) -> confirm (code) -> recovery codes shown
//!   once; login then needs a code (half-authenticated pending
//!   session reaches only the challenge), sensitive actions need a
//!   fresh code (step-up), disable/regenerate need password+code.
//!   Secrets are AES-256-GCM-sealed under an operator key file;
//!   without it MFA fails closed, never silently off.
//! - Optional WebAuthn/passkey alternative second factor (lab.7,
//!   `crate::portal_webauthn`): only for customers with TOTP MFA
//!   enabled, only when the operator locks an RP ID + origin
//!   (`--portal-webauthn-rp-id/--portal-webauthn-origin`). It can
//!   satisfy the login challenge/step-up instead of a code; it is
//!   never passwordless and never a standalone factor, and
//!   disabling TOTP revokes every passkey.
//! - The portal is OFF unless the operator enables it
//!   (`DashboardConfig::portal_enabled`, CLI `--portal`): staging
//!   opt-in, never a surprise public signup on an existing install.
//!   It also needs the SQLite store; without `--db` every portal
//!   route answers 503 instead of pretending to work.
//!
//! Lab.6 adds email verification + password reset, still staging:
//! registration requires an email, a single-use verify token
//! (256-bit, SHA-256 at rest, 12 h) proves mailbox control, and a
//! single-use reset token (30 min) is mailed only to a *verified*
//! mailbox — an unverified claim on someone else's address can
//! never reset the account. Mail is MOCK-ONLY (`crate::mail`): no
//! SMTP client, no credential, nothing leaves the process except
//! an optional operator-local outbox file. Forgot-password answers
//! identically for unknown / unverified / disabled / rate-limited
//! addresses and sends nothing in those cases; verify/reset links
//! never consume on GET (mail-scanner prefetch safe) and require a
//! CSRF-bound POST. A successful reset bumps the session
//! generation, revoking every live portal session. Login is not
//! gated on verification while mail is mock-only (that would lock
//! staging customers out with no real mail to click); the portal
//! banners the unverified state instead — gating is a commercial
//! decision for when real SMTP exists.
//!
//! Staging caps are constants, not billing: a fixed account monthly
//! cap, session cap and active-token cap. No payment, no plan
//! selection — those are commercial-tier decisions, deliberately
//! absent.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tunnello_proto::{Limits, TunnelKind};

use crate::abuse::{AccountStatus, ReportTargetKind, REASON_CODES};
use crate::dashboard::{
    ct_eq, esc, fmt_bytes, fmt_opt_bytes, fmt_time, hash_admin_password, page_head, page_shell,
    random_hex, verify_admin_password, DashboardState, GateBusy, LoginPolicy, Request, Response,
};
use crate::mail::OutboundMail;
use crate::portal_mfa::{
    portal_mfa_begin_enroll, portal_mfa_cancel_pending, portal_mfa_confirm_enroll,
    portal_mfa_disable, portal_mfa_regenerate_recovery, portal_mfa_status, portal_mfa_verify,
    PortalMfaError, PORTAL_MFA_ENROLL_MAX_PER_HOUR, PORTAL_MFA_ENROLL_TTL_SECS,
    PORTAL_MFA_PENDING_TTL_SECS, PORTAL_MFA_STEP_UP_SECS,
};
use crate::portal_webauthn::{
    self, Ceremony, PasskeyPurpose, PortalPasskeyError, PORTAL_PASSKEY_CEREMONY_TTL_SECS,
    PORTAL_PASSKEY_START_MAX_PER_HOUR,
};
use crate::quota::utc_period;
use crate::rbac::valid_username;
use crate::store::{normalize_portal_email, NewToken, PortalCustomer, PortalEmailTokenKind};
use crate::{now_unix_secs, BrokerState, TokenRecord};

/// Staging account caps minted at registration. Constants so the
/// resource budget stays computable from the code (lab.4 rule).
pub const PORTAL_ACCOUNT_MONTHLY_BYTES: u64 = 10 * 1024 * 1024 * 1024;
pub const PORTAL_ACCOUNT_MAX_SESSIONS: u32 = 8;
pub const PORTAL_TOKEN_MAX_SESSIONS: u32 = 4;
pub const PORTAL_MAX_ACTIVE_TOKENS: i64 = 10;
/// Signups per source address per hour (sliding window).
pub const PORTAL_REGISTER_MAX_PER_HOUR: usize = 5;
/// Abuse reports per customer per day (sliding window).
pub const PORTAL_ABUSE_MAX_PER_DAY: usize = 5;
/// Minimum portal password length (same floor as the admin one).
pub const PORTAL_MIN_PASSWORD_CHARS: usize = 12;
/// Live portal sessions per customer; minting past the cap evicts
/// the oldest, so one account cannot grow broker memory unbounded
/// by logging in in a loop (lab.5 pentest finding).
pub const PORTAL_MAX_SESSIONS_PER_CUSTOMER: usize = 10;
/// Manual domain verifications per customer per hour (sliding
/// window): verify triggers a DNS lookup, so it must not double
/// as a query amplifier (lab.5 pentest finding).
pub const PORTAL_DOMAIN_VERIFY_MAX_PER_HOUR: usize = 20;
/// Lab.6 email-token lifetimes: short, single-use, superseded by
/// the next issue of the same kind.
pub const PORTAL_EMAIL_VERIFY_TTL_SECS: i64 = 12 * 3600;
pub const PORTAL_PASSWORD_RESET_TTL_SECS: i64 = 30 * 60;
/// Mock-mail issuance bounds (sliding window, per hour):
/// registration / forgot / resend / email-change share the
/// per-mailbox cap so no flow can
/// mail-bomb one address, and each flow is also capped per source
/// address (forgot) or per customer (resend/change).
pub const PORTAL_EMAIL_MAX_PER_HOUR: usize = 3;
pub const PORTAL_EMAIL_RESEND_MAX_PER_HOUR: usize = 3;
/// Verify/reset token submissions per source address per hour:
/// bounds Argon2 work on the reset POST; tokens are 256-bit, so
/// this is a resource bound, not the guessing defence.
pub const PORTAL_EMAIL_TOKEN_SUBMIT_MAX_PER_HOUR: usize = 20;

/// The full portal surface. The dispatcher refuses anything not
/// listed (404/405) without running a handler; a unit test pins the
/// table so a new route cannot skip the session/CSRF checks below.
pub const PORTAL_ROUTES: &[(&str, &str)] = &[
    ("GET", "/portal"),
    ("GET", "/portal/register"),
    ("POST", "/portal/register"),
    ("GET", "/portal/login"),
    ("POST", "/portal/login"),
    ("GET", "/portal/forgot"),
    ("POST", "/portal/forgot"),
    ("GET", "/portal/verify"),
    ("POST", "/portal/verify"),
    ("GET", "/portal/reset"),
    ("POST", "/portal/reset"),
    ("POST", "/portal/logout"),
    ("POST", "/portal/email"),
    ("POST", "/portal/email/resend"),
    ("GET", "/portal/overview"),
    ("GET", "/portal/tokens"),
    ("POST", "/portal/tokens/create"),
    ("POST", "/portal/tokens/revoke"),
    ("GET", "/portal/domains"),
    ("POST", "/portal/domains/create"),
    ("POST", "/portal/domains/verify"),
    ("POST", "/portal/domains/revoke"),
    ("GET", "/portal/quota"),
    ("GET", "/portal/abuse"),
    ("POST", "/portal/abuse/report"),
    ("GET", "/portal/security"),
    ("POST", "/portal/mfa/enroll"),
    ("POST", "/portal/mfa/confirm"),
    ("POST", "/portal/mfa/cancel"),
    ("GET", "/portal/mfa/challenge"),
    ("POST", "/portal/mfa/challenge"),
    ("GET", "/portal/mfa/step-up"),
    ("POST", "/portal/mfa/step-up"),
    ("POST", "/portal/mfa/disable"),
    ("POST", "/portal/mfa/recovery/regenerate"),
    ("POST", "/portal/passkey/register/start"),
    ("POST", "/portal/passkey/register/finish"),
    ("POST", "/portal/passkey/auth/start"),
    ("POST", "/portal/passkey/auth/finish"),
    ("POST", "/portal/passkey/revoke"),
];

/// Public portal routes (no session): signup, login, and the
/// lab.6 email flows (forgot / verify / reset — the mailed
/// single-use token is the credential there). Every other route
/// needs a live portal session; every POST needs CSRF
/// (double-submit cookie for the public forms, session-bound token
/// afterwards).
fn is_public(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("GET", "/portal/register")
            | ("POST", "/portal/register")
            | ("GET", "/portal/login")
            | ("POST", "/portal/login")
            | ("GET", "/portal/forgot")
            | ("POST", "/portal/forgot")
            | ("GET", "/portal/verify")
            | ("POST", "/portal/verify")
            | ("GET", "/portal/reset")
            | ("POST", "/portal/reset")
    )
}

struct PortalSession {
    /// Mint order, for oldest-first eviction at the session cap.
    seq: u64,
    csrf: String,
    expires_at: i64,
    username: String,
    account_id: String,
    generation: i64,
    /// True between password and MFA code at login (lab.6): such a
    /// session reaches only the MFA challenge and logout.
    mfa_pending: bool,
    /// Last successful MFA proof (unix secs; 0 = none this
    /// session). Sensitive actions require it to be fresh
    /// (`PORTAL_MFA_STEP_UP_SECS`) when MFA is enabled.
    mfa_verified_at: i64,
}

/// Hard cap on entries in every portal guard map (lab.29
/// lane E). `len() <= GUARD_MAP_CAP` after every operation,
/// not only after the periodic retain: expired entries go
/// first, then non-locked/non-refusing entries oldest-first;
/// a locked entry is never evicted by churn, and a new key
/// is refused (admit) or not recorded (login failure) when
/// every slot is locked/refusing rather than evicting one.
pub(crate) const GUARD_MAP_CAP: usize = 10_000;

/// Concurrent detached mock-mail outbox writes cap (lab.29
/// lane E): excess issuance is refused and audited instead of
/// spawning unbounded blocking writes.
pub(crate) const MAX_MAIL_SEND_TASKS: usize = 4;

/// Guard-map eviction / fail-closed counters (lab.29 lane E
/// integrator). Process totals, aggregate only (no key ever
/// recorded); synced into `/metrics` at scrape time. Evicted
/// counts every entry removed to stay under the cap (expired
/// retain + oldest-first batch, portal and dashboard maps).
/// Fail-closed counts admissions and failure-records refused
/// because every slot was locked/refusing: the named
/// behaviour is that a new key is then treated as locked
/// (`guard_locked` / dashboard `login_locked`) until a slot
/// frees, never silently unrecorded-and-allowed.
static GUARD_MAP_EVICTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static GUARD_MAP_FAIL_CLOSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(crate) fn guard_map_counters() -> (u64, u64) {
    use std::sync::atomic::Ordering;
    (
        GUARD_MAP_EVICTED.load(Ordering::Relaxed),
        GUARD_MAP_FAIL_CLOSED.load(Ordering::Relaxed),
    )
}

pub(crate) fn note_guard_evicted(n: usize) {
    if n > 0 {
        GUARD_MAP_EVICTED.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
    }
}

pub(crate) fn note_guard_fail_closed() {
    GUARD_MAP_FAIL_CLOSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

#[derive(Default)]
struct GuardEntry {
    failures: Vec<Instant>,
    locked_until: Option<Instant>,
    lock_level: u32,
}

/// Portal runtime state, owned by `DashboardState` so the shared
/// Argon2 gate and cookie policy stay single-sourced.
pub(crate) struct PortalState {
    sessions: Mutex<HashMap<String, PortalSession>>,
    login_guard: Mutex<HashMap<IpAddr, GuardEntry>>,
    /// Same lockout policy keyed by username, so credential
    /// stuffing spread across source addresses still locks the
    /// targeted account (trade-off: an attacker can lock a victim
    /// out for the lock window — bounded, progressive, and the
    /// per-IP guard already has that shape behind shared NAT).
    login_guard_user: Mutex<HashMap<String, GuardEntry>>,
    register_guard: Mutex<HashMap<IpAddr, Vec<Instant>>>,
    abuse_guard: Mutex<HashMap<String, Vec<Instant>>>,
    verify_guard: Mutex<HashMap<String, Vec<Instant>>>,
    /// Lab.6 mock-mail issuance guards. The mailbox guard is keyed
    /// by SHA-256 of the normalized address, never the address
    /// itself, and counts unknown addresses too so rate-limit
    /// behaviour cannot enumerate accounts.
    mail_guard_ip: Mutex<HashMap<IpAddr, Vec<Instant>>>,
    mail_guard_email: Mutex<HashMap<String, Vec<Instant>>>,
    resend_guard: Mutex<HashMap<String, Vec<Instant>>>,
    token_submit_guard: Mutex<HashMap<IpAddr, Vec<Instant>>>,
    /// Mock-only mail transport (lab.6): capture / local outbox,
    /// no network capability exists in this build.
    mailer: Arc<crate::mail::MockSmtpTransport>,
    /// MFA enrolment starts per customer (sliding window).
    mfa_enroll_guard: Mutex<HashMap<String, Vec<Instant>>>,
    /// Lab.7 passkey ceremony state, bound per session, single-use.
    passkey_ceremonies: crate::portal_webauthn::CeremonyStore,
    /// Passkey ceremony starts per customer (sliding window).
    passkey_start_guard: Mutex<HashMap<String, Vec<Instant>>>,
    /// Serializes the active-token count + create so concurrent
    /// creates cannot race past `PORTAL_MAX_ACTIVE_TOKENS`.
    token_create_lock: Mutex<()>,
    /// Bounds detached mock-mail outbox writes (lab.29 lane E):
    /// at most 4 concurrent blocking writes, excess is refused
    /// and audited instead of spawning unbounded.
    mail_send_semaphore: std::sync::Arc<tokio::sync::Semaphore>,
    next_seq: std::sync::atomic::AtomicU64,
    /// Argon2 PHC of a random throwaway password: unknown/disabled
    /// logins verify against it so timing matches a real account.
    dummy_hash: String,
    login_policy: LoginPolicy,
}

impl PortalState {
    pub(crate) fn new(
        login_policy: LoginPolicy,
        mailer: Arc<crate::mail::MockSmtpTransport>,
    ) -> Self {
        let dummy = hash_admin_password(&random_hex(24))
            .unwrap_or_else(|_| "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string());
        Self {
            sessions: Mutex::new(HashMap::new()),
            login_guard: Mutex::new(HashMap::new()),
            login_guard_user: Mutex::new(HashMap::new()),
            register_guard: Mutex::new(HashMap::new()),
            abuse_guard: Mutex::new(HashMap::new()),
            verify_guard: Mutex::new(HashMap::new()),
            mail_guard_ip: Mutex::new(HashMap::new()),
            mail_guard_email: Mutex::new(HashMap::new()),
            resend_guard: Mutex::new(HashMap::new()),
            token_submit_guard: Mutex::new(HashMap::new()),
            mailer,
            mfa_enroll_guard: Mutex::new(HashMap::new()),
            passkey_ceremonies: crate::portal_webauthn::CeremonyStore::default(),
            passkey_start_guard: Mutex::new(HashMap::new()),
            token_create_lock: Mutex::new(()),
            mail_send_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(
                MAX_MAIL_SEND_TASKS,
            )),
            next_seq: std::sync::atomic::AtomicU64::new(1),
            dummy_hash: dummy,
            login_policy,
        }
    }

    fn mint_session(&self, customer: &PortalCustomer, ttl_secs: i64) -> String {
        self.mint_session_mfa(customer, ttl_secs, false, now_unix_secs())
    }

    fn mint_session_mfa(
        &self,
        customer: &PortalCustomer,
        ttl_secs: i64,
        mfa_pending: bool,
        mfa_verified_at: i64,
    ) -> String {
        let session_id = random_hex(32);
        let now = now_unix_secs();
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, s| s.expires_at > now);
        // Session cap per customer: evict oldest first.
        loop {
            let mine: Vec<(u64, String)> = sessions
                .iter()
                .filter(|(_, s)| s.username == customer.username)
                .map(|(k, s)| (s.seq, k.clone()))
                .collect();
            if mine.len() < PORTAL_MAX_SESSIONS_PER_CUSTOMER {
                break;
            }
            let oldest = mine.iter().min().expect("non-empty at cap").1.clone();
            sessions.remove(&oldest);
        }
        sessions.insert(
            crate::dashboard::sha256_hex(&session_id),
            PortalSession {
                seq: self
                    .next_seq
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                csrf: random_hex(32),
                expires_at: now + ttl_secs,
                username: customer.username.clone(),
                account_id: customer.account_id.clone(),
                generation: customer.session_generation,
                mfa_pending,
                mfa_verified_at,
            },
        );
        session_id
    }

    #[allow(clippy::type_complexity)]
    fn session(&self, session_id: &str) -> Option<(String, String, String, i64, bool, i64)> {
        let key = crate::dashboard::sha256_hex(session_id);
        let mut sessions = self.sessions.lock().unwrap();
        match sessions.get(&key) {
            Some(s) if s.expires_at > now_unix_secs() => Some((
                s.csrf.clone(),
                s.username.clone(),
                s.account_id.clone(),
                s.generation,
                s.mfa_pending,
                s.mfa_verified_at,
            )),
            Some(_) => {
                sessions.remove(&key);
                None
            }
            None => None,
        }
    }

    fn drop_session(&self, session_id: &str) {
        self.sessions
            .lock()
            .unwrap()
            .remove(&crate::dashboard::sha256_hex(session_id));
    }

    fn guard_locked<K: std::hash::Hash + Eq>(
        guard: &Mutex<HashMap<K, GuardEntry>>,
        key: &K,
    ) -> bool {
        let guard = guard.lock().unwrap();
        let now = Instant::now();
        match guard.get(key) {
            Some(entry) => entry.locked_until.map(|until| until > now).unwrap_or(false),
            // Full-locked fail-closed (lab.29 lane E
            // integrator): when every slot is locked, a new
            // key is treated as locked until a slot frees,
            // instead of being allowed with its failures
            // silently unrecorded. The scan only runs when
            // the map is at cap.
            None => {
                guard.len() >= GUARD_MAP_CAP
                    && guard
                        .values()
                        .all(|e| e.locked_until.map(|u| u > now).unwrap_or(false))
            }
        }
    }

    fn login_locked(&self, ip: IpAddr, username: &str) -> bool {
        Self::guard_locked(&self.login_guard, &ip)
            || Self::guard_locked(&self.login_guard_user, &username.to_string())
    }

    /// Returns false when a failure could not be recorded
    /// because its map was full-locked (counted fail-closed;
    /// the key is treated as locked by `guard_locked`).
    fn record_login_failure(&self, ip: IpAddr, username: &str) -> bool {
        let ip_recorded = Self::record_guard_failure(&self.login_guard, ip, self.login_policy);
        let user_recorded = Self::record_guard_failure(
            &self.login_guard_user,
            username.to_string(),
            self.login_policy,
        );
        ip_recorded && user_recorded
    }

    fn record_guard_failure<K: std::hash::Hash + Eq + Clone>(
        guard: &Mutex<HashMap<K, GuardEntry>>,
        key: K,
        policy: LoginPolicy,
    ) -> bool {
        let mut guard = guard.lock().unwrap();
        if !guard.contains_key(&key) && guard.len() >= GUARD_MAP_CAP {
            let now = Instant::now();
            let before = guard.len();
            guard.retain(|_, e| {
                e.locked_until.map(|u| u > now).unwrap_or(false)
                    || e.failures
                        .iter()
                        .any(|t| now.duration_since(*t) < policy.window)
            });
            note_guard_evicted(before - guard.len());
            // Evict non-locked entries in one batch (oldest
            // failure first, down to cap-1000 so churn is
            // amortised, not O(n^2)); never evict locked.
            if guard.len() >= GUARD_MAP_CAP {
                let mut candidates: Vec<(Option<Instant>, K)> = guard
                    .iter()
                    .filter(|(_, e)| e.locked_until.map(|u| u <= now).unwrap_or(true))
                    .map(|(k, e)| (e.failures.first().copied(), k.clone()))
                    .collect();
                candidates.sort_by_key(|(t, _)| *t);
                for (_, k) in candidates {
                    if guard.len() < GUARD_MAP_CAP - 999 {
                        break;
                    }
                    if guard.remove(&k).is_some() {
                        note_guard_evicted(1);
                    }
                }
                if guard.len() >= GUARD_MAP_CAP {
                    // Full-locked: counted, and `guard_locked`
                    // treats the new key as locked. Never a
                    // silent unrecorded failure.
                    note_guard_fail_closed();
                    return false;
                }
            }
        }
        let entry = guard.entry(key).or_default();
        let now = Instant::now();
        entry
            .failures
            .retain(|t| now.duration_since(*t) < policy.window);
        entry.failures.push(now);
        if entry.failures.len() as u32 >= policy.max_failures {
            let shift = entry.lock_level.min(10);
            let lock = policy
                .lock_base
                .checked_mul(1u32 << shift)
                .unwrap_or(policy.lock_max)
                .min(policy.lock_max);
            entry.locked_until = Some(now + lock);
            entry.lock_level = entry.lock_level.saturating_add(1);
            entry.failures.clear();
        }
        true
    }

    fn record_login_success(&self, ip: IpAddr, username: &str) {
        self.login_guard.lock().unwrap().remove(&ip);
        self.login_guard_user.lock().unwrap().remove(username);
    }

    /// Sliding-window admission: true when this attempt is within
    /// `max` events in `window` (and records it).
    fn admit<K: std::hash::Hash + Eq + Clone>(
        guard: &Mutex<HashMap<K, Vec<Instant>>>,
        key: K,
        max: usize,
        window: Duration,
    ) -> bool {
        let mut guard = guard.lock().unwrap();
        let now = Instant::now();
        if !guard.contains_key(&key) && guard.len() >= GUARD_MAP_CAP {
            let before = guard.len();
            guard.retain(|_, v| v.iter().any(|t| now.duration_since(*t) < window));
            note_guard_evicted(before - guard.len());
            // Evict non-refusing entries in one batch (count
            // below max, oldest activity first, down to
            // cap-1000 so churn is amortised); never evict an
            // entry that is currently refusing, or churn could
            // reset a victim's guard. All refusing -> refuse.
            if guard.len() >= GUARD_MAP_CAP {
                let mut candidates: Vec<(Option<Instant>, K)> = guard
                    .iter()
                    .filter(|(_, v)| {
                        v.iter()
                            .filter(|t| now.duration_since(**t) < window)
                            .count()
                            < max
                    })
                    .map(|(k, v)| (v.last().copied(), k.clone()))
                    .collect();
                candidates.sort_by_key(|(t, _)| *t);
                for (_, k) in candidates {
                    if guard.len() < GUARD_MAP_CAP - 999 {
                        break;
                    }
                    if guard.remove(&k).is_some() {
                        note_guard_evicted(1);
                    }
                }
                if guard.len() >= GUARD_MAP_CAP {
                    note_guard_fail_closed();
                    return false;
                }
            }
        }
        let entry = guard.entry(key).or_default();
        entry.retain(|t| now.duration_since(*t) < window);
        if entry.len() >= max {
            return false;
        }
        entry.push(now);
        true
    }
}

/// Who is acting, after store re-validation. `account_id` here is
/// the ONLY tenant key portal handlers may use.
struct Customer {
    username: String,
    account_id: String,
    csrf: String,
    suspended: bool,
    /// MFA enabled for this customer (store, re-read per request).
    mfa_enabled: bool,
    /// Half-authenticated (password ok, MFA code outstanding).
    mfa_pending: bool,
    mfa_verified_at: i64,
    /// Raw session id from the cookie, for rotation/drop. Never
    /// rendered or logged.
    session_id: String,
    email: Option<String>,
    email_verified: bool,
}

fn portal_cookie(dash: &DashboardState, session_id: &str) -> String {
    portal_cookie_ttl(dash, session_id, dash.session_ttl_secs())
}

fn portal_cookie_ttl(dash: &DashboardState, session_id: &str, max_age: u64) -> String {
    let mut cookie = format!(
        "tunnello_portal={session_id}; HttpOnly; SameSite=Strict; Path=/portal; Max-Age={max_age}"
    );
    if dash.cookie_secure() {
        cookie.push_str("; Secure");
    }
    cookie
}

fn cleared_portal_cookie(dash: &DashboardState) -> String {
    let mut cookie =
        "tunnello_portal=; HttpOnly; SameSite=Strict; Path=/portal; Max-Age=0".to_string();
    if dash.cookie_secure() {
        cookie.push_str("; Secure");
    }
    cookie
}

fn anon_csrf_cookie(dash: &DashboardState, value: &str) -> String {
    let mut cookie = format!(
        "tunnello_portal_csrf={value}; HttpOnly; SameSite=Strict; Path=/portal; Max-Age=600"
    );
    if dash.cookie_secure() {
        cookie.push_str("; Secure");
    }
    cookie
}

const PORTAL_NAV: [(&str, &str, &str, &str); 6] = [
    ("overview", "/portal/overview", "Tổng quan", "Chính"),
    ("tokens", "/portal/tokens", "Token", "Token"),
    ("domains", "/portal/domains", "Tên miền", "Miền"),
    ("quota", "/portal/quota", "Quota", "Quota"),
    ("abuse", "/portal/abuse", "Báo cáo lạm dụng", "Lạm"),
    ("security", "/portal/security", "Bảo mật", "MFA"),
];

fn layout(
    dash: &DashboardState,
    title: &str,
    active: &str,
    theme: &str,
    customer: &Customer,
    content: &str,
) -> String {
    let demo = if dash.demo_label() {
        " <span class=\"badge demo\">DEMO</span>"
    } else {
        ""
    };
    let mut nav = String::new();
    for (key, href, label, short) in PORTAL_NAV {
        let class = if key == active {
            " class=\"active\""
        } else {
            ""
        };
        nav.push_str(&format!(
            "<a{class} href=\"{href}\" aria-label=\"{label}\">\
             <span class=\"nav-full\">{label}</span>\
             <span class=\"nav-short\" aria-hidden=\"true\">{short}</span></a>"
        ));
    }
    let suspended = if customer.suspended {
        "<p class=\"alert danger\" role=\"alert\">Tài khoản của bạn đang bị khoá \
         bởi nhà vận hành: token đã ngừng hoạt động. Bạn vẫn xem được quota và \
         gửi báo cáo; hãy liên hệ nhà vận hành để được mở lại.</p>"
    } else {
        ""
    };
    let unverified = if customer.email_verified {
        ""
    } else {
        "<p class=\"alert warn\" role=\"status\" \
         style=\"background:var(--warn-bg);color:var(--warn)\">\
         Email của bạn chưa được xác minh. \
         Hãy mở link xác minh trong hộp thư (staging: thư mock do nhà vận hành \
         chuyển) hoặc gửi lại từ trang Tổng quan. Đặt lại mật khẩu qua email \
         chỉ hoạt động sau khi xác minh.</p>"
    };
    let body = format!(
        "<div class=\"shell\">\
         <aside class=\"sidebar\">\
         <p class=\"brand\">Tunnello{demo}</p>\
         <p class=\"muted small\" style=\"padding:0 8px\">Cổng khách hàng<br>\
         <strong>{}</strong></p>\
         <nav class=\"nav\" aria-label=\"Điều hướng cổng khách hàng\">{nav}</nav>\
         <div class=\"spacer\"></div>\
         <div class=\"theme-row\" aria-label=\"Giao diện\">\
         <a href=\"?theme=light\">Sáng</a><a href=\"?theme=dark\">Tối</a></div>\
         <div class=\"logout-row\"><form method=\"post\" action=\"/portal/logout\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <button class=\"btn\" type=\"submit\">Đăng xuất</button></form></div>\
         </aside>\
         <main class=\"main\">{suspended}{unverified}{content}</main></div>",
        esc(&customer.username),
        customer.csrf
    );
    page_shell(title, theme, &body)
}

fn notice_html(notice: &Option<(u16, String)>) -> String {
    match notice {
        Some((status, msg)) if *status >= 400 => {
            format!("<p class=\"alert danger\" role=\"alert\">{}</p>", esc(msg))
        }
        Some((_, msg)) => format!("<p class=\"alert ok\" role=\"status\">{}</p>", esc(msg)),
        None => String::new(),
    }
}

fn notice_status(notice: &Option<(u16, String)>) -> u16 {
    notice.as_ref().map(|(s, _)| *s).unwrap_or(200)
}

#[derive(Clone, Copy)]
enum AuthKind {
    Register,
    Login,
}

fn auth_page(
    dash: &DashboardState,
    theme: &str,
    kind: AuthKind,
    notice: Option<(u16, String)>,
) -> Response {
    let (title, heading, intro, action, submit, autocomplete, footer) = match kind {
        AuthKind::Register => (
            "Đăng ký cổng khách hàng",
            "Tạo tài khoản khách hàng",
            "Tài khoản riêng cho token, tên miền và quota của bạn. \
             Đây là cổng staging: chưa thu tiền; email được xác minh \
             bằng link gửi qua thư mock của nhà vận hành.",
            "/portal/register",
            "Đăng ký",
            "new-password",
            "<p class=\"muted small\">Đã có tài khoản? \
             <a href=\"/portal/login\">Đăng nhập</a></p>",
        ),
        AuthKind::Login => (
            "Đăng nhập cổng khách hàng",
            "Đăng nhập khách hàng",
            "Quản lý token, tên miền riêng và quota của riêng bạn.",
            "/portal/login",
            "Đăng nhập",
            "current-password",
            "<p class=\"muted small\">Chưa có tài khoản? \
             <a href=\"/portal/register\">Đăng ký</a>. \
             <a href=\"/portal/forgot\">Quên mật khẩu?</a></p>",
        ),
    };
    let anon_csrf = random_hex(32);
    let demo = if dash.demo_label() {
        " <span class=\"badge demo\">DEMO</span>"
    } else {
        ""
    };
    // Registration collects the mailbox that verification and
    // password reset will use; login never asks for it.
    let email_field = match kind {
        AuthKind::Register => {
            "<label for=\"email\">Email</label>\
             <input id=\"email\" name=\"email\" type=\"email\" \
             autocomplete=\"email\" autocapitalize=\"none\" spellcheck=\"false\" \
             maxlength=\"254\" required>\
             <p class=\"help\">Dùng để xác minh tài khoản và đặt lại mật khẩu. \
             Mỗi email chỉ gắn với một tài khoản.</p>"
        }
        AuthKind::Login => "",
    };
    let body = format!(
        "<main class=\"login-wrap\"><section class=\"card login-card\">\
         <p class=\"brand\">Tunnello{demo}</p>\
         <h1>{heading}</h1><p class=\"muted\">{intro}</p>{}\
         <form method=\"post\" action=\"{action}\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{anon_csrf}\">\
         <label for=\"username\">Tên đăng nhập</label>\
         <input id=\"username\" name=\"username\" type=\"text\" \
         autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" \
         maxlength=\"32\" required autofocus>\
         <p class=\"help\">3–32 ký tự: chữ thường, số, dấu chấm, gạch dưới, gạch nối.</p>\
         {email_field}\
         <label for=\"password\">Mật khẩu</label>\
         <input id=\"password\" name=\"password\" type=\"password\" \
         autocomplete=\"{autocomplete}\" required>\
         <p class=\"help\">Ít nhất {PORTAL_MIN_PASSWORD_CHARS} ký tự.</p>\
         <button class=\"btn primary block\" type=\"submit\">{submit}</button>\
         </form>{footer}</section></main>",
        notice_html(&notice)
    );
    Response::html(notice_status(&notice), page_shell(title, theme, &body))
        .with_header("Set-Cookie", anon_csrf_cookie(dash, &anon_csrf))
}

fn register_page(dash: &DashboardState, theme: &str, notice: Option<(u16, String)>) -> Response {
    auth_page(dash, theme, AuthKind::Register, notice)
}

fn login_page(dash: &DashboardState, theme: &str, notice: Option<(u16, String)>) -> Response {
    auth_page(dash, theme, AuthKind::Login, notice)
}

fn unavailable_page(dash: &DashboardState, theme: &str) -> Response {
    let _ = dash;
    Response::html(
        503,
        page_shell(
            "Cổng khách hàng chưa sẵn sàng",
            theme,
            "<main class=\"login-wrap\"><section class=\"card login-card\">\
             <p class=\"brand\">Tunnello</p>\
             <h1>Cổng khách hàng chưa sẵn sàng</h1>\
             <p class=\"muted\">Broker này chưa cấu hình kho dữ liệu cho cổng \
             khách hàng. Hãy thử lại sau hoặc liên hệ nhà vận hành.</p>\
             </section></main>",
        ),
    )
}

fn check_anon_csrf(req: &Request) -> bool {
    let cookie = req.cookie("tunnello_portal_csrf").unwrap_or_default();
    let form = req.form.get("csrf").map(|s| s.as_str()).unwrap_or("");
    !cookie.is_empty() && ct_eq(&cookie, form)
}

/// Resolve + re-validate the portal session against the store.
/// Any mismatch (disabled, generation moved, account gone) kills
/// the session and reads as signed-out.
fn current_customer(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
) -> Option<Customer> {
    let session_id = req.cookie("tunnello_portal")?;
    let (csrf, username, _account_id, generation, mfa_pending, mfa_verified_at) =
        dash.portal.session(&session_id)?;
    let store = state.store()?;
    let customer = store.get_portal_customer(&username).ok().flatten()?;
    if customer.disabled_at.is_some() || customer.session_generation != generation {
        dash.portal.drop_session(&session_id);
        return None;
    }
    let account = store.get_account(&customer.account_id).ok().flatten()?;
    // MFA state is re-read every request and fails closed: a store
    // error / tenant mismatch kills the session instead of
    // downgrading to single-factor. A full session minted before
    // MFA was enabled (no MFA proof) is refused; a pending session
    // whose MFA was disabled meanwhile is refused too.
    let mfa = match portal_mfa_status(store, &customer.username, &customer.account_id) {
        Ok(status) => status,
        Err(_) => {
            dash.portal.drop_session(&session_id);
            return None;
        }
    };
    if (mfa.enabled && !mfa_pending && mfa_verified_at == 0) || (!mfa.enabled && mfa_pending) {
        dash.portal.drop_session(&session_id);
        return None;
    }
    Some(Customer {
        username: customer.username,
        account_id: customer.account_id,
        csrf,
        suspended: account.status == AccountStatus::Suspended,
        mfa_enabled: mfa.enabled,
        mfa_pending,
        mfa_verified_at,
        session_id,
        email_verified: customer.email_verified_at.is_some(),
        email: customer.email,
    })
}

/// Entry point from the dashboard dispatcher for every `/portal*`
/// path. Only called when the portal is enabled.
pub(crate) async fn handle_portal(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: Request,
) -> Response {
    let theme = req.theme();
    if state.store().is_none() {
        return unavailable_page(dash, theme);
    }
    if !PORTAL_ROUTES.contains(&(req.method.as_str(), req.path.as_str())) {
        return Response::html(
            404,
            page_shell(
                "Không tìm thấy trang",
                theme,
                "<main class=\"login-wrap\"><section class=\"card login-card\">\
                 <p class=\"brand\">Tunnello</p><h1>Trang này không tồn tại</h1>\
                 <p class=\"muted\">Đường dẫn có thể đã cũ.</p>\
                 <p><a class=\"btn primary\" href=\"/portal\">Về cổng khách hàng</a></p>\
                 </section></main>",
            ),
        );
    }
    // Public set is exactly signup/login (see is_public); the
    // root redirect and everything else resolve a session first.
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/portal") => match current_customer(state, dash, &req) {
            Some(c) if c.mfa_pending => Response::redirect("/portal/mfa/challenge"),
            Some(_) => Response::redirect("/portal/overview"),
            None => Response::redirect("/portal/login"),
        },
        ("GET", "/portal/register") if is_public(&req.method, &req.path) => {
            register_page(dash, theme, None)
        }
        ("POST", "/portal/register") => register_post(state, dash, &req, theme).await,
        ("GET", "/portal/login") => match current_customer(state, dash, &req) {
            Some(c) if c.mfa_pending => Response::redirect("/portal/mfa/challenge"),
            Some(_) => Response::redirect("/portal/overview"),
            None => login_page(dash, theme, None),
        },
        ("POST", "/portal/login") => login_post(state, dash, &req, theme).await,
        ("GET", "/portal/forgot") => forgot_page(dash, theme, None),
        ("POST", "/portal/forgot") => forgot_post(state, dash, &req, theme),
        ("GET", "/portal/verify") => verify_page(
            dash,
            theme,
            req.query.get("token").map(|s| s.as_str()),
            None,
        ),
        ("POST", "/portal/verify") => verify_post(state, dash, &req, theme),
        ("GET", "/portal/reset") => reset_page(
            dash,
            theme,
            req.query.get("token").map(|s| s.as_str()),
            None,
        ),
        ("POST", "/portal/reset") => reset_post(state, dash, &req, theme).await,
        _ => {
            let Some(customer) = current_customer(state, dash, &req) else {
                return Response::redirect("/portal/login");
            };
            if req.method == "POST" {
                let presented = req.form.get("csrf").map(|s| s.as_str()).unwrap_or("");
                if !ct_eq(presented, &customer.csrf) {
                    return Response::html(
                        403,
                        layout(
                            dash,
                            "Không thực hiện được",
                            "",
                            theme,
                            &customer,
                            "<section class=\"card narrow\"><h2>Phiên làm việc đã thay đổi</h2>\
                             <p>Yêu cầu thiếu mã xác nhận của phiên nên đã bị chặn để \
                             bảo vệ tài khoản của bạn. Hãy tải lại trang rồi thử lại.</p>\
                             <p><a class=\"btn primary\" href=\"/portal/overview\">Về Tổng quan</a></p></section>",
                        ),
                    );
                }
            }
            // Half-authenticated sessions reach only the MFA
            // challenge (+ logout above the match would be too
            // late: logout is a match arm, allowed explicitly).
            if customer.mfa_pending
                && !matches!(
                    (req.method.as_str(), req.path.as_str()),
                    ("GET", "/portal/mfa/challenge")
                        | ("POST", "/portal/mfa/challenge")
                        | ("POST", "/portal/passkey/auth/start")
                        | ("POST", "/portal/passkey/auth/finish")
                        | ("POST", "/portal/logout")
                )
            {
                return Response::redirect("/portal/mfa/challenge");
            }
            // Step-up: sensitive mutations need a fresh MFA proof
            // when MFA is enabled. Disable/regenerate are exempt
            // here because they themselves require password+code.
            if step_up_required(&customer, &req.method, &req.path, now_unix_secs()) {
                let next = if req.path.starts_with("/portal/domains") {
                    "/portal/domains"
                } else {
                    "/portal/tokens"
                };
                return Response::redirect(&format!("/portal/mfa/step-up?next={next}"));
            }
            let resp = match (req.method.as_str(), req.path.as_str()) {
                ("POST", "/portal/logout") => {
                    if let Some(id) = req.cookie("tunnello_portal") {
                        dash.portal.drop_session(&id);
                        dash.portal
                            .passkey_ceremonies
                            .drop_session(&crate::dashboard::sha256_hex(&id));
                    }
                    state.audit("portal_logout", None, "via=portal");
                    Response::redirect("/portal/login")
                        .with_header("Set-Cookie", cleared_portal_cookie(dash))
                }
                ("GET", "/portal/overview") => overview_page(state, dash, theme, &customer, None),
                ("POST", "/portal/email") => email_change(state, dash, &req, theme, &customer),
                ("POST", "/portal/email/resend") => {
                    email_resend(state, dash, &req, theme, &customer)
                }
                ("GET", "/portal/tokens") => tokens_page(state, dash, theme, &customer, None),
                ("POST", "/portal/tokens/create") => {
                    token_create(state, dash, &req, theme, &customer)
                }
                ("POST", "/portal/tokens/revoke") => {
                    token_revoke(state, dash, &req, theme, &customer)
                }
                ("GET", "/portal/domains") => domains_page(state, dash, theme, &customer, None),
                ("POST", "/portal/domains/create") => {
                    domain_create(state, dash, &req, theme, &customer)
                }
                ("POST", "/portal/domains/verify") => {
                    domain_verify(state, dash, &req, theme, &customer).await
                }
                ("POST", "/portal/domains/revoke") => {
                    domain_revoke(state, dash, &req, theme, &customer)
                }
                ("GET", "/portal/quota") => quota_page(state, dash, theme, &customer),
                ("GET", "/portal/abuse") => abuse_page(dash, theme, &customer, None),
                ("POST", "/portal/abuse/report") => {
                    abuse_report(state, dash, &req, theme, &customer)
                }
                ("GET", "/portal/security") => {
                    security_page(state, dash, theme, &customer, None, "")
                }
                ("POST", "/portal/mfa/enroll") => {
                    mfa_enroll_post(state, dash, &req, theme, &customer).await
                }
                ("POST", "/portal/mfa/confirm") => {
                    mfa_confirm_post(state, dash, &req, theme, &customer)
                }
                ("POST", "/portal/mfa/cancel") => mfa_cancel_post(state, dash, theme, &customer),
                ("GET", "/portal/mfa/challenge") => {
                    if customer.mfa_pending {
                        mfa_challenge_page(state, dash, theme, &customer, None)
                    } else {
                        Response::redirect("/portal/overview")
                    }
                }
                ("POST", "/portal/mfa/challenge") => {
                    mfa_challenge_post(state, dash, &req, theme, &customer)
                }
                ("GET", "/portal/mfa/step-up") => mfa_step_up_page(
                    state,
                    dash,
                    theme,
                    &customer,
                    step_up_next(req.query.get("next")),
                    None,
                ),
                ("POST", "/portal/mfa/step-up") => {
                    mfa_step_up_post(state, dash, &req, theme, &customer)
                }
                ("POST", "/portal/mfa/disable") => {
                    mfa_disable_post(state, dash, &req, theme, &customer).await
                }
                ("POST", "/portal/mfa/recovery/regenerate") => {
                    mfa_regenerate_post(state, dash, &req, theme, &customer).await
                }
                ("POST", "/portal/passkey/register/start") => {
                    passkey_register_start(state, dash, &req, theme, &customer).await
                }
                ("POST", "/portal/passkey/register/finish") => {
                    passkey_register_finish(state, dash, &req, &customer)
                }
                ("POST", "/portal/passkey/auth/start") => {
                    passkey_auth_start(state, dash, &customer)
                }
                ("POST", "/portal/passkey/auth/finish") => {
                    passkey_auth_finish(state, dash, &req, &customer)
                }
                ("POST", "/portal/passkey/revoke") => {
                    passkey_revoke_post(state, dash, &req, theme, &customer).await
                }
                _ => Response::redirect("/portal/overview"),
            };
            if req.method == "POST" && req.path != "/portal/logout" {
                // Audit: route + status only, never form values,
                // username or account identity.
                state.audit(
                    "portal_action",
                    None,
                    &format!("route={} {} status={}", req.method, req.path, resp.status()),
                );
            }
            resp
        }
    }
}

async fn register_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
) -> Response {
    if !check_anon_csrf(req) {
        return register_page(
            dash,
            theme,
            Some((403, "Phiên đăng ký đã hết hạn. Hãy thử lại.".into())),
        );
    }
    if !PortalState::admit(
        &dash.portal.register_guard,
        req.peer.ip(),
        PORTAL_REGISTER_MAX_PER_HOUR,
        Duration::from_secs(3600),
    ) {
        state.audit("portal_register_rate_limited", None, "via=portal");
        return register_page(
            dash,
            theme,
            Some((
                429,
                "Đăng ký quá nhiều lần từ địa chỉ này. Hãy đợi một lúc rồi thử lại.".into(),
            )),
        )
        .with_header("Retry-After", "3600".to_string());
    }
    let username = req
        .form
        .get("username")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let password = req.form.get("password").cloned().unwrap_or_default();
    // Format errors reveal nothing about existing accounts.
    if !valid_username(&username) || username == crate::rbac::BOOTSTRAP_OWNER {
        return register_page(
            dash,
            theme,
            Some((
                400,
                "Tên đăng nhập cần 3–32 ký tự: chữ thường, số, dấu chấm, gạch dưới, gạch nối."
                    .into(),
            )),
        );
    }
    // Email format errors reveal nothing about existing accounts.
    let Some(email) = req
        .form
        .get("email")
        .and_then(|raw| normalize_portal_email(raw))
    else {
        return register_page(
            dash,
            theme,
            Some((
                400,
                "Email chưa hợp lệ. Hãy kiểm tra lại địa chỉ email.".into(),
            )),
        );
    };
    if password.chars().count() < PORTAL_MIN_PASSWORD_CHARS {
        return register_page(
            dash,
            theme,
            Some((
                400,
                format!("Mật khẩu cần ít nhất {PORTAL_MIN_PASSWORD_CHARS} ký tự."),
            )),
        );
    }
    // Hash BEFORE knowing whether the name is taken, through the
    // shared gate: duplicate and fresh signups cost the same work
    // and get the same answer below (anti-enumeration).
    let hash = match dash
        .argon2_gate()
        .run(move || hash_admin_password(&password))
        .await
    {
        Ok(Ok(hash)) => hash,
        Ok(Err(_)) => {
            return register_page(
                dash,
                theme,
                Some((400, "Mật khẩu chưa hợp lệ. Hãy thử mật khẩu khác.".into())),
            )
        }
        Err(GateBusy) => {
            state.audit("portal_register_argon2_busy", None, "via=portal");
            return register_page(
                dash,
                theme,
                Some((
                    429,
                    "Hệ thống đang bận. Hãy đợi vài giây rồi thử lại.".into(),
                )),
            )
            .with_header("Retry-After", "2".to_string());
        }
    };
    let Some(store) = state.store() else {
        return unavailable_page(dash, theme);
    };
    match store.create_portal_customer_with_email(
        &username,
        &hash,
        Some(&email),
        Some(PORTAL_ACCOUNT_MONTHLY_BYTES),
        Some(PORTAL_ACCOUNT_MAX_SESSIONS),
    ) {
        // Fresh or duplicate (username or email): identical page,
        // no auto-login. Only a fresh account gets a verify mail —
        // a duplicate must never mail the existing mailbox
        // (enumeration + mail-bomb). The legitimate owner simply
        // signs in.
        Ok(created) => {
            if created.is_some() {
                // The registration mail counts toward the shared
                // per-mailbox cap (lab.6 pentest: otherwise an
                // attacker who registers a victim's address, logs
                // in unverified and resends gets 4 mails/hour to
                // that mailbox instead of the documented 3). A
                // capped mailbox still gets the identical page;
                // the owner can resend once the window slides.
                let admitted = PortalState::admit(
                    &dash.portal.mail_guard_email,
                    crate::dashboard::sha256_hex(&email),
                    PORTAL_EMAIL_MAX_PER_HOUR,
                    Duration::from_secs(3600),
                );
                if admitted {
                    issue_and_mail(state, dash, &username, &email, PortalEmailTokenKind::Verify);
                }
            } else {
                // Same token-minting work shape as the fresh path.
                let _ = crate::dashboard::sha256_hex(&random_hex(32));
            }
            login_page(
                dash,
                theme,
                Some((
                    200,
                    "Nếu thông tin hợp lệ, tài khoản đã sẵn sàng. Hãy đăng nhập bằng \
                 tên và mật khẩu bạn vừa chọn. Hãy xác minh email bằng \
                 link trong hộp thư của bạn."
                        .into(),
                )),
            )
        }
        Err(_) => register_page(
            dash,
            theme,
            Some((
                500,
                "Chưa đăng ký được lúc này. Hãy thử lại sau ít phút.".into(),
            )),
        ),
    }
}

async fn login_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
) -> Response {
    if !check_anon_csrf(req) {
        return login_page(
            dash,
            theme,
            Some((403, "Phiên đăng nhập đã hết hạn. Hãy thử lại.".into())),
        );
    }
    let username = req
        .form
        .get("username")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if dash.portal.login_locked(req.peer.ip(), &username) {
        state.audit("portal_login_lockout", None, "via=portal");
        return login_page(
            dash,
            theme,
            Some((
                429,
                "Đăng nhập sai nhiều lần. Hãy đợi một lúc rồi thử lại.".into(),
            )),
        );
    }
    let password = req.form.get("password").cloned().unwrap_or_default();
    let customer = state
        .store()
        .and_then(|store| store.get_portal_customer(&username).ok().flatten())
        .filter(|c| c.disabled_at.is_none());
    let phc = customer
        .as_ref()
        .map(|c| c.password_hash.clone())
        .unwrap_or_else(|| dash.portal.dummy_hash.clone());
    let ok = match dash
        .argon2_gate()
        .run(move || verify_admin_password(&phc, &password))
        .await
    {
        Ok(ok) => ok,
        Err(GateBusy) => {
            state.audit("portal_login_argon2_busy", None, "via=portal");
            return login_page(
                dash,
                theme,
                Some((
                    429,
                    "Hệ thống đang bận xác thực đăng nhập. Hãy đợi vài giây rồi thử lại.".into(),
                )),
            )
            .with_header("Retry-After", "2".to_string());
        }
    };
    let Some(customer) = customer.filter(|_| ok) else {
        dash.portal.record_login_failure(req.peer.ip(), &username);
        return login_page(
            dash,
            theme,
            Some((
                401,
                "Mật khẩu chưa đúng, hoặc tên đăng nhập chưa đúng. Hãy thử lại.".into(),
            )),
        );
    };
    // MFA (lab.6): password alone mints only a short-lived pending
    // session that can reach the challenge. Missing operator key
    // or a store error fails closed — never a silent downgrade.
    let mfa_enabled = match state
        .store()
        .map(|store| portal_mfa_status(store, &customer.username, &customer.account_id))
    {
        Some(Ok(status)) => status.enabled,
        _ => {
            state.audit("portal_mfa_status_unavailable", None, "via=portal");
            return login_page(
                dash,
                theme,
                Some((
                    503,
                    "Đăng nhập tạm thời không dùng được. Hãy thử lại sau.".into(),
                )),
            );
        }
    };
    if mfa_enabled && dash.portal_mfa_key().is_none() {
        state.audit("portal_mfa_key_unavailable", None, "via=portal");
        return login_page(
            dash,
            theme,
            Some((
                503,
                "Xác thực hai lớp tạm thời không dùng được. Hãy liên hệ nhà vận hành.".into(),
            )),
        );
    }
    // Fixation-proof: any pre-login portal session id dies here.
    if let Some(old) = req.cookie("tunnello_portal") {
        dash.portal.drop_session(&old);
    }
    if mfa_enabled {
        // Login guards clear only after the MFA proof (challenge
        // handler), so password-only brute force stays throttled.
        let session_id =
            dash.portal
                .mint_session_mfa(&customer, PORTAL_MFA_PENDING_TTL_SECS, true, 0);
        state.audit("portal_login_mfa_pending", None, "via=portal");
        return Response::redirect("/portal/mfa/challenge").with_header(
            "Set-Cookie",
            portal_cookie_ttl(dash, &session_id, PORTAL_MFA_PENDING_TTL_SECS as u64),
        );
    }
    dash.portal.record_login_success(req.peer.ip(), &username);
    let session_id = dash
        .portal
        .mint_session(&customer, dash.session_ttl_secs() as i64);
    state.audit("portal_login", None, "via=portal");
    Response::redirect("/portal/overview")
        .with_header("Set-Cookie", portal_cookie(dash, &session_id))
}

// -- Lab.6 email verification + password reset (mock mail) --------
//
// Anti-enumeration contract: the forgot-password response is the
// same page, status and notice for a known verified mailbox, an
// unknown address, an unverified/disabled account, a malformed
// address and a rate-limited request; mail is issued only in the
// first case. Registration duplicates send no mail. Verify/reset
// links never consume on GET (mail scanners prefetch links), the
// POST is CSRF-bound, and every token failure — unknown, expired,
// replayed, wrong kind — shows one generic message.

/// Mint a 256-bit single-use token, store only its SHA-256, and
/// hand the raw token to the mock mailer. Issuance eligibility
/// (exists / enabled / verified-for-reset) is enforced in the
/// store; `false` here means nothing was issued or mailed. The
/// mail write runs detached so a slow local outbox cannot change
/// the response timing shape, and a mock failure is audited
/// without any identity.
fn issue_and_mail(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    username: &str,
    email: &str,
    kind: PortalEmailTokenKind,
) -> bool {
    let token = random_hex(32);
    let token_hash = crate::dashboard::sha256_hex(&token);
    let ttl = match kind {
        PortalEmailTokenKind::Verify => PORTAL_EMAIL_VERIFY_TTL_SECS,
        PortalEmailTokenKind::Reset => PORTAL_PASSWORD_RESET_TTL_SECS,
    };
    let issued = state
        .store()
        .map(|store| {
            store
                .issue_portal_email_token(username, kind, &token_hash, ttl, now_unix_secs())
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if !issued {
        return false;
    }
    // Path-only link: never reflect the request Host header into
    // mail (host-header injection), the staging operator/customer
    // prefixes their own portal origin.
    let mail = match kind {
        PortalEmailTokenKind::Verify => OutboundMail {
            to: email.to_string(),
            subject: "Xác minh email Tunnello".to_string(),
            body: format!(
                "Xin chào,\n\n\
                 Hãy xác minh email cho tài khoản cổng khách hàng Tunnello \
                 bằng cách mở đường dẫn sau trên cổng khách hàng của bạn \
                 và bấm xác nhận (link dùng một lần, hết hạn sau 12 giờ):\n\n\
                 /portal/verify?token={token}\n\n\
                 Nếu bạn không đăng ký tài khoản này, hãy bỏ qua thư này. \
                 Đây là thư staging (mock) do nhà vận hành chuyển tay."
            ),
        },
        PortalEmailTokenKind::Reset => OutboundMail {
            to: email.to_string(),
            subject: "Đặt lại mật khẩu Tunnello".to_string(),
            body: format!(
                "Xin chào,\n\n\
                 Có yêu cầu đặt lại mật khẩu cho tài khoản cổng khách hàng \
                 Tunnello gắn với email này. Mở đường dẫn sau trên cổng \
                 khách hàng của bạn và chọn mật khẩu mới (link dùng một \
                 lần, hết hạn sau 30 phút; mọi phiên đăng nhập hiện tại \
                 sẽ bị đăng xuất):\n\n\
                 /portal/reset?token={token}\n\n\
                 Nếu bạn không yêu cầu, hãy bỏ qua thư này — mật khẩu \
                 hiện tại vẫn nguyên. Đây là thư staging (mock) do nhà \
                 vận hành chuyển tay."
            ),
        },
    };
    let mailer = dash.portal.mailer.clone();
    let state = state.clone();
    let permit = match dash.portal.mail_send_semaphore.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            state.audit("portal_mail_mock_failed", None, "via=portal gate_full");
            return false;
        }
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if mailer.send(mail).is_err() {
            state.audit("portal_mail_mock_failed", None, "via=portal");
        }
    });
    true
}

/// Shared shell for the public email pages (forgot/verify/reset).
fn email_page(
    dash: &DashboardState,
    theme: &str,
    title: &str,
    heading: &str,
    intro: &str,
    notice: Option<(u16, String)>,
    form_html: &str,
) -> Response {
    let demo = if dash.demo_label() {
        " <span class=\"badge demo\">DEMO</span>"
    } else {
        ""
    };
    let body = format!(
        "<main class=\"login-wrap\"><section class=\"card login-card\">\
         <p class=\"brand\">Tunnello{demo}</p>\
         <h1>{heading}</h1><p class=\"muted\">{intro}</p>{}\
         {form_html}\
         <p class=\"muted small\"><a href=\"/portal/login\">Đăng nhập</a> · \
         <a href=\"/portal/register\">Đăng ký</a></p>\
         </section></main>",
        notice_html(&notice)
    );
    Response::html(notice_status(&notice), page_shell(title, theme, &body))
}

fn forgot_page(dash: &DashboardState, theme: &str, notice: Option<(u16, String)>) -> Response {
    let anon_csrf = random_hex(32);
    let form = format!(
        "<form method=\"post\" action=\"/portal/forgot\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{anon_csrf}\">\
         <label for=\"email\">Email đã xác minh</label>\
         <input id=\"email\" name=\"email\" type=\"email\" \
         autocomplete=\"email\" autocapitalize=\"none\" spellcheck=\"false\" \
         maxlength=\"254\" required autofocus>\
         <p class=\"help\">Chúng tôi sẽ gửi link đặt lại mật khẩu tới email \
         này nếu nó gắn với một tài khoản đã xác minh.</p>\
         <button class=\"btn primary block\" type=\"submit\">Gửi link đặt lại</button>\
         </form>"
    );
    email_page(
        dash,
        theme,
        "Quên mật khẩu cổng khách hàng",
        "Quên mật khẩu?",
        "Nhập email bạn đã xác minh khi đăng ký.",
        notice,
        &form,
    )
    .with_header("Set-Cookie", anon_csrf_cookie(dash, &anon_csrf))
}

fn forgot_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
) -> Response {
    if !check_anon_csrf(req) {
        return forgot_page(
            dash,
            theme,
            Some((403, "Phiên yêu cầu đã hết hạn. Hãy thử lại.".into())),
        );
    }
    // One identical answer for every outcome below. The guards
    // count unknown/malformed addresses exactly like known ones,
    // keyed by address hash, so neither the response nor the
    // rate-limit behaviour can enumerate accounts.
    let raw = req.form.get("email").cloned().unwrap_or_default();
    let normalized = normalize_portal_email(&raw);
    let guard_source = normalized
        .clone()
        .unwrap_or_else(|| raw.trim().to_ascii_lowercase());
    let guard_key = crate::dashboard::sha256_hex(&guard_source);
    let admitted_ip = PortalState::admit(
        &dash.portal.mail_guard_ip,
        req.peer.ip(),
        PORTAL_REGISTER_MAX_PER_HOUR,
        Duration::from_secs(3600),
    );
    let admitted_email = PortalState::admit(
        &dash.portal.mail_guard_email,
        guard_key,
        PORTAL_EMAIL_MAX_PER_HOUR,
        Duration::from_secs(3600),
    );
    state.audit("portal_password_reset_requested", None, "via=portal");
    if admitted_ip && admitted_email {
        if let Some(email) = &normalized {
            if let Some(customer) = state
                .store()
                .and_then(|store| store.get_portal_customer_by_email(email).ok().flatten())
            {
                // Store re-checks enabled + verified; an unverified
                // or disabled account issues nothing.
                issue_and_mail(
                    state,
                    dash,
                    &customer.username,
                    email,
                    PortalEmailTokenKind::Reset,
                );
            } else {
                let _ = crate::dashboard::sha256_hex(&random_hex(32));
            }
        }
    }
    forgot_page(
        dash,
        theme,
        Some((
            200,
            "Nếu email này gắn với một tài khoản đã xác minh, link đặt lại \
             mật khẩu đã được gửi. Hãy kiểm tra hộp thư của bạn."
                .into(),
        )),
    )
}

fn verify_page(
    dash: &DashboardState,
    theme: &str,
    token: Option<&str>,
    notice: Option<(u16, String)>,
) -> Response {
    let anon_csrf = random_hex(32);
    // GET never consumes or validates the token (prefetch-safe,
    // no validity oracle): the customer confirms with a POST.
    let form = format!(
        "<form method=\"post\" action=\"/portal/verify\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{anon_csrf}\">\
         <input type=\"hidden\" name=\"token\" value=\"{}\">\
         <button class=\"btn primary block\" type=\"submit\">Xác minh email</button>\
         </form>",
        esc(token.unwrap_or_default())
    );
    email_page(
        dash,
        theme,
        "Xác minh email cổng khách hàng",
        "Xác minh email",
        "Bấm nút dưới đây để xác nhận đây là hộp thư của bạn. \
         Link dùng một lần và hết hạn sau 12 giờ.",
        notice,
        &form,
    )
    .with_header("Set-Cookie", anon_csrf_cookie(dash, &anon_csrf))
}

fn token_submit_admitted(dash: &DashboardState, req: &Request) -> bool {
    PortalState::admit(
        &dash.portal.token_submit_guard,
        req.peer.ip(),
        PORTAL_EMAIL_TOKEN_SUBMIT_MAX_PER_HOUR,
        Duration::from_secs(3600),
    )
}

/// A presented token is well-formed only as 64 lowercase hex
/// (256-bit). Malformed shapes take the same generic failure as
/// unknown/expired/replayed tokens.
fn presented_token_hash(req: &Request) -> Option<String> {
    let token = req.form.get("token")?.trim();
    let ok = token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    ok.then(|| crate::dashboard::sha256_hex(token))
}

fn verify_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
) -> Response {
    if !check_anon_csrf(req) {
        return verify_page(
            dash,
            theme,
            req.form.get("token").map(|s| s.as_str()),
            Some((
                403,
                "Phiên xác minh đã hết hạn. Hãy mở lại link trong thư.".into(),
            )),
        );
    }
    let consumed = token_submit_admitted(dash, req)
        && presented_token_hash(req)
            .and_then(|hash| {
                state.store().map(|store| {
                    store
                        .consume_portal_email_verify(&hash, now_unix_secs())
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);
    if consumed {
        login_page(
            dash,
            theme,
            Some((
                200,
                "Email đã được xác minh. Hãy đăng nhập để tiếp tục.".into(),
            )),
        )
    } else {
        state.audit("portal_email_verify_failed", None, "via=portal");
        verify_page(
            dash,
            theme,
            None,
            Some((
                400,
                "Link xác minh không còn hiệu lực. Hãy đăng nhập và gửi lại \
                 link mới từ trang Tổng quan."
                    .into(),
            )),
        )
    }
}

fn reset_page(
    dash: &DashboardState,
    theme: &str,
    token: Option<&str>,
    notice: Option<(u16, String)>,
) -> Response {
    let anon_csrf = random_hex(32);
    let form = format!(
        "<form method=\"post\" action=\"/portal/reset\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{anon_csrf}\">\
         <input type=\"hidden\" name=\"token\" value=\"{}\">\
         <label for=\"password\">Mật khẩu mới</label>\
         <input id=\"password\" name=\"password\" type=\"password\" \
         autocomplete=\"new-password\" required autofocus>\
         <p class=\"help\">Ít nhất {PORTAL_MIN_PASSWORD_CHARS} ký tự. \
         Đặt lại xong, mọi phiên đăng nhập hiện tại sẽ bị đăng xuất.</p>\
         <button class=\"btn primary block\" type=\"submit\">Đặt mật khẩu mới</button>\
         </form>",
        esc(token.unwrap_or_default())
    );
    email_page(
        dash,
        theme,
        "Đặt lại mật khẩu cổng khách hàng",
        "Đặt lại mật khẩu",
        "Chọn mật khẩu mới cho tài khoản của bạn. Link dùng một lần \
         và hết hạn sau 30 phút.",
        notice,
        &form,
    )
    .with_header("Set-Cookie", anon_csrf_cookie(dash, &anon_csrf))
}

async fn reset_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
) -> Response {
    if !check_anon_csrf(req) {
        return reset_page(
            dash,
            theme,
            req.form.get("token").map(|s| s.as_str()),
            Some((
                403,
                "Phiên đặt lại đã hết hạn. Hãy mở lại link trong thư.".into(),
            )),
        );
    }
    let password = req.form.get("password").cloned().unwrap_or_default();
    // Format first: a too-short password must not burn the token.
    if password.chars().count() < PORTAL_MIN_PASSWORD_CHARS {
        return reset_page(
            dash,
            theme,
            req.form.get("token").map(|s| s.as_str()),
            Some((
                400,
                format!("Mật khẩu cần ít nhất {PORTAL_MIN_PASSWORD_CHARS} ký tự."),
            )),
        );
    }
    if !token_submit_admitted(dash, req) {
        state.audit("portal_password_reset_failed", None, "via=portal");
        return reset_page(
            dash,
            theme,
            None,
            Some((
                400,
                "Link đặt lại không còn hiệu lực. Hãy yêu cầu link mới.".into(),
            )),
        );
    }
    // Hash before knowing whether the token is live, through the
    // shared gate: live and dead links cost the same Argon2 work.
    let hash = match dash
        .argon2_gate()
        .run(move || hash_admin_password(&password))
        .await
    {
        Ok(Ok(hash)) => hash,
        Ok(Err(_)) => {
            return reset_page(
                dash,
                theme,
                req.form.get("token").map(|s| s.as_str()),
                Some((400, "Mật khẩu chưa hợp lệ. Hãy thử mật khẩu khác.".into())),
            )
        }
        Err(GateBusy) => {
            state.audit("portal_password_reset_argon2_busy", None, "via=portal");
            return reset_page(
                dash,
                theme,
                req.form.get("token").map(|s| s.as_str()),
                Some((
                    429,
                    "Hệ thống đang bận. Hãy đợi vài giây rồi thử lại.".into(),
                )),
            )
            .with_header("Retry-After", "2".to_string());
        }
    };
    let consumed = presented_token_hash(req)
        .and_then(|token_hash| {
            state.store().map(|store| {
                store
                    .consume_portal_password_reset(&token_hash, &hash, now_unix_secs())
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false);
    if consumed {
        // The store bumped the session generation: every live
        // portal session (including any on this browser) is dead.
        login_page(
            dash,
            theme,
            Some((
                200,
                "Mật khẩu đã được đặt lại. Hãy đăng nhập bằng mật khẩu mới.".into(),
            )),
        )
        .with_header("Set-Cookie", cleared_portal_cookie(dash))
    } else {
        state.audit("portal_password_reset_failed", None, "via=portal");
        reset_page(
            dash,
            theme,
            None,
            Some((
                400,
                "Link đặt lại không còn hiệu lực. Hãy yêu cầu link mới.".into(),
            )),
        )
    }
}

/// Logged-in: set/change the mailbox. Changing resets
/// verification and kills outstanding links (store-enforced);
/// a fresh verify mail goes to the new address.
fn email_change(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let Some(email) = req
        .form
        .get("email")
        .and_then(|raw| normalize_portal_email(raw))
    else {
        return overview_page(
            state,
            dash,
            theme,
            customer,
            Some((
                400,
                "Email chưa hợp lệ. Hãy kiểm tra lại địa chỉ email.".into(),
            )),
        );
    };
    if customer.email.as_deref() == Some(email.as_str()) {
        return overview_page(
            state,
            dash,
            theme,
            customer,
            Some((200, "Email của bạn giữ nguyên như hiện tại.".into())),
        );
    }
    let admitted_customer = PortalState::admit(
        &dash.portal.resend_guard,
        customer.username.clone(),
        PORTAL_EMAIL_RESEND_MAX_PER_HOUR,
        Duration::from_secs(3600),
    );
    let admitted_email = PortalState::admit(
        &dash.portal.mail_guard_email,
        crate::dashboard::sha256_hex(&email),
        PORTAL_EMAIL_MAX_PER_HOUR,
        Duration::from_secs(3600),
    );
    if !admitted_customer || !admitted_email {
        return overview_page(
            state,
            dash,
            theme,
            customer,
            Some((
                429,
                "Bạn đổi/gửi lại email quá nhiều lần. Hãy đợi một lúc rồi thử lại.".into(),
            )),
        )
        .with_header("Retry-After", "3600".to_string());
    }
    let changed = state
        .store()
        .map(|store| {
            store
                .set_portal_customer_email(&customer.username, &email)
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if !changed {
        // Unknown customer and another customer's mailbox read
        // the same to a logged-in prober.
        return overview_page(
            state,
            dash,
            theme,
            customer,
            Some((
                400,
                "Email này chưa dùng được. Hãy thử địa chỉ khác.".into(),
            )),
        );
    }
    issue_and_mail(
        state,
        dash,
        &customer.username,
        &email,
        PortalEmailTokenKind::Verify,
    );
    // Re-read so the page shows the new unverified state.
    let refreshed = Customer {
        username: customer.username.clone(),
        account_id: customer.account_id.clone(),
        csrf: customer.csrf.clone(),
        suspended: customer.suspended,
        mfa_enabled: customer.mfa_enabled,
        mfa_pending: customer.mfa_pending,
        mfa_verified_at: customer.mfa_verified_at,
        session_id: customer.session_id.clone(),
        email: Some(email),
        email_verified: false,
    };
    overview_page(
        state,
        dash,
        theme,
        &refreshed,
        Some((
            200,
            "Đã cập nhật email. Hãy xác minh bằng link trong hộp thư mới.".into(),
        )),
    )
}

/// Logged-in: resend the verify link. The notice is generic; mail
/// is issued only while the mailbox is still unverified.
fn email_resend(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let _ = req;
    let admitted_customer = PortalState::admit(
        &dash.portal.resend_guard,
        customer.username.clone(),
        PORTAL_EMAIL_RESEND_MAX_PER_HOUR,
        Duration::from_secs(3600),
    );
    let admitted_email = customer
        .email
        .as_ref()
        .map(|email| {
            PortalState::admit(
                &dash.portal.mail_guard_email,
                crate::dashboard::sha256_hex(email),
                PORTAL_EMAIL_MAX_PER_HOUR,
                Duration::from_secs(3600),
            )
        })
        .unwrap_or(false);
    if admitted_customer && admitted_email && !customer.email_verified {
        if let Some(email) = &customer.email {
            issue_and_mail(
                state,
                dash,
                &customer.username,
                email,
                PortalEmailTokenKind::Verify,
            );
        }
    }
    overview_page(
        state,
        dash,
        theme,
        customer,
        Some((
            200,
            "Nếu email của bạn chưa xác minh, link xác minh mới đã được gửi. \
             Link cũ không còn hiệu lực."
                .into(),
        )),
    )
}

fn own_tokens(state: &Arc<BrokerState>, customer: &Customer) -> Vec<TokenRecord> {
    state
        .store()
        .and_then(|store| {
            store
                .list_tokens_for_account(&customer.account_id, true)
                .ok()
        })
        .unwrap_or_default()
}

/// The tenant-isolation core: a token is visible/actionable only
/// when its stored `account_id` equals the session's account.
/// Other tenants' ids and nonexistent ids are indistinguishable.
fn own_token(state: &Arc<BrokerState>, customer: &Customer, token_id: &str) -> Option<TokenRecord> {
    let record = state.store()?.get_token(token_id).ok().flatten()?;
    (record.account_id.as_deref() == Some(customer.account_id.as_str())).then_some(record)
}

fn scope_label(record: &TokenRecord) -> String {
    record
        .scopes
        .iter()
        .map(|s| match s {
            TunnelKind::Http => "HTTP",
            TunnelKind::Tcp => "TCP",
            TunnelKind::Udp => "UDP",
        })
        .collect::<Vec<_>>()
        .join(" + ")
}

fn token_status_badge(record: &TokenRecord) -> &'static str {
    match record.status_at(now_unix_secs()) {
        "active" => "<span class=\"badge ok\">Đang hoạt động</span>",
        "expired" => "<span class=\"badge warn\">Hết hạn</span>",
        "suspended" => "<span class=\"badge danger\">Tài khoản bị khoá</span>",
        _ => "<span class=\"badge danger\">Đã thu hồi</span>",
    }
}

fn overview_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    customer: &Customer,
    notice: Option<(u16, String)>,
) -> Response {
    let tokens = own_tokens(state, customer);
    let active = tokens
        .iter()
        .filter(|r| r.status_at(now_unix_secs()) == "active")
        .count();
    let domains = state
        .store()
        .and_then(|s| s.list_domains_for_account(&customer.account_id, false).ok())
        .unwrap_or_default();
    let verified = domains.iter().filter(|d| d.routes()).count();
    let period = utc_period(now_unix_secs());
    let usage = state
        .store()
        .and_then(|s| s.account_usage(&customer.account_id, &period).ok())
        .unwrap_or_default();
    let account = state
        .store()
        .and_then(|s| s.get_account(&customer.account_id).ok().flatten());
    let cap = account.as_ref().and_then(|a| a.monthly_bytes);
    // Lab.6 email card: own mailbox + verification state, resend
    // while unverified, and the change form (changing resets
    // verification and kills outstanding links).
    let email_status = match (&customer.email, customer.email_verified) {
        (Some(email), true) => format!(
            "<p><strong>{}</strong> <span class=\"badge ok\">Đã xác minh</span></p>\
             <p class=\"muted\">Quên mật khẩu có thể đặt lại qua email này.</p>",
            esc(email)
        ),
        (Some(email), false) => format!(
            "<p><strong>{}</strong> <span class=\"badge warn\">Chưa xác minh</span></p>\
             <p class=\"muted\">Hãy mở link xác minh trong hộp thư. Đặt lại mật \
             khẩu qua email chỉ hoạt động sau khi xác minh.</p>\
             <form method=\"post\" action=\"/portal/email/resend\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <button class=\"btn\" type=\"submit\">Gửi lại link xác minh</button></form>",
            esc(email),
            customer.csrf
        ),
        (None, _) => "<p class=\"muted\">Tài khoản chưa có email. Hãy thêm email \
             để xác minh và dùng khi quên mật khẩu.</p>"
            .to_string(),
    };
    let email_card = format!(
        "<section class=\"card\"><h2>Email</h2>{email_status}\
         <form method=\"post\" action=\"/portal/email\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <label for=\"portal-email\">Đổi email</label>\
         <input id=\"portal-email\" name=\"email\" type=\"email\" \
         autocomplete=\"email\" autocapitalize=\"none\" spellcheck=\"false\" \
         maxlength=\"254\" required>\
         <p class=\"help\">Đổi email sẽ cần xác minh lại; link đã gửi tới \
         địa chỉ cũ không còn hiệu lực.</p>\
         <button class=\"btn\" type=\"submit\">Cập nhật email</button></form></section>",
        customer.csrf
    );
    let content = format!(
        "{}{}\
         <div class=\"grid\">\
         <section class=\"card stat\"><p class=\"num\">{active}</p>\
         <p class=\"cap\">Token đang hoạt động</p>\
         <p class=\"muted small\">Tối đa {PORTAL_MAX_ACTIVE_TOKENS} token</p></section>\
         <section class=\"card stat\"><p class=\"num\">{verified}/{}</p>\
         <p class=\"cap\">Tên miền đã xác minh</p>\
         <p class=\"muted small\">Chỉ tên miền đã xác minh mới định tuyến</p></section>\
         <section class=\"card stat\"><p class=\"num\">{}</p>\
         <p class=\"cap\">Đã dùng tháng {period}</p>\
         <p class=\"muted small\">Hạn mức {}</p></section>\
         </div>\
         <section class=\"card\"><h2>Bắt đầu nhanh</h2>\
         <p class=\"muted\">Tạo token, lưu token một lần duy nhất, rồi chạy client \
         với token đó. Tên miền riêng gắn vào token HTTP và xác minh bằng DNS.</p>\
         <p><a class=\"btn primary\" href=\"/portal/tokens\">Tạo token</a> \
         <a class=\"btn\" href=\"/portal/domains\">Thêm tên miền</a> \
         <a class=\"btn\" href=\"/portal/quota\">Xem quota</a></p></section>{email_card}",
        page_head(
            "Tổng quan",
            "Token, tên miền và quota của riêng tài khoản của bạn.",
            ""
        ),
        notice_html(&notice),
        domains.len(),
        fmt_bytes(usage.total()),
        fmt_opt_bytes(cap),
    );
    Response::html(
        notice_status(&notice),
        layout(dash, "Tổng quan", "overview", theme, customer, &content),
    )
}

fn tokens_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    customer: &Customer,
    notice: Option<(u16, String)>,
) -> Response {
    let tokens = own_tokens(state, customer);
    let list = if tokens.is_empty() {
        "<section class=\"card empty\"><h2>Chưa có token nào</h2>\
         <p class=\"muted\">Tạo token đầu tiên ở biểu mẫu bên dưới. Token chỉ hiện \
         một lần khi tạo; hãy lưu vào trình quản lý mật khẩu.</p></section>"
            .to_string()
    } else {
        let mut rows = String::new();
        for record in &tokens {
            let actions = if record.is_revoked() {
                "<span class=\"muted small\">Đã đóng</span>".to_string()
            } else {
                format!(
                    "<details class=\"confirm\"><summary>Thu hồi</summary>\
                     <form method=\"post\" action=\"/portal/tokens/revoke\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
                     <input type=\"hidden\" name=\"token_id\" value=\"{}\">\
                     <button class=\"btn danger\" type=\"submit\">Thu hồi ngay, đóng phiên</button>\
                     </form></details>",
                    customer.csrf,
                    esc(&record.id)
                )
            };
            rows.push_str(&format!(
                "<tr><td data-label=\"Slug\"><span><strong>{}</strong><br>\
                 <span class=\"muted small\" style=\"white-space:nowrap\">{}</span></span></td>\
                 <td data-label=\"Phạm vi\">{}</td>\
                 <td data-label=\"Trạng thái\">{}</td>\
                 <td data-label=\"Tạo lúc\">{}</td>\
                 <td data-label=\"Hành động\">{actions}</td></tr>",
                esc(record.slug.as_deref().unwrap_or("slug ngẫu nhiên")),
                esc(&record.id),
                esc(&scope_label(record)),
                token_status_badge(record),
                esc(&fmt_time(record.created_at.unwrap_or(0))),
            ));
        }
        format!(
            "<section class=\"card\"><div class=\"table-wrap\"><table>\
             <thead><tr><th>Slug</th><th>Phạm vi</th><th>Trạng thái</th>\
             <th>Tạo lúc</th><th>Hành động</th></tr></thead>\
             <tbody>{rows}</tbody></table></div></section>"
        )
    };
    let form = if customer.suspended {
        String::new()
    } else {
        format!(
            "<section class=\"card\"><h2>Tạo token mới</h2>\
             <p class=\"muted\">Phạm vi quyết định loại tunnel token được mở. \
             Mỗi token tối đa {PORTAL_TOKEN_MAX_SESSIONS} phiên đồng thời; \
             tài khoản tối đa {PORTAL_MAX_ACTIVE_TOKENS} token đang hoạt động.</p>\
             <form method=\"post\" action=\"/portal/tokens/create\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <div class=\"form-grid\">\
             <div><label for=\"slug\">Slug cố định (không bắt buộc)</label>\
             <input id=\"slug\" name=\"slug\" type=\"text\" maxlength=\"63\" \
             autocomplete=\"off\" autocapitalize=\"none\" spellcheck=\"false\" \
             placeholder=\"shop-cua-toi\">\
             <p class=\"help\">Để trống để nhận slug ngẫu nhiên. Slug đã có người dùng sẽ bị từ chối.</p></div>\
             <div><label>Phạm vi</label>\
             <label class=\"check\"><input type=\"checkbox\" name=\"scope_http\" checked> HTTP (web)</label>\
             <label class=\"check\"><input type=\"checkbox\" name=\"scope_tcp\"> TCP (cổng thô)</label>\
             </div></div>\
             <button class=\"btn primary\" type=\"submit\">Tạo token</button></form></section>",
            customer.csrf
        )
    };
    let content = format!(
        "{}{}{list}{form}",
        page_head(
            "Token của tôi",
            "Chỉ token của tài khoản của bạn. Thu hồi đóng phiên đang chạy ngay.",
            ""
        ),
        notice_html(&notice),
    );
    Response::html(
        notice_status(&notice),
        layout(dash, "Token của tôi", "tokens", theme, customer, &content),
    )
}

fn token_create(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    if customer.suspended {
        return tokens_page(
            state,
            dash,
            theme,
            customer,
            Some((
                403,
                "Tài khoản đang bị khoá nên chưa tạo được token.".into(),
            )),
        );
    }
    let mut scopes = Vec::new();
    if req.form.contains_key("scope_http") {
        scopes.push(TunnelKind::Http);
    }
    if req.form.contains_key("scope_tcp") {
        scopes.push(TunnelKind::Tcp);
    }
    if scopes.is_empty() {
        return tokens_page(
            state,
            dash,
            theme,
            customer,
            Some((400, "Hãy chọn ít nhất một phạm vi (HTTP hoặc TCP).".into())),
        );
    }
    // Count + create under one lock: concurrent creates must not
    // race past the active-token cap (lab.5 pentest).
    let _create_guard = dash.portal.token_create_lock.lock().unwrap();
    let active = state
        .store()
        .and_then(|s| s.count_active_tokens_for_account(&customer.account_id).ok())
        .unwrap_or(i64::MAX);
    if active >= PORTAL_MAX_ACTIVE_TOKENS {
        return tokens_page(
            state,
            dash,
            theme,
            customer,
            Some((
                409,
                format!(
                    "Đã đạt tối đa {PORTAL_MAX_ACTIVE_TOKENS} token đang hoạt động. \
                     Hãy thu hồi token không dùng trước."
                ),
            )),
        );
    }
    let slug = req
        .form
        .get("slug")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let new = NewToken {
        tenant: Some(format!("portal:{}", customer.username)),
        slug,
        scopes,
        limits: Limits {
            monthly_bytes: Some(PORTAL_ACCOUNT_MONTHLY_BYTES),
            ..NewToken::default().limits
        },
        max_sessions: Some(PORTAL_TOKEN_MAX_SESSIONS),
        expires_at: None,
        account_id: Some(customer.account_id.clone()),
        created_by: Some(format!("portal:{}", customer.username)),
    };
    match state.create_token_dashboard(new) {
        Ok((record, token)) => {
            let content = format!(
                "{}\
                 <section class=\"card narrow\">\
                 <p class=\"alert warn\" role=\"alert\" \
                 style=\"background:var(--warn-bg);color:var(--warn)\">\
                 Token dưới đây chỉ hiện <strong>một lần duy nhất</strong>. Sao chép ngay \
                 và lưu vào trình quản lý mật khẩu; rời trang này là không xem lại được.</p>\
                 <label for=\"token_once\">Token cho {}</label>\
                 <input id=\"token_once\" class=\"token-once\" type=\"text\" readonly \
                 value=\"{}\" autocomplete=\"off\">\
                 <p class=\"muted small\">Mã token: {} · phạm vi {}</p>\
                 <p><a class=\"btn primary\" href=\"/portal/tokens\">Đã lưu, về danh sách token</a></p>\
                 </section>",
                page_head("Đã tạo token", "Lưu token ngay bây giờ.", ""),
                esc(record.slug.as_deref().unwrap_or("slug ngẫu nhiên")),
                esc(token.as_str()),
                esc(&record.id),
                esc(&scope_label(&record)),
            );
            Response::html(
                200,
                layout(dash, "Đã tạo token", "tokens", theme, customer, &content),
            )
        }
        Err(e) => tokens_page(
            state,
            dash,
            theme,
            customer,
            Some((
                400,
                format!("Chưa tạo được token: {e}. Hãy kiểm tra lại slug/phạm vi rồi thử lại."),
            )),
        ),
    }
}

fn token_revoke(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let id = req.form.get("token_id").cloned().unwrap_or_default();
    // Uniform 404: another tenant's token and a nonexistent id look
    // exactly the same, and nothing is revoked either way.
    let Some(record) = own_token(state, customer, &id).filter(|r| !r.is_revoked()) else {
        return tokens_page(
            state,
            dash,
            theme,
            customer,
            Some((
                404,
                "Không tìm thấy token này trong tài khoản của bạn.".into(),
            )),
        );
    };
    if state.revoke_token_by_id(&record.id) {
        tokens_page(
            state,
            dash,
            theme,
            customer,
            Some((
                200,
                "Đã thu hồi token và đóng các phiên đang dùng token đó.".into(),
            )),
        )
    } else {
        tokens_page(
            state,
            dash,
            theme,
            customer,
            Some((
                404,
                "Không tìm thấy token này trong tài khoản của bạn.".into(),
            )),
        )
    }
}

fn domain_status_badge(domain: &crate::CustomDomain) -> &'static str {
    if domain.is_revoked() {
        "<span class=\"badge danger\">Đã thu hồi</span>"
    } else {
        match domain.status {
            crate::DomainStatus::Verified => "<span class=\"badge ok\">Đã xác minh</span>",
            crate::DomainStatus::Pending => "<span class=\"badge warn\">Chờ xác minh</span>",
            crate::DomainStatus::Failed => "<span class=\"badge danger\">Xác minh lỗi</span>",
        }
    }
}

fn domains_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    customer: &Customer,
    notice: Option<(u16, String)>,
) -> Response {
    let domains = state
        .store()
        .and_then(|s| s.list_domains_for_account(&customer.account_id, true).ok())
        .unwrap_or_default();
    let http_tokens: Vec<TokenRecord> = own_tokens(state, customer)
        .into_iter()
        .filter(|r| r.scopes.contains(&TunnelKind::Http) && !r.is_revoked())
        .collect();
    let list = if domains.is_empty() {
        "<section class=\"card empty\"><h2>Chưa có tên miền riêng nào</h2>\
         <p class=\"muted\">Thêm tên miền của bạn ở biểu mẫu bên dưới, đăng bản ghi \
         DNS xác minh sở hữu, rồi bấm Xác minh. Chỉ tên miền đã xác minh mới \
         định tuyến tới tunnel của bạn.</p></section>"
            .to_string()
    } else {
        let mut rows = String::new();
        for domain in &domains {
            let (rec_name, rec_type, rec_value) =
                domain.verification_record(state.base_domain.as_str());
            let proof = if domain.is_revoked() {
                "<span class=\"muted small\">Đã đóng định tuyến</span>".to_string()
            } else {
                format!(
                    "<span class=\"small\" style=\"word-break:break-all\">{} <code>{}</code><br>→ <code>{}</code></span>",
                    rec_type,
                    esc(&rec_name),
                    esc(&rec_value)
                )
            };
            let last_error = domain
                .last_error
                .as_deref()
                .map(|e| {
                    format!(
                        "<br><span class=\"muted small\">Lỗi gần nhất: {}</span>",
                        esc(e)
                    )
                })
                .unwrap_or_default();
            let actions = if domain.is_revoked() {
                "<span class=\"muted small\">Đã đóng</span>".to_string()
            } else {
                let verify_label = if domain.status == crate::DomainStatus::Verified {
                    "Kiểm tra lại"
                } else {
                    "Xác minh"
                };
                format!(
                    "<div class=\"row-actions\">\
                     <form method=\"post\" action=\"/portal/domains/verify\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"token_id\" value=\"{tid}\">\
                     <input type=\"hidden\" name=\"domain\" value=\"{dom}\">\
                     <button class=\"btn\" type=\"submit\">{verify_label}</button></form>\
                     <details class=\"confirm\"><summary>Thu hồi</summary>\
                     <form method=\"post\" action=\"/portal/domains/revoke\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"token_id\" value=\"{tid}\">\
                     <input type=\"hidden\" name=\"domain\" value=\"{dom}\">\
                     <button class=\"btn danger\" type=\"submit\">Thu hồi ngay, đóng định tuyến</button>\
                     </form></details></div>",
                    csrf = customer.csrf,
                    tid = esc(&domain.token_id),
                    dom = esc(&domain.domain),
                )
            };
            rows.push_str(&format!(
                "<tr><td data-label=\"Tên miền\"><span><strong>{}</strong><br>\
                 <span class=\"muted small\" style=\"white-space:nowrap\">token {}</span></span></td>\
                 <td data-label=\"Trạng thái\">{}<br><span class=\"muted small\">{}</span>{}</td>\
                 <td data-label=\"Bản ghi xác minh\">{}</td>\
                 <td data-label=\"Hành động\">{}</td></tr>",
                esc(&domain.domain),
                esc(&domain.token_id),
                domain_status_badge(domain),
                if domain.routes() {
                    "Đang định tuyến"
                } else {
                    "Chưa định tuyến"
                },
                last_error,
                proof,
                actions
            ));
        }
        format!(
            "<section class=\"card\"><div class=\"table-wrap\"><table>\
             <thead><tr><th>Tên miền</th><th>Trạng thái</th>\
             <th>Bản ghi xác minh</th><th>Hành động</th></tr></thead>\
             <tbody>{rows}</tbody></table></div>\
             <p class=\"muted small\">Giữ bản ghi xác minh trên DNS: kiểm tra lại mà \
             bản ghi đã bị gỡ thì tên miền bị hạ xuống lỗi và đóng định tuyến.</p></section>"
        )
    };
    let form = if customer.suspended {
        String::new()
    } else if http_tokens.is_empty() {
        "<section class=\"card empty\"><h2>Chưa có token HTTP nào</h2>\
         <p class=\"muted\">Tên miền riêng chỉ gắn được vào token có phạm vi HTTP \
         của bạn. Hãy tạo token trước.</p>\
         <p><a class=\"btn primary\" href=\"/portal/tokens\">Tạo token</a></p></section>"
            .to_string()
    } else {
        let mut options = String::new();
        for record in &http_tokens {
            options.push_str(&format!(
                "<option value=\"{}\">{} ({})</option>",
                esc(&record.id),
                esc(record.slug.as_deref().unwrap_or("slug ngẫu nhiên")),
                esc(&record.id)
            ));
        }
        format!(
            "<section class=\"card\"><h2>Thêm tên miền riêng</h2>\
             <p class=\"muted\">Sau khi thêm, đăng bản ghi TXT hoặc CNAME hiện trong \
             danh sách để chứng minh sở hữu, rồi bấm Xác minh.</p>\
             <form method=\"post\" action=\"/portal/domains/create\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <div class=\"form-grid\">\
             <div><label for=\"domain\">Tên miền của bạn</label>\
             <input id=\"domain\" name=\"domain\" type=\"text\" maxlength=\"253\" \
             autocomplete=\"off\" autocapitalize=\"none\" spellcheck=\"false\" \
             placeholder=\"shop.example.com\" required>\
             <p class=\"help\">Tên miền đầy đủ, không có https:// hay cổng.</p></div>\
             <div><label for=\"domain_token\">Token sở hữu</label>\
             <select id=\"domain_token\" name=\"token_id\" required>{options}</select>\
             <p class=\"help\">Chỉ tunnel của token này nhận lưu lượng của tên miền.</p></div>\
             <div><label for=\"domain_method\">Cách xác minh</label>\
             <select id=\"domain_method\" name=\"method\">\
             <option value=\"txt\">Bản ghi TXT</option>\
             <option value=\"cname\">Bản ghi CNAME</option></select>\
             <p class=\"help\">Cả hai đều đặt tại _tunnello-verify của tên miền.</p></div>\
             </div>\
             <button class=\"btn primary\" type=\"submit\">Thêm tên miền</button></form></section>",
            customer.csrf
        )
    };
    let content = format!(
        "{}{}{list}{form}",
        page_head(
            "Tên miền riêng",
            "Tên miền của bạn, xác minh sở hữu bằng DNS, chỉ định tuyến khi đã xác minh.",
            ""
        ),
        notice_html(&notice),
    );
    Response::html(
        notice_status(&notice),
        layout(dash, "Tên miền riêng", "domains", theme, customer, &content),
    )
}

fn domain_fields(req: &Request) -> (String, String) {
    (
        req.form.get("token_id").cloned().unwrap_or_default(),
        req.form
            .get("domain")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default(),
    )
}

fn domain_create(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    if customer.suspended {
        return domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                403,
                "Tài khoản đang bị khoá nên chưa thêm được tên miền.".into(),
            )),
        );
    }
    let (token_id, domain) = domain_fields(req);
    // Own-token gate first, uniform 404 (see own_token).
    if own_token(state, customer, &token_id)
        .filter(|r| !r.is_revoked())
        .is_none()
    {
        return domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                404,
                "Không tìm thấy token này trong tài khoản của bạn.".into(),
            )),
        );
    }
    let method = crate::VerificationMethod::parse(
        req.form.get("method").map(|s| s.as_str()).unwrap_or("txt"),
    )
    .unwrap_or(crate::VerificationMethod::Txt);
    match state.register_domain(&token_id, &domain, method) {
        Ok(row) => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                200,
                format!(
                    "Đã thêm {} ở trạng thái chờ xác minh. Hãy đăng bản ghi {} trong danh sách rồi bấm Xác minh.",
                    row.domain,
                    method.as_str().to_ascii_uppercase()
                ),
            )),
        ),
        Err(e) => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((400, format!("Chưa thêm được tên miền: {e}"))),
        ),
    }
}

async fn domain_verify(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let (token_id, domain) = domain_fields(req);
    if own_token(state, customer, &token_id).is_none() {
        return domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                404,
                "Không tìm thấy token này trong tài khoản của bạn.".into(),
            )),
        );
    }
    if !PortalState::admit(
        &dash.portal.verify_guard,
        customer.username.clone(),
        PORTAL_DOMAIN_VERIFY_MAX_PER_HOUR,
        Duration::from_secs(3600),
    ) {
        return domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                429,
                "Kiểm tra tên miền quá nhiều lần trong giờ này. Hãy đợi DNS lan truyền rồi thử lại sau."
                    .into(),
            )),
        )
        .with_header("Retry-After", "3600".to_string());
    }
    let blocking_state = state.clone();
    let result = state
        .run_domain_task(move || blocking_state.verify_domain(&token_id, &domain))
        .await;
    match result {
        crate::DomainTaskOutcome::Busy | crate::DomainTaskOutcome::TimedOut => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                503,
                "Hệ thống đang kiểm tra tên miền cho nhiều khách hoặc DNS phản hồi chậm. Hãy thử lại sau ít giây.".into(),
            )),
        )
        .with_header("Retry-After", "5".to_string()),
        crate::DomainTaskOutcome::Completed(Ok(row))
            if row.status == crate::DomainStatus::Verified => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                200,
                format!(
                    "Đã xác minh {}. Tên miền này giờ định tuyến tới tunnel của bạn khi client đang kết nối.",
                    row.domain
                ),
            )),
        ),
        crate::DomainTaskOutcome::Completed(Ok(row)) => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                400,
                format!(
                    "Chưa xác minh được {} ({}). Hãy kiểm tra bản ghi DNS đã đăng đúng và đã lan truyền, rồi thử lại.",
                    row.domain,
                    row.last_error.as_deref().unwrap_or("dns_mismatch")
                ),
            )),
        ),
        crate::DomainTaskOutcome::Completed(Err(_)) => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                404,
                "Không tìm thấy tên miền này trong tài khoản của bạn.".into(),
            )),
        ),
        crate::DomainTaskOutcome::Failed => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((500, "Kiểm tra DNS bị gián đoạn. Hãy thử lại.".into())),
        ),
    }
}

fn domain_revoke(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let (token_id, domain) = domain_fields(req);
    if own_token(state, customer, &token_id).is_none() {
        return domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                404,
                "Không tìm thấy token này trong tài khoản của bạn.".into(),
            )),
        );
    }
    match state.revoke_domain(&token_id, &domain) {
        Ok(true) => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((200, "Đã thu hồi tên miền và đóng định tuyến ngay.".into())),
        ),
        _ => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                404,
                "Không tìm thấy tên miền đang hoạt động này trong tài khoản của bạn.".into(),
            )),
        ),
    }
}

fn quota_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    customer: &Customer,
) -> Response {
    let period = utc_period(now_unix_secs());
    let store = state.store();
    let usage = store
        .and_then(|s| s.account_usage(&customer.account_id, &period).ok())
        .unwrap_or_default();
    let account = store.and_then(|s| s.get_account(&customer.account_id).ok().flatten());
    let cap = account.as_ref().and_then(|a| a.monthly_bytes);
    let pct = match cap {
        Some(cap) if cap > 0 => {
            format!(
                "{:.1}%",
                (usage.total() as f64 / cap as f64 * 100.0).min(999.9)
            )
        }
        _ => "—".to_string(),
    };
    let tokens = own_tokens(state, customer);
    let mut rows = String::new();
    for record in &tokens {
        let u = store
            .and_then(|s| s.usage(&record.id, &period).ok())
            .unwrap_or_default();
        rows.push_str(&format!(
            "<tr><td data-label=\"Slug\"><span><strong>{}</strong><br>\
             <span class=\"muted small\" style=\"white-space:nowrap\">{}</span></span></td>\
             <td data-label=\"Trạng thái\">{}</td>\
             <td data-label=\"Vào\" class=\"num\">{}</td>\
             <td data-label=\"Ra\" class=\"num\">{}</td>\
             <td data-label=\"Tổng\" class=\"num\"><strong>{}</strong></td></tr>",
            esc(record.slug.as_deref().unwrap_or("slug ngẫu nhiên")),
            esc(&record.id),
            token_status_badge(record),
            fmt_bytes(u.bytes_in),
            fmt_bytes(u.bytes_out),
            fmt_bytes(u.total()),
        ));
    }
    let table = if tokens.is_empty() {
        "<section class=\"card empty\"><h2>Chưa có token nào</h2>\
         <p class=\"muted\">Quota theo token sẽ hiện tại đây sau khi bạn tạo token.</p>\
         <p><a class=\"btn primary\" href=\"/portal/tokens\">Tạo token</a></p></section>"
            .to_string()
    } else {
        format!(
            "<section class=\"card\"><h2>Theo token, tháng {period}</h2>\
             <div class=\"table-wrap\"><table>\
             <thead><tr><th>Slug</th><th>Trạng thái</th>\
             <th class=\"num\">Vào</th><th class=\"num\">Ra</th><th class=\"num\">Tổng</th></tr></thead>\
             <tbody>{rows}</tbody></table></div></section>"
        )
    };
    let content = format!(
        "{}\
         <div class=\"grid\">\
         <section class=\"card stat\"><p class=\"num\">{}</p>\
         <p class=\"cap\">Đã dùng tháng {period}</p>\
         <p class=\"muted small\">Vào {} · Ra {}</p></section>\
         <section class=\"card stat\"><p class=\"num\">{}</p>\
         <p class=\"cap\">Hạn mức tháng của tài khoản</p>\
         <p class=\"muted small\">Đã dùng {pct} hạn mức</p></section>\
         <section class=\"card stat\"><p class=\"num\">{}</p>\
         <p class=\"cap\">Phiên đồng thời tối đa</p>\
         <p class=\"muted small\">Mỗi token tối đa {PORTAL_TOKEN_MAX_SESSIONS} phiên</p></section>\
         </div>{table}\
         <p class=\"muted small\">Hạn mức staging cố định, chưa phải gói cước. \
         Đạt hạn mức thì tunnel ngừng truyền dữ liệu tới đầu tháng sau (UTC).</p>",
        page_head(
            "Quota của tôi",
            "Lưu lượng tháng này của riêng tài khoản của bạn (UTC).",
            ""
        ),
        fmt_bytes(usage.total()),
        fmt_bytes(usage.bytes_in),
        fmt_bytes(usage.bytes_out),
        fmt_opt_bytes(cap),
        account
            .as_ref()
            .and_then(|a| a.max_sessions)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "Không giới hạn".into()),
    );
    Response::html(
        200,
        layout(dash, "Quota của tôi", "quota", theme, customer, &content),
    )
}

fn abuse_page(
    dash: &DashboardState,
    theme: &str,
    customer: &Customer,
    notice: Option<(u16, String)>,
) -> Response {
    let mut categories = String::new();
    for code in REASON_CODES {
        categories.push_str(&format!("<option value=\"{code}\">{code}</option>"));
    }
    let content = format!(
        "{}{}\
         <section class=\"card narrow\"><h2>Gửi báo cáo lạm dụng</h2>\
         <p class=\"muted\">Báo slug, tên miền hoặc token đang bị lạm dụng \
         (lừa đảo, spam, mã độc…). Báo cáo vào hàng đợi của nhà vận hành; \
         danh tính người báo không được lưu cùng báo cáo. Tối đa \
         {PORTAL_ABUSE_MAX_PER_DAY} báo cáo/ngày cho mỗi tài khoản.</p>\
         <form method=\"post\" action=\"/portal/abuse/report\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <label for=\"target_kind\">Loại đối tượng</label>\
         <select id=\"target_kind\" name=\"target_kind\">\
         <option value=\"slug\">Slug</option>\
         <option value=\"domain\">Tên miền</option>\
         <option value=\"token\">Mã token (tok-…)</option></select>\
         <label for=\"target_ref\">Đối tượng bị báo cáo</label>\
         <input id=\"target_ref\" name=\"target_ref\" type=\"text\" maxlength=\"253\" \
         autocomplete=\"off\" autocapitalize=\"none\" spellcheck=\"false\" required>\
         <p class=\"help\">Ví dụ: slug-cua-ke-xau hoặc shop.example.com. Không dán token bí mật.</p>\
         <label for=\"category\">Loại lạm dụng</label>\
         <select id=\"category\" name=\"category\">{categories}</select>\
         <label for=\"detail\">Mô tả ngắn (không bắt buộc)</label>\
         <input id=\"detail\" name=\"detail\" type=\"text\" maxlength=\"500\" \
         autocomplete=\"off\">\
         <p class=\"help\">Tối đa 500 ký tự; hệ thống tự che token/IP nếu lỡ dán vào.</p>\
         <button class=\"btn primary\" type=\"submit\">Gửi báo cáo</button></form></section>",
        page_head(
            "Báo cáo lạm dụng",
            "Giúp nhà vận hành gỡ nội dung xấu khỏi hệ thống.",
            ""
        ),
        notice_html(&notice),
        customer.csrf
    );
    Response::html(
        notice_status(&notice),
        layout(dash, "Báo cáo lạm dụng", "abuse", theme, customer, &content),
    )
}

fn abuse_report(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    if !PortalState::admit(
        &dash.portal.abuse_guard,
        customer.username.clone(),
        PORTAL_ABUSE_MAX_PER_DAY,
        Duration::from_secs(86_400),
    ) {
        return abuse_page(
            dash,
            theme,
            customer,
            Some((
                429,
                format!(
                    "Đã đạt tối đa {PORTAL_ABUSE_MAX_PER_DAY} báo cáo trong ngày. \
                     Hãy thử lại vào ngày mai."
                ),
            )),
        );
    }
    let kind = ReportTargetKind::parse(
        req.form
            .get("target_kind")
            .map(|s| s.as_str())
            .unwrap_or("slug"),
    )
    .filter(|k| *k != ReportTargetKind::Account)
    .unwrap_or(ReportTargetKind::Slug);
    let target = req.form.get("target_ref").cloned().unwrap_or_default();
    let category = req
        .form
        .get("category")
        .map(|s| s.as_str())
        .unwrap_or("other");
    let detail = req.form.get("detail").cloned().unwrap_or_default();
    let Some(store) = state.store() else {
        return unavailable_page(dash, theme);
    };
    match store.create_abuse_report(kind, &target, category, &detail) {
        Ok(report) => abuse_page(
            dash,
            theme,
            customer,
            Some((
                200,
                format!(
                    "Đã nhận báo cáo {} và chuyển tới nhà vận hành. Cảm ơn bạn.",
                    report.id
                ),
            )),
        ),
        Err(_) => abuse_page(
            dash,
            theme,
            customer,
            Some((
                400,
                "Chưa gửi được báo cáo: hãy kiểm tra đối tượng và loại lạm dụng rồi thử lại."
                    .into(),
            )),
        ),
    }
}

/// Sensitive mutations needing a fresh MFA proof (step-up) when
/// MFA is enabled. Disable/regenerate are exempt: they themselves
/// require password + a fresh code.
fn step_up_required(customer: &Customer, method: &str, path: &str, now: i64) -> bool {
    customer.mfa_enabled
        && matches!(
            (method, path),
            ("POST", "/portal/tokens/create")
                | ("POST", "/portal/tokens/revoke")
                | ("POST", "/portal/email")
                | ("POST", "/portal/domains/create")
                | ("POST", "/portal/domains/revoke")
        )
        && now - customer.mfa_verified_at > PORTAL_MFA_STEP_UP_SECS
}

// ---------------------------------------------------------------------------
// Portal MFA (lab.6): enrol/confirm/disable, login challenge, step-up.
// Core state machine + persistence live in `crate::portal_mfa`; these
// handlers own only HTTP shape, password re-verification (shared
// Argon2 gate) and session rotation. Every handler acts on the
// session-derived customer — form fields never name an account.
// ---------------------------------------------------------------------------

fn mfa_status_of(
    state: &Arc<BrokerState>,
    customer: &Customer,
) -> Option<crate::portal_mfa::PortalMfaStatus> {
    state
        .store()
        .and_then(|s| portal_mfa_status(s, &customer.username, &customer.account_id).ok())
}

/// Generic, secret-free MFA failure page (security page context).
fn mfa_error_notice(err: &PortalMfaError) -> (u16, String) {
    match err {
        PortalMfaError::BadCode => (
            401,
            "Mã xác thực chưa đúng hoặc đã được dùng. Hãy thử mã mới.".into(),
        ),
        PortalMfaError::Locked { retry_after_secs } => (
            429,
            format!("Sai mã quá nhiều lần. Hãy đợi khoảng {retry_after_secs} giây rồi thử lại."),
        ),
        PortalMfaError::KeyUnavailable => (
            503,
            "Xác thực hai lớp tạm thời không dùng được. Hãy liên hệ nhà vận hành.".into(),
        ),
        PortalMfaError::AlreadyEnabled => (
            409,
            "Xác thực hai lớp đã được bật cho tài khoản này.".into(),
        ),
        PortalMfaError::NotEnabled | PortalMfaError::NoPending => (
            409,
            "Chưa có yêu cầu bật xác thực hai lớp đang chờ. Hãy bắt đầu lại.".into(),
        ),
        PortalMfaError::PendingExpired => (
            409,
            "Yêu cầu bật xác thực hai lớp đã hết hạn. Hãy bắt đầu lại.".into(),
        ),
        PortalMfaError::TenantMismatch | PortalMfaError::Store(_) => (
            503,
            "Xác thực hai lớp tạm thời không dùng được. Hãy thử lại sau.".into(),
        ),
    }
}

/// Re-verify the account password through the shared Argon2 gate.
/// `Err(response)` is a ready-to-return busy page (429, fail-closed,
/// never counted as a wrong password).
async fn verify_customer_password(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    theme: &str,
    customer: &Customer,
    password: String,
) -> Result<bool, Response> {
    let phc = state
        .store()
        .and_then(|s| s.get_portal_customer(&customer.username).ok().flatten())
        .map(|c| c.password_hash)
        .unwrap_or_else(|| dash.portal.dummy_hash.clone());
    match dash
        .argon2_gate()
        .run(move || verify_admin_password(&phc, &password))
        .await
    {
        Ok(ok) => Ok(ok),
        Err(GateBusy) => Err(security_page(
            state,
            dash,
            theme,
            customer,
            Some((
                429,
                "Hệ thống đang bận xác thực. Hãy đợi vài giây rồi thử lại.".into(),
            )),
            "",
        )
        .with_header("Retry-After", "2".to_string())),
    }
}

/// Rotate the acting session after an MFA state change (confirm /
/// disable / regenerate bumped the store generation, killing every
/// other session): drop the old id, mint a fresh full session.
fn rotate_after_mfa_change(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    customer: &Customer,
) -> Option<String> {
    dash.portal.drop_session(&customer.session_id);
    let fresh = state
        .store()?
        .get_portal_customer(&customer.username)
        .ok()
        .flatten()?;
    let session_id = dash.portal.mint_session_mfa(
        &fresh,
        dash.session_ttl_secs() as i64,
        false,
        now_unix_secs(),
    );
    Some(portal_cookie(dash, &session_id))
}

fn recovery_codes_html(codes: &[String]) -> String {
    let items: String = codes
        .iter()
        .map(|c| format!("<li><code>{}</code></li>", esc(c)))
        .collect();
    format!(
        "<section class=\"card narrow\"><h2>Mã khôi phục — chỉ hiện một lần</h2>\
         <p class=\"alert danger\" role=\"alert\">Hãy lưu các mã này ở nơi an toàn \
         ngay bây giờ. Mỗi mã dùng được đúng một lần khi mất ứng dụng xác thực; \
         máy chủ chỉ lưu bản băm nên không thể hiện lại.</p>\
         <ol>{items}</ol></section>"
    )
}

fn security_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    customer: &Customer,
    notice: Option<(u16, String)>,
    extra_html: &str,
) -> Response {
    let status = mfa_status_of(state, customer);
    let key_ready = dash.portal_mfa_key().is_some();
    let csrf = &customer.csrf;
    let body = match status {
        Some(s) if s.enabled => format!(
            "<section class=\"card narrow\"><h2>Xác thực hai lớp: đang bật</h2>\
             <p class=\"muted\">Đăng nhập cần thêm mã 6 số từ ứng dụng xác thực \
             (hoặc một mã khôi phục). Còn <strong>{}</strong> mã khôi phục chưa dùng. \
             Thao tác nhạy cảm (tạo/thu hồi token, tên miền) cần mã mới nếu lần \
             xác thực gần nhất đã quá {} phút.</p></section>\
             <section class=\"card narrow\"><h2>Tạo lại mã khôi phục</h2>\
             <p class=\"muted\">Cần mật khẩu và mã xác thực hiện tại. Mọi mã khôi \
             phục cũ sẽ hết hiệu lực ngay.</p>\
             <form method=\"post\" action=\"/portal/mfa/recovery/regenerate\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <label for=\"regen_password\">Mật khẩu</label>\
             <input id=\"regen_password\" name=\"password\" type=\"password\" \
             autocomplete=\"current-password\" required>\
             <label for=\"regen_code\">Mã xác thực</label>\
             <input id=\"regen_code\" name=\"code\" type=\"text\" inputmode=\"numeric\" \
             autocomplete=\"one-time-code\" required>\
             <button class=\"btn\" type=\"submit\">Tạo mã khôi phục mới</button>\
             </form></section>\
             <section class=\"card narrow\"><h2>Tắt xác thực hai lớp</h2>\
             <p class=\"muted\">Cần mật khẩu và mã xác thực (hoặc mã khôi phục). \
             Tắt xong, mọi phiên đăng nhập khác sẽ bị đăng xuất.</p>\
             <form method=\"post\" action=\"/portal/mfa/disable\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <label for=\"disable_password\">Mật khẩu</label>\
             <input id=\"disable_password\" name=\"password\" type=\"password\" \
             autocomplete=\"current-password\" required>\
             <label for=\"disable_code\">Mã xác thực hoặc mã khôi phục</label>\
             <input id=\"disable_code\" name=\"code\" type=\"text\" \
             autocomplete=\"one-time-code\" required>\
             <button class=\"btn danger\" type=\"submit\">Tắt xác thực hai lớp</button>\
             </form></section>",
            s.recovery_remaining,
            PORTAL_MFA_STEP_UP_SECS / 60,
        ),
        Some(s) if s.pending => format!(
            "<section class=\"card narrow\"><h2>Hoàn tất bật xác thực hai lớp</h2>\
             <p class=\"muted\">Nhập mã 6 số từ ứng dụng xác thực để xác nhận. \
             Yêu cầu đang chờ hết hạn sau {} phút kể từ lúc bắt đầu; mã bí mật \
             không hiện lại ở trang này — mất mã thì huỷ và bắt đầu lại.</p>\
             <form method=\"post\" action=\"/portal/mfa/confirm\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <label for=\"confirm_code\">Mã xác thực</label>\
             <input id=\"confirm_code\" name=\"code\" type=\"text\" inputmode=\"numeric\" \
             autocomplete=\"one-time-code\" required autofocus>\
             <button class=\"btn primary\" type=\"submit\">Xác nhận bật</button></form>\
             <form method=\"post\" action=\"/portal/mfa/cancel\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <button class=\"btn\" type=\"submit\">Huỷ yêu cầu đang chờ</button>\
             </form></section>",
            PORTAL_MFA_ENROLL_TTL_SECS / 60,
        ),
        _ if !key_ready => "<section class=\"card narrow\">\
             <h2>Xác thực hai lớp: chưa sẵn sàng</h2>\
             <p class=\"muted\">Nhà vận hành chưa cấu hình khoá mã hoá cho xác thực \
             hai lớp của cổng khách hàng nên chưa bật được. Hãy liên hệ nhà vận hành.</p>\
             </section>"
            .to_string(),
        _ => format!(
            "<section class=\"card narrow\"><h2>Xác thực hai lớp: đang tắt</h2>\
             <p class=\"muted\">Bật để đăng nhập cần thêm mã 6 số từ ứng dụng xác \
             thực (Google Authenticator, 1Password…) kèm mã khôi phục dùng một lần. \
             Cần nhập lại mật khẩu để bắt đầu.</p>\
             <form method=\"post\" action=\"/portal/mfa/enroll\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <label for=\"enroll_password\">Mật khẩu</label>\
             <input id=\"enroll_password\" name=\"password\" type=\"password\" \
             autocomplete=\"current-password\" required>\
             <button class=\"btn primary\" type=\"submit\">Bắt đầu bật xác thực hai lớp</button>\
             </form></section>"
        ),
    };
    let mfa_enabled = matches!(status, Some(s) if s.enabled);
    let passkey_section = passkey_section_html(state, dash, customer, mfa_enabled);
    let has_passkey_script = passkey_section.contains("navigator.credentials");
    let content = format!(
        "{}{}{extra_html}{body}{passkey_section}",
        page_head(
            "Bảo mật tài khoản",
            "Xác thực hai lớp (TOTP) cho riêng tài khoản cổng khách hàng của bạn.",
            ""
        ),
        notice_html(&notice),
    );
    let resp = Response::html(
        notice_status(&notice),
        layout(
            dash,
            "Bảo mật tài khoản",
            "security",
            theme,
            customer,
            &content,
        ),
    );
    if has_passkey_script {
        resp.with_csp(PASSKEY_CSP)
    } else {
        resp
    }
}

async fn mfa_enroll_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let Some(key) = dash.portal_mfa_key() else {
        return security_page(
            state,
            dash,
            theme,
            customer,
            Some(mfa_error_notice(&PortalMfaError::KeyUnavailable)),
            "",
        );
    };
    if !PortalState::admit(
        &dash.portal.mfa_enroll_guard,
        customer.username.clone(),
        PORTAL_MFA_ENROLL_MAX_PER_HOUR,
        Duration::from_secs(3600),
    ) {
        state.audit("portal_mfa_enroll_rate_limited", None, "via=portal");
        return security_page(
            state,
            dash,
            theme,
            customer,
            Some((
                429,
                "Bắt đầu bật xác thực hai lớp quá nhiều lần. Hãy đợi một lúc rồi thử lại.".into(),
            )),
            "",
        )
        .with_header("Retry-After", "3600".to_string());
    }
    let password = req.form.get("password").cloned().unwrap_or_default();
    match verify_customer_password(state, dash, theme, customer, password).await {
        Ok(true) => {}
        Ok(false) => {
            dash.portal
                .record_login_failure(req.peer.ip(), &customer.username);
            state.audit("portal_mfa_enroll_bad_password", None, "via=portal");
            return security_page(
                state,
                dash,
                theme,
                customer,
                Some((401, "Mật khẩu chưa đúng. Hãy thử lại.".into())),
                "",
            );
        }
        Err(resp) => return resp,
    }
    let Some(store) = state.store() else {
        return unavailable_page(dash, theme);
    };
    match portal_mfa_begin_enroll(
        store,
        key,
        &customer.username,
        &customer.account_id,
        now_unix_secs(),
    ) {
        Ok(enroll) => {
            state.audit("portal_mfa_enroll_start", None, "via=portal");
            let extra = format!(
                "<section class=\"card narrow\"><h2>Thêm vào ứng dụng xác thực</h2>\
                 <p class=\"muted\">Nhập mã bí mật này vào ứng dụng xác thực \
                 (chỉ hiện một lần, hết hạn sau {} phút), rồi nhập mã 6 số để xác nhận:</p>\
                 <p><code>{}</code></p>\
                 <p class=\"muted small\">Liên kết otpauth:</p>\
                 <p><code>{}</code></p></section>",
                PORTAL_MFA_ENROLL_TTL_SECS / 60,
                esc(&enroll.secret_base32),
                esc(&enroll.otpauth_uri),
            );
            security_page(state, dash, theme, customer, None, &extra)
        }
        Err(err) => {
            state.audit(
                "portal_mfa_enroll_refused",
                None,
                &format!("via=portal reason={}", err.code()),
            );
            security_page(
                state,
                dash,
                theme,
                customer,
                Some(mfa_error_notice(&err)),
                "",
            )
        }
    }
}

fn mfa_confirm_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let Some(key) = dash.portal_mfa_key() else {
        return security_page(
            state,
            dash,
            theme,
            customer,
            Some(mfa_error_notice(&PortalMfaError::KeyUnavailable)),
            "",
        );
    };
    let Some(store) = state.store() else {
        return unavailable_page(dash, theme);
    };
    let code = req.form.get("code").cloned().unwrap_or_default();
    match portal_mfa_confirm_enroll(
        store,
        key,
        &customer.username,
        &customer.account_id,
        &code,
        now_unix_secs(),
    ) {
        Ok(codes) => {
            state.audit("portal_mfa_enroll_confirm", None, "via=portal");
            let extra = recovery_codes_html(&codes);
            let resp = security_page(
                state,
                dash,
                theme,
                customer,
                Some((
                    200,
                    "Đã bật xác thực hai lớp. Các phiên đăng nhập khác đã bị đăng xuất.".into(),
                )),
                &extra,
            );
            match rotate_after_mfa_change(state, dash, customer) {
                Some(cookie) => resp.with_header("Set-Cookie", cookie),
                None => Response::redirect("/portal/login"),
            }
        }
        Err(err) => {
            state.audit(
                "portal_mfa_enroll_confirm_failed",
                None,
                &format!("via=portal reason={}", err.code()),
            );
            let resp = security_page(
                state,
                dash,
                theme,
                customer,
                Some(mfa_error_notice(&err)),
                "",
            );
            if let PortalMfaError::Locked { retry_after_secs } = err {
                resp.with_header("Retry-After", retry_after_secs.to_string())
            } else {
                resp
            }
        }
    }
}

fn mfa_cancel_post(
    state: &Arc<BrokerState>,
    _dash: &Arc<DashboardState>,
    _theme: &str,
    customer: &Customer,
) -> Response {
    if let Some(store) = state.store() {
        let _ = portal_mfa_cancel_pending(
            store,
            &customer.username,
            &customer.account_id,
            now_unix_secs(),
        );
    }
    state.audit("portal_mfa_enroll_cancel", None, "via=portal");
    Response::redirect("/portal/security")
}

async fn mfa_disable_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let Some(key) = dash.portal_mfa_key() else {
        return security_page(
            state,
            dash,
            theme,
            customer,
            Some(mfa_error_notice(&PortalMfaError::KeyUnavailable)),
            "",
        );
    };
    let password = req.form.get("password").cloned().unwrap_or_default();
    match verify_customer_password(state, dash, theme, customer, password).await {
        Ok(true) => {}
        Ok(false) => {
            dash.portal
                .record_login_failure(req.peer.ip(), &customer.username);
            state.audit("portal_mfa_disable_bad_password", None, "via=portal");
            return security_page(
                state,
                dash,
                theme,
                customer,
                Some((
                    401,
                    "Mật khẩu chưa đúng. Xác thực hai lớp vẫn đang bật.".into(),
                )),
                "",
            );
        }
        Err(resp) => return resp,
    }
    let Some(store) = state.store() else {
        return unavailable_page(dash, theme);
    };
    let code = req.form.get("code").cloned().unwrap_or_default();
    match portal_mfa_disable(
        store,
        key,
        &customer.username,
        &customer.account_id,
        &code,
        now_unix_secs(),
    ) {
        Ok((proof, revoked)) => {
            // Passkeys were revoked atomically inside the disable
            // transaction (portal_mfa_disable).
            state.audit(
                "portal_mfa_disable",
                None,
                &format!(
                    "via=portal proof={} passkeys_revoked={revoked}",
                    proof.audit_tag()
                ),
            );
            let resp = security_page(
                state,
                dash,
                theme,
                customer,
                Some((
                    200,
                    "Đã tắt xác thực hai lớp. Các phiên đăng nhập khác đã bị đăng xuất.".into(),
                )),
                "",
            );
            match rotate_after_mfa_change(state, dash, customer) {
                Some(cookie) => resp.with_header("Set-Cookie", cookie),
                None => Response::redirect("/portal/login"),
            }
        }
        Err(err) => {
            state.audit(
                "portal_mfa_disable_failed",
                None,
                &format!("via=portal reason={}", err.code()),
            );
            security_page(
                state,
                dash,
                theme,
                customer,
                Some(mfa_error_notice(&err)),
                "",
            )
        }
    }
}

async fn mfa_regenerate_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let Some(key) = dash.portal_mfa_key() else {
        return security_page(
            state,
            dash,
            theme,
            customer,
            Some(mfa_error_notice(&PortalMfaError::KeyUnavailable)),
            "",
        );
    };
    let password = req.form.get("password").cloned().unwrap_or_default();
    match verify_customer_password(state, dash, theme, customer, password).await {
        Ok(true) => {}
        Ok(false) => {
            dash.portal
                .record_login_failure(req.peer.ip(), &customer.username);
            state.audit("portal_mfa_recovery_regen_bad_password", None, "via=portal");
            return security_page(
                state,
                dash,
                theme,
                customer,
                Some((
                    401,
                    "Mật khẩu chưa đúng. Mã khôi phục cũ vẫn còn hiệu lực.".into(),
                )),
                "",
            );
        }
        Err(resp) => return resp,
    }
    let Some(store) = state.store() else {
        return unavailable_page(dash, theme);
    };
    let code = req.form.get("code").cloned().unwrap_or_default();
    // Fresh MFA proof first (consumed), then replace the code set.
    match portal_mfa_verify(
        store,
        key,
        &customer.username,
        &customer.account_id,
        &code,
        now_unix_secs(),
    ) {
        Ok(proof) => {
            match portal_mfa_regenerate_recovery(
                store,
                &customer.username,
                &customer.account_id,
                now_unix_secs(),
            ) {
                Ok(codes) => {
                    state.audit(
                        "portal_mfa_recovery_regenerate",
                        None,
                        &format!("via=portal proof={}", proof.audit_tag()),
                    );
                    let extra = recovery_codes_html(&codes);
                    let resp = security_page(
                        state,
                        dash,
                        theme,
                        customer,
                        Some((
                            200,
                            "Đã tạo mã khôi phục mới; mọi mã cũ đã hết hiệu lực.".into(),
                        )),
                        &extra,
                    );
                    match rotate_after_mfa_change(state, dash, customer) {
                        Some(cookie) => resp.with_header("Set-Cookie", cookie),
                        None => Response::redirect("/portal/login"),
                    }
                }
                Err(err) => security_page(
                    state,
                    dash,
                    theme,
                    customer,
                    Some(mfa_error_notice(&err)),
                    "",
                ),
            }
        }
        Err(err) => {
            state.audit(
                "portal_mfa_recovery_regen_failed",
                None,
                &format!("via=portal reason={}", err.code()),
            );
            security_page(
                state,
                dash,
                theme,
                customer,
                Some(mfa_error_notice(&err)),
                "",
            )
        }
    }
}

fn mfa_challenge_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    customer: &Customer,
    notice: Option<(u16, String)>,
) -> Response {
    let demo = if dash.demo_label() {
        " <span class=\"badge demo\">DEMO</span>"
    } else {
        ""
    };
    let body = format!(
        "<main class=\"login-wrap\"><section class=\"card login-card\">\
         <p class=\"brand\">Tunnello{demo}</p>\
         <h1>Xác thực hai lớp</h1>\
         <p class=\"muted\">Tài khoản <strong>{}</strong> đã bật xác thực hai lớp. \
         Nhập mã 6 số từ ứng dụng xác thực, hoặc một mã khôi phục.</p>{}\
         <form method=\"post\" action=\"/portal/mfa/challenge\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <label for=\"code\">Mã xác thực</label>\
         <input id=\"code\" name=\"code\" type=\"text\" autocomplete=\"one-time-code\" \
         required autofocus>\
         <button class=\"btn primary block\" type=\"submit\">Tiếp tục</button></form>{}\
         <form method=\"post\" action=\"/portal/logout\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <button class=\"btn block\" type=\"submit\">Đăng xuất</button></form>\
         </section></main>",
        esc(&customer.username),
        notice_html(&notice),
        customer.csrf,
        passkey_auth_block(state, dash, customer, "/portal/overview"),
        customer.csrf,
    );
    let resp = Response::html(
        notice_status(&notice),
        page_shell("Xác thực hai lớp", theme, &body),
    );
    if dash.portal_webauthn().is_some() {
        resp.with_csp(PASSKEY_CSP)
    } else {
        resp
    }
}

fn mfa_challenge_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let Some(key) = dash.portal_mfa_key() else {
        state.audit("portal_mfa_key_unavailable", None, "via=portal");
        return mfa_challenge_page(
            state,
            dash,
            theme,
            customer,
            Some(mfa_error_notice(&PortalMfaError::KeyUnavailable)),
        );
    };
    let Some(store) = state.store() else {
        return unavailable_page(dash, theme);
    };
    let code = req.form.get("code").cloned().unwrap_or_default();
    match portal_mfa_verify(
        store,
        key,
        &customer.username,
        &customer.account_id,
        &code,
        now_unix_secs(),
    ) {
        Ok(proof) => {
            dash.portal
                .record_login_success(req.peer.ip(), &customer.username);
            state.audit(
                "portal_login_mfa",
                None,
                &format!("via=portal proof={}", proof.audit_tag()),
            );
            match rotate_after_mfa_change(state, dash, customer) {
                Some(cookie) => {
                    Response::redirect("/portal/overview").with_header("Set-Cookie", cookie)
                }
                None => Response::redirect("/portal/login"),
            }
        }
        Err(err) => {
            dash.portal
                .record_login_failure(req.peer.ip(), &customer.username);
            state.audit(
                "portal_login_mfa_failed",
                None,
                &format!("via=portal reason={}", err.code()),
            );
            let resp =
                mfa_challenge_page(state, dash, theme, customer, Some(mfa_error_notice(&err)));
            if let PortalMfaError::Locked { retry_after_secs } = err {
                resp.with_header("Retry-After", retry_after_secs.to_string())
            } else {
                resp
            }
        }
    }
}

/// Step-up return targets: a fixed allowlist, never an open redirect.
fn step_up_next(raw: Option<&String>) -> &'static str {
    match raw.map(|s| s.as_str()) {
        Some("/portal/tokens") => "/portal/tokens",
        Some("/portal/domains") => "/portal/domains",
        Some("/portal/security") => "/portal/security",
        Some("/portal/quota") => "/portal/quota",
        _ => "/portal/overview",
    }
}

fn mfa_step_up_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    customer: &Customer,
    next: &str,
    notice: Option<(u16, String)>,
) -> Response {
    let content = format!(
        "{}{}<section class=\"card narrow\"><h2>Xác nhận lại bằng mã xác thực</h2>\
         <p class=\"muted\">Thao tác nhạy cảm cần mã xác thực mới (trong {} phút \
         gần nhất). Nhập mã 6 số hoặc một mã khôi phục.</p>\
         <form method=\"post\" action=\"/portal/mfa/step-up\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <input type=\"hidden\" name=\"next\" value=\"{}\">\
         <label for=\"code\">Mã xác thực</label>\
         <input id=\"code\" name=\"code\" type=\"text\" autocomplete=\"one-time-code\" \
         required autofocus>\
         <button class=\"btn primary\" type=\"submit\">Xác nhận</button></form>{}</section>",
        page_head(
            "Xác nhận bảo mật",
            "Bước xác thực bổ sung cho thao tác nhạy cảm.",
            ""
        ),
        notice_html(&notice),
        PORTAL_MFA_STEP_UP_SECS / 60,
        customer.csrf,
        esc(next),
        passkey_auth_block(state, dash, customer, next),
    );
    let resp = Response::html(
        notice_status(&notice),
        layout(
            dash,
            "Xác nhận bảo mật",
            "security",
            theme,
            customer,
            &content,
        ),
    );
    if dash.portal_webauthn().is_some() {
        resp.with_csp(PASSKEY_CSP)
    } else {
        resp
    }
}

fn mfa_step_up_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let next = step_up_next(req.form.get("next"));
    let Some(key) = dash.portal_mfa_key() else {
        return mfa_step_up_page(
            state,
            dash,
            theme,
            customer,
            next,
            Some(mfa_error_notice(&PortalMfaError::KeyUnavailable)),
        );
    };
    let Some(store) = state.store() else {
        return unavailable_page(dash, theme);
    };
    let code = req.form.get("code").cloned().unwrap_or_default();
    match portal_mfa_verify(
        store,
        key,
        &customer.username,
        &customer.account_id,
        &code,
        now_unix_secs(),
    ) {
        Ok(proof) => {
            state.audit(
                "portal_mfa_step_up",
                None,
                &format!("via=portal proof={}", proof.audit_tag()),
            );
            match rotate_after_mfa_change(state, dash, customer) {
                Some(cookie) => Response::redirect(next).with_header("Set-Cookie", cookie),
                None => Response::redirect("/portal/login"),
            }
        }
        Err(err) => {
            dash.portal
                .record_login_failure(req.peer.ip(), &customer.username);
            state.audit(
                "portal_mfa_step_up_failed",
                None,
                &format!("via=portal reason={}", err.code()),
            );
            let resp = mfa_step_up_page(
                state,
                dash,
                theme,
                customer,
                next,
                Some(mfa_error_notice(&err)),
            );
            if let PortalMfaError::Locked { retry_after_secs } = err {
                resp.with_header("Retry-After", retry_after_secs.to_string())
            } else {
                resp
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Portal passkey (lab.7): WebAuthn alternative second factor.
// Ceremony verification + persistence live in
// `crate::portal_webauthn`; these handlers own HTTP shape, password
// re-verification, session binding/rotation and audit. Passkey
// never replaces the password and never stands alone: enrolment
// needs TOTP enabled + password + fresh step-up, authentication
// only satisfies the MFA challenge / step-up, and recovery stays
// the TOTP/recovery-code path.
// ---------------------------------------------------------------------------

/// Scoped CSP for pages embedding the passkey ceremony script.
/// Everything else keeps the strict no-script default.
const PASSKEY_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; \
    script-src 'unsafe-inline'; connect-src 'self'; \
    form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

/// Browser ceremony driver (no external assets). Converts the
/// server's base64url options to ArrayBuffers, runs
/// `navigator.credentials.create/get`, and posts the result back
/// form-encoded with the session CSRF token like every portal POST.
const PASSKEY_JS: &str = r#"<script>
(function(){
"use strict";
function b64uToBuf(s){s=s.replace(/-/g,"+").replace(/_/g,"/");while(s.length%4)s+="=";
  var bin=atob(s),buf=new Uint8Array(bin.length);
  for(var i=0;i<bin.length;i++)buf[i]=bin.charCodeAt(i);return buf.buffer;}
function bufToB64u(buf){var bytes=new Uint8Array(buf),bin="";
  for(var i=0;i<bytes.length;i++)bin+=String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}
function csrf(){var el=document.querySelector('input[name="csrf"]');return el?el.value:"";}
function post(path,fields){var body=new URLSearchParams();body.set("csrf",csrf());
  Object.keys(fields).forEach(function(k){body.set(k,fields[k]);});
  return fetch(path,{method:"POST",credentials:"same-origin",
    headers:{"Content-Type":"application/x-www-form-urlencoded"},body:body.toString()})
    .then(function(r){return r.json().then(function(j){return{status:r.status,json:j};});});}
function show(id,msg){var el=document.getElementById(id);if(el){el.textContent=msg;el.hidden=false;}}
var ERR="Chưa thực hiện được bằng passkey. Hãy thử lại, hoặc dùng mã xác thực.";
function register(){
  var pw=document.getElementById("passkey_password");
  var label=document.getElementById("passkey_label");
  post("/portal/passkey/register/start",{password:pw?pw.value:""}).then(function(res){
    if(res.status!==200||!res.json.publicKey){show("passkey_error",ERR);return;}
    var pk=res.json.publicKey;
    pk.challenge=b64uToBuf(pk.challenge);pk.user.id=b64uToBuf(pk.user.id);
    (pk.excludeCredentials||[]).forEach(function(c){c.id=b64uToBuf(c.id);});
    return navigator.credentials.create({publicKey:pk}).then(function(cred){
      var out={id:cred.id,rawId:bufToB64u(cred.rawId),type:cred.type,
        response:{attestationObject:bufToB64u(cred.response.attestationObject),
                  clientDataJSON:bufToB64u(cred.response.clientDataJSON)}};
      return post("/portal/passkey/register/finish",
        {credential:JSON.stringify(out),label:label?label.value:""});
    }).then(function(res2){
      if(res2&&res2.status===200){window.location=res2.json.redirect||"/portal/security";}
      else{show("passkey_error",ERR);}
    });
  }).catch(function(){show("passkey_error",ERR);});
}
function authenticate(next){
  post("/portal/passkey/auth/start",{}).then(function(res){
    if(res.status!==200||!res.json.publicKey){show("passkey_error",ERR);return;}
    var pk=res.json.publicKey;pk.challenge=b64uToBuf(pk.challenge);
    (pk.allowCredentials||[]).forEach(function(c){c.id=b64uToBuf(c.id);});
    return navigator.credentials.get({publicKey:pk}).then(function(cred){
      var out={id:cred.id,rawId:bufToB64u(cred.rawId),type:cred.type,
        response:{authenticatorData:bufToB64u(cred.response.authenticatorData),
                  clientDataJSON:bufToB64u(cred.response.clientDataJSON),
                  signature:bufToB64u(cred.response.signature),
                  userHandle:cred.response.userHandle?bufToB64u(cred.response.userHandle):null}};
      return post("/portal/passkey/auth/finish",
        {credential:JSON.stringify(out),next:next||""});
    }).then(function(res2){
      if(res2&&res2.status===200){window.location=res2.json.redirect||"/portal/overview";}
      else{show("passkey_error",ERR);}
    });
  }).catch(function(){show("passkey_error",ERR);});
}
document.addEventListener("DOMContentLoaded",function(){
  var rb=document.getElementById("passkey_register");
  if(rb)rb.addEventListener("click",register);
  var ab=document.getElementById("passkey_auth");
  if(ab)ab.addEventListener("click",function(){authenticate(ab.getAttribute("data-next"));});
});
})();
</script>"#;

fn passkey_json_error(err: &PortalPasskeyError) -> Response {
    Response::json(
        err.status(),
        format!("{{\"ok\":false,\"error\":\"{}\"}}", err.code()),
    )
}

fn passkey_fresh_step_up(customer: &Customer) -> bool {
    now_unix_secs() - customer.mfa_verified_at <= PORTAL_MFA_STEP_UP_SECS
}

fn session_ceremony_key(customer: &Customer) -> String {
    crate::dashboard::sha256_hex(&customer.session_id)
}

async fn passkey_register_start(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let Some(webauthn) = dash.portal_webauthn() else {
        return passkey_json_error(&PortalPasskeyError::NotConfigured);
    };
    if !customer.mfa_enabled {
        return passkey_json_error(&PortalPasskeyError::MfaRequired);
    }
    if !passkey_fresh_step_up(customer) {
        return passkey_json_error(&PortalPasskeyError::StepUpRequired);
    }
    let password = req.form.get("password").cloned().unwrap_or_default();
    match verify_customer_password(state, dash, theme, customer, password).await {
        Ok(true) => {}
        Ok(false) => {
            dash.portal
                .record_login_failure(req.peer.ip(), &customer.username);
            state.audit("portal_passkey_register_bad_password", None, "via=portal");
            return Response::json(401, "{\"ok\":false,\"error\":\"bad_password\"}".into());
        }
        Err(_) => {
            return Response::json(429, "{\"ok\":false,\"error\":\"busy\"}".into())
                .with_header("Retry-After", "2".to_string());
        }
    }
    // Quota admitted only after the password proof, so wrong
    // passwords cannot burn the ceremony-start budget.
    if !PortalState::admit(
        &dash.portal.passkey_start_guard,
        customer.username.clone(),
        PORTAL_PASSKEY_START_MAX_PER_HOUR,
        Duration::from_secs(3600),
    ) {
        state.audit("portal_passkey_start_rate_limited", None, "via=portal");
        return Response::json(429, "{\"ok\":false,\"error\":\"rate_limited\"}".into())
            .with_header("Retry-After", "3600".to_string());
    }
    let Some(store) = state.store() else {
        return passkey_json_error(&PortalPasskeyError::Store("no store".into()));
    };
    match portal_webauthn::start_registration(
        webauthn,
        store,
        &customer.username,
        &customer.account_id,
        now_unix_secs(),
    ) {
        Ok((options, ceremony_state)) => {
            let ceremony = Ceremony::Register {
                state: ceremony_state,
                username: customer.username.clone(),
                account_id: customer.account_id.clone(),
                expires_at: now_unix_secs() + PORTAL_PASSKEY_CEREMONY_TTL_SECS,
            };
            if !dash.portal.passkey_ceremonies.put(
                session_ceremony_key(customer),
                ceremony,
                now_unix_secs(),
            ) {
                return Response::json(429, "{\"ok\":false,\"error\":\"busy\"}".into());
            }
            state.audit("portal_passkey_register_start", None, "via=portal");
            Response::json(200, options.to_string())
        }
        Err(err) => {
            state.audit(
                "portal_passkey_register_start_failed",
                None,
                &format!("via=portal reason={}", err.code()),
            );
            passkey_json_error(&err)
        }
    }
}

fn passkey_register_finish(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    customer: &Customer,
) -> Response {
    let Some(webauthn) = dash.portal_webauthn() else {
        return passkey_json_error(&PortalPasskeyError::NotConfigured);
    };
    if !customer.mfa_enabled {
        return passkey_json_error(&PortalPasskeyError::MfaRequired);
    }
    if !passkey_fresh_step_up(customer) {
        return passkey_json_error(&PortalPasskeyError::StepUpRequired);
    }
    let ceremony = match dash
        .portal
        .passkey_ceremonies
        .take(&session_ceremony_key(customer), now_unix_secs())
    {
        Ok(c) => c,
        Err(err) => return passkey_json_error(&err),
    };
    let Ceremony::Register {
        state: ceremony_state,
        username,
        account_id,
        ..
    } = ceremony
    else {
        return passkey_json_error(&PortalPasskeyError::NoCeremony);
    };
    if username != customer.username || account_id != customer.account_id {
        return passkey_json_error(&PortalPasskeyError::TenantMismatch);
    }
    let Some(store) = state.store() else {
        return passkey_json_error(&PortalPasskeyError::Store("no store".into()));
    };
    let credential = req.form.get("credential").cloned().unwrap_or_default();
    if credential.len() > 32 * 1024 {
        return passkey_json_error(&PortalPasskeyError::Verification("oversized"));
    }
    let label =
        portal_webauthn::sanitize_label(req.form.get("label").map(|s| s.as_str()).unwrap_or(""));
    let result = portal_webauthn::finish_registration(webauthn, &ceremony_state, &credential)
        .and_then(|passkey| {
            portal_webauthn::insert_passkey(
                store,
                &customer.username,
                &customer.account_id,
                &passkey,
                &label,
                now_unix_secs(),
            )
        });
    match result {
        Ok(_) => {
            state.audit("portal_passkey_register", None, "via=portal");
            // Generation was bumped: rotate the acting session.
            let resp = Response::json(
                200,
                "{\"ok\":true,\"redirect\":\"/portal/security\"}".into(),
            );
            match rotate_after_mfa_change(state, dash, customer) {
                Some(cookie) => resp.with_header("Set-Cookie", cookie),
                None => Response::json(200, "{\"ok\":true,\"redirect\":\"/portal/login\"}".into()),
            }
        }
        Err(err) => {
            state.audit(
                "portal_passkey_register_failed",
                None,
                &format!("via=portal reason={}", err.code()),
            );
            passkey_json_error(&err)
        }
    }
}

fn passkey_auth_start(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    customer: &Customer,
) -> Response {
    let Some(webauthn) = dash.portal_webauthn() else {
        return passkey_json_error(&PortalPasskeyError::NotConfigured);
    };
    if !customer.mfa_enabled {
        return passkey_json_error(&PortalPasskeyError::MfaRequired);
    }
    if !PortalState::admit(
        &dash.portal.passkey_start_guard,
        customer.username.clone(),
        PORTAL_PASSKEY_START_MAX_PER_HOUR,
        Duration::from_secs(3600),
    ) {
        state.audit("portal_passkey_start_rate_limited", None, "via=portal");
        return Response::json(429, "{\"ok\":false,\"error\":\"rate_limited\"}".into())
            .with_header("Retry-After", "3600".to_string());
    }
    let Some(store) = state.store() else {
        return passkey_json_error(&PortalPasskeyError::Store("no store".into()));
    };
    let purpose = if customer.mfa_pending {
        PasskeyPurpose::LoginChallenge
    } else {
        PasskeyPurpose::StepUp
    };
    match portal_webauthn::start_authentication(
        webauthn,
        store,
        &customer.username,
        &customer.account_id,
    ) {
        Ok((options, ceremony_state)) => {
            let ceremony = Ceremony::Authenticate {
                state: ceremony_state,
                username: customer.username.clone(),
                account_id: customer.account_id.clone(),
                purpose,
                expires_at: now_unix_secs() + PORTAL_PASSKEY_CEREMONY_TTL_SECS,
            };
            if !dash.portal.passkey_ceremonies.put(
                session_ceremony_key(customer),
                ceremony,
                now_unix_secs(),
            ) {
                return Response::json(429, "{\"ok\":false,\"error\":\"busy\"}".into());
            }
            Response::json(200, options.to_string())
        }
        Err(err) => passkey_json_error(&err),
    }
}

fn passkey_auth_finish(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    customer: &Customer,
) -> Response {
    let Some(webauthn) = dash.portal_webauthn() else {
        return passkey_json_error(&PortalPasskeyError::NotConfigured);
    };
    if !customer.mfa_enabled {
        return passkey_json_error(&PortalPasskeyError::MfaRequired);
    }
    let ceremony = match dash
        .portal
        .passkey_ceremonies
        .take(&session_ceremony_key(customer), now_unix_secs())
    {
        Ok(c) => c,
        Err(err) => return passkey_json_error(&err),
    };
    let Ceremony::Authenticate {
        state: ceremony_state,
        username,
        account_id,
        purpose,
        ..
    } = ceremony
    else {
        return passkey_json_error(&PortalPasskeyError::NoCeremony);
    };
    if username != customer.username || account_id != customer.account_id {
        return passkey_json_error(&PortalPasskeyError::TenantMismatch);
    }
    // Purpose is bound at start; a pending session can only ever
    // complete a login challenge, a full session only a step-up.
    let purpose_ok = matches!(
        (purpose, customer.mfa_pending),
        (PasskeyPurpose::LoginChallenge, true) | (PasskeyPurpose::StepUp, false)
    );
    if !purpose_ok {
        return passkey_json_error(&PortalPasskeyError::NoCeremony);
    }
    let Some(store) = state.store() else {
        return passkey_json_error(&PortalPasskeyError::Store("no store".into()));
    };
    let credential = req.form.get("credential").cloned().unwrap_or_default();
    if credential.len() > 32 * 1024 {
        return passkey_json_error(&PortalPasskeyError::Verification("oversized"));
    }
    match portal_webauthn::finish_authentication(
        webauthn,
        store,
        &customer.username,
        &customer.account_id,
        &ceremony_state,
        &credential,
        now_unix_secs(),
    ) {
        Ok(_) => {
            dash.portal
                .record_login_success(req.peer.ip(), &customer.username);
            let (event, redirect) = match purpose {
                PasskeyPurpose::LoginChallenge => ("portal_login_mfa", "/portal/overview"),
                PasskeyPurpose::StepUp => {
                    ("portal_mfa_step_up", step_up_next(req.form.get("next")))
                }
            };
            state.audit(event, None, "via=portal proof=passkey");
            let resp = Response::json(200, format!("{{\"ok\":true,\"redirect\":\"{redirect}\"}}"));
            match rotate_after_mfa_change(state, dash, customer) {
                Some(cookie) => resp.with_header("Set-Cookie", cookie),
                None => Response::json(200, "{\"ok\":true,\"redirect\":\"/portal/login\"}".into()),
            }
        }
        Err(err) => {
            dash.portal
                .record_login_failure(req.peer.ip(), &customer.username);
            state.audit(
                "portal_passkey_auth_failed",
                None,
                &format!("via=portal reason={}", err.code()),
            );
            passkey_json_error(&err)
        }
    }
}

async fn passkey_revoke_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    // Lab.8: revocation intentionally does NOT require the
    // operator webauthn configuration. Unconfiguring the RP
    // disables enrol/auth (503 there), but existing credentials
    // must remain revocable by their owner (password + fresh
    // step-up, tenant-scoped in the store) instead of silently
    // reviving if the RP is configured again later.
    if !passkey_fresh_step_up(customer) {
        return security_page(
            state,
            dash,
            theme,
            customer,
            Some((
                409,
                "Hãy xác thực lại bằng mã hoặc passkey (bước xác thực bổ sung) rồi thu hồi.".into(),
            )),
            "",
        );
    }
    let password = req.form.get("password").cloned().unwrap_or_default();
    match verify_customer_password(state, dash, theme, customer, password).await {
        Ok(true) => {}
        Ok(false) => {
            dash.portal
                .record_login_failure(req.peer.ip(), &customer.username);
            state.audit("portal_passkey_revoke_bad_password", None, "via=portal");
            return security_page(
                state,
                dash,
                theme,
                customer,
                Some((401, "Mật khẩu chưa đúng. Passkey vẫn còn hiệu lực.".into())),
                "",
            );
        }
        Err(resp) => return resp,
    }
    let Some(store) = state.store() else {
        return unavailable_page(dash, theme);
    };
    let credential_id = req.form.get("credential_id").cloned().unwrap_or_default();
    match portal_webauthn::revoke_passkey(
        store,
        &customer.username,
        &customer.account_id,
        &credential_id,
        now_unix_secs(),
    ) {
        Ok(()) => {
            state.audit("portal_passkey_revoke", None, "via=portal");
            let resp = security_page(
                state,
                dash,
                theme,
                customer,
                Some((
                    200,
                    "Đã thu hồi passkey. Các phiên đăng nhập khác đã bị đăng xuất.".into(),
                )),
                "",
            );
            match rotate_after_mfa_change(state, dash, customer) {
                Some(cookie) => resp.with_header("Set-Cookie", cookie),
                None => Response::redirect("/portal/login"),
            }
        }
        Err(err) => {
            state.audit(
                "portal_passkey_revoke_failed",
                None,
                &format!("via=portal reason={}", err.code()),
            );
            security_page(
                state,
                dash,
                theme,
                customer,
                Some((404, "Không tìm thấy passkey đó.".into())),
                "",
            )
        }
    }
}

/// Passkey section for the security page. Empty when TOTP MFA is
/// off (enrolment requires TOTP first), or when passkey is not
/// configured and the customer has none. When unconfigured but
/// credentials exist, list + revoke still render (no enrol form,
/// no ceremony script) so revocation never depends on RP config.
fn passkey_section_html(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    customer: &Customer,
    mfa_enabled: bool,
) -> String {
    if !mfa_enabled {
        return String::new();
    }
    let configured = dash.portal_webauthn().is_some();
    let infos = state
        .store()
        .and_then(|s| portal_webauthn::list_info(s, &customer.username, &customer.account_id).ok())
        .unwrap_or_default();
    if !configured && infos.is_empty() {
        return String::new();
    }
    let csrf = &customer.csrf;
    let mut rows = String::new();
    for info in &infos {
        let last = info
            .last_used_at
            .map(fmt_time)
            .unwrap_or_else(|| "chưa dùng".to_string());
        rows.push_str(&format!(
            "<li><strong>{}</strong> — tạo {}, dùng gần nhất {} \
             <button class=\"btn danger\" type=\"submit\" name=\"credential_id\" \
             value=\"{}\">Thu hồi</button></li>",
            esc(&info.label),
            fmt_time(info.created_at),
            last,
            esc(&info.credential_id),
        ));
    }
    let list = if infos.is_empty() {
        "<p class=\"muted\">Chưa có passkey nào. Passkey dùng thay mã 6 số khi \
         đăng nhập và khi xác nhận thao tác nhạy cảm; mã khôi phục vẫn là đường \
         dự phòng khi mất thiết bị.</p>"
            .to_string()
    } else {
        format!(
            "<form method=\"post\" action=\"/portal/passkey/revoke\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <ul>{rows}</ul>\
             <label for=\"passkey_revoke_password\">Mật khẩu (để thu hồi)</label>\
             <input id=\"passkey_revoke_password\" name=\"password\" type=\"password\" \
             autocomplete=\"current-password\" required></form>"
        )
    };
    if !configured {
        return format!(
            "<section class=\"card narrow\"><h2>Passkey</h2>{list}\
             <p class=\"muted\">Nhà vận hành hiện chưa cấu hình passkey nên chưa \
             thêm hoặc dùng passkey được; bạn vẫn thu hồi được passkey đã đăng \
             ký ở trên (cần mật khẩu và lần xác thực gần nhất trong {} phút).</p></section>",
            PORTAL_MFA_STEP_UP_SECS / 60,
        );
    }
    format!(
        "<section class=\"card narrow\"><h2>Passkey</h2>{list}\
         <p class=\"alert danger\" id=\"passkey_error\" role=\"alert\" hidden></p>\
         <label for=\"passkey_label\">Tên thiết bị</label>\
         <input id=\"passkey_label\" name=\"label\" type=\"text\" maxlength=\"64\" \
         placeholder=\"Ví dụ: Điện thoại\">\
         <label for=\"passkey_password\">Mật khẩu</label>\
         <input id=\"passkey_password\" name=\"password\" type=\"password\" \
         autocomplete=\"current-password\">\
         <button class=\"btn primary\" id=\"passkey_register\" type=\"button\">\
         Thêm passkey</button>\
         <p class=\"muted\">Cần trình duyệt/thiết bị hỗ trợ WebAuthn và lần xác \
         thực gần nhất trong {} phút. Thêm hoặc thu hồi passkey sẽ đăng xuất các \
         phiên khác.</p></section>{PASSKEY_JS}",
        PORTAL_MFA_STEP_UP_SECS / 60,
    )
}

/// Passkey button block for challenge/step-up pages, only when the
/// operator configured passkey and this customer has an active one.
fn passkey_auth_block(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    customer: &Customer,
    next: &str,
) -> String {
    if dash.portal_webauthn().is_none() {
        return String::new();
    }
    let has = state
        .store()
        .and_then(|s| portal_webauthn::list_info(s, &customer.username, &customer.account_id).ok())
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    if !has {
        return String::new();
    }
    format!(
        "<p class=\"alert danger\" id=\"passkey_error\" role=\"alert\" hidden></p>\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <button class=\"btn block\" id=\"passkey_auth\" type=\"button\" \
         style=\"margin-top:12px\" data-next=\"{}\">Dùng passkey</button>{PASSKEY_JS}",
        customer.csrf,
        esc(next),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portal_route_table_is_unique_and_public_set_is_minimal() {
        let mut seen = std::collections::HashSet::new();
        for (method, path) in PORTAL_ROUTES {
            assert!(seen.insert((method, path)), "dup {method} {path}");
            assert!(path.starts_with("/portal"), "{path}");
        }
        assert_eq!(PORTAL_ROUTES.len(), 40);
        // Only signup/login and the lab.6 email flows are public;
        // everything else needs a session, and no portal route is
        // an admin route.
        for (method, path) in PORTAL_ROUTES {
            if is_public(method, path) {
                assert!(matches!(
                    *path,
                    "/portal/register"
                        | "/portal/login"
                        | "/portal/forgot"
                        | "/portal/verify"
                        | "/portal/reset"
                ));
            }
        }
        assert!(!is_public("GET", "/portal/overview"));
        assert!(!is_public("POST", "/portal/tokens/create"));
        assert!(!is_public("POST", "/portal/email"));
        assert!(!is_public("POST", "/portal/email/resend"));
        assert!(!is_public("POST", "/portal/passkey/register/start"));
        assert!(!is_public("POST", "/portal/passkey/auth/start"));
        assert!(!is_public("POST", "/portal/passkey/revoke"));
    }

    #[test]
    fn login_lockout_applies_per_username_across_addresses() {
        let portal = PortalState::new(
            LoginPolicy::default(),
            Arc::new(crate::mail::MockSmtpTransport::in_memory()),
        );
        let ip_a: IpAddr = "192.0.2.1".parse().unwrap();
        let ip_b: IpAddr = "192.0.2.2".parse().unwrap();
        for _ in 0..5 {
            portal.record_login_failure(ip_a, "khach-a");
        }
        // Locked for the targeted username from any address…
        assert!(portal.login_locked(ip_b, "khach-a"));
        // …but a different username from a fresh address is not.
        assert!(!portal.login_locked(ip_b, "khach-b"));
        // Success clears both guards.
        portal.record_login_success(ip_a, "khach-a");
        assert!(!portal.login_locked(ip_a, "khach-a"));
    }

    #[test]
    fn step_up_gate_only_for_sensitive_posts_when_stale() {
        let mut c = Customer {
            username: "alice".into(),
            account_id: "acct-1".into(),
            csrf: "x".into(),
            suspended: false,
            mfa_enabled: true,
            mfa_pending: false,
            mfa_verified_at: 1_000,
            session_id: "s".into(),
            email: None,
            email_verified: false,
        };
        let fresh = 1_000 + PORTAL_MFA_STEP_UP_SECS;
        let stale = fresh + 1;
        assert!(!step_up_required(
            &c,
            "POST",
            "/portal/tokens/create",
            fresh
        ));
        assert!(step_up_required(&c, "POST", "/portal/tokens/create", stale));
        assert!(step_up_required(
            &c,
            "POST",
            "/portal/domains/revoke",
            stale
        ));
        assert!(!step_up_required(&c, "GET", "/portal/tokens", stale));
        assert!(!step_up_required(&c, "POST", "/portal/mfa/disable", stale));
        assert!(!step_up_required(&c, "POST", "/portal/abuse/report", stale));
        c.mfa_enabled = false;
        assert!(!step_up_required(
            &c,
            "POST",
            "/portal/tokens/create",
            stale
        ));
    }

    #[test]
    fn sliding_window_admission_is_bounded() {
        let guard: Mutex<HashMap<String, Vec<Instant>>> = Mutex::new(HashMap::new());
        for _ in 0..3 {
            assert!(PortalState::admit(
                &guard,
                "k".to_string(),
                3,
                Duration::from_secs(60)
            ));
        }
        assert!(!PortalState::admit(
            &guard,
            "k".to_string(),
            3,
            Duration::from_secs(60)
        ));
        assert!(PortalState::admit(
            &guard,
            "other".to_string(),
            3,
            Duration::from_secs(60)
        ));
    }
}

#[cfg(test)]
mod guard_cap_tests {
    use super::*;

    /// E1.1: 50,000 distinct keys, len never exceeds cap.
    #[test]
    fn admit_map_never_exceeds_cap_under_churn() {
        let guard: Mutex<HashMap<String, Vec<Instant>>> = Mutex::new(HashMap::new());
        for i in 0..50_000 {
            PortalState::admit(&guard, format!("k{i}"), 20, Duration::from_secs(3600));
            if i % 5_000 == 0 {
                assert!(guard.lock().unwrap().len() <= GUARD_MAP_CAP);
            }
        }
        assert!(guard.lock().unwrap().len() <= GUARD_MAP_CAP);
    }

    /// E1.2: a refusing entry is not evicted by churn.
    #[test]
    fn refusing_entry_survives_churn() {
        let guard: Mutex<HashMap<String, Vec<Instant>>> = Mutex::new(HashMap::new());
        for _ in 0..20 {
            assert!(PortalState::admit(
                &guard,
                "victim".to_string(),
                20,
                Duration::from_secs(3600)
            ));
        }
        assert!(!PortalState::admit(
            &guard,
            "victim".to_string(),
            20,
            Duration::from_secs(3600)
        ));
        for i in 0..30_000 {
            PortalState::admit(&guard, format!("churn{i}"), 20, Duration::from_secs(3600));
        }
        assert!(guard.lock().unwrap().len() <= GUARD_MAP_CAP);
        assert!(
            !PortalState::admit(&guard, "victim".to_string(), 20, Duration::from_secs(3600)),
            "victim guard must not be reset by churn eviction"
        );
    }

    /// E1 integrator: a full-locked map refuses to record a
    /// new key's failure, counts it fail-closed, and treats
    /// the new key as locked (never silently unrecorded).
    #[test]
    fn full_locked_map_fails_closed_and_counts() {
        let guard: Mutex<HashMap<String, GuardEntry>> = Mutex::new(HashMap::new());
        {
            let mut map = guard.lock().unwrap();
            for i in 0..GUARD_MAP_CAP {
                map.insert(
                    format!("locked{i}"),
                    GuardEntry {
                        failures: Vec::new(),
                        locked_until: Some(Instant::now() + Duration::from_secs(3600)),
                        lock_level: 1,
                    },
                );
            }
        }
        let (_, fail_closed_before) = guard_map_counters();
        let recorded = PortalState::record_guard_failure(
            &guard,
            "new-key".to_string(),
            LoginPolicy::default(),
        );
        assert!(!recorded, "full-locked failure record must refuse");
        assert_eq!(guard.lock().unwrap().len(), GUARD_MAP_CAP);
        assert!(!guard.lock().unwrap().contains_key("new-key"));
        let (_, fail_closed_after) = guard_map_counters();
        assert!(
            fail_closed_after > fail_closed_before,
            "fail-closed refusal must be counted"
        );
        assert!(
            PortalState::guard_locked(&guard, &"new-key".to_string()),
            "new key must be treated as locked while map is full-locked"
        );
        assert!(PortalState::guard_locked(&guard, &"locked0".to_string()));
    }

    /// E1 integrator: eviction under churn is counted.
    #[test]
    fn eviction_under_churn_is_counted() {
        let guard: Mutex<HashMap<String, Vec<Instant>>> = Mutex::new(HashMap::new());
        let (evicted_before, _) = guard_map_counters();
        for i in 0..(GUARD_MAP_CAP + 5_000) {
            PortalState::admit(&guard, format!("c{i}"), 20, Duration::from_secs(3600));
        }
        let (evicted_after, _) = guard_map_counters();
        assert!(
            evicted_after >= evicted_before + 1_000,
            "batch eviction must be counted: {evicted_before} -> {evicted_after}"
        );
        assert!(guard.lock().unwrap().len() <= GUARD_MAP_CAP);
    }
}
