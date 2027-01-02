//! Embedded Tunnello admin dashboard + observability endpoints.
//!
//! One extra listener, separate from the public tunnel ports, serves:
//! - seven operator screens (Tổng quan, Tunnel, Token, Tên miền,
//!   Quota, Chống lạm dụng, Nhật ký/Doctor), server-rendered, no
//!   JavaScript required;
//! - `GET /metrics`, `GET /healthz`, `GET /readyz` fed by the
//!   aggregate-only observability registry (no slug/token identity).
//!
//! Security posture (fail-closed):
//! - The admin password is stored only as an Argon2id PHC hash
//!   (`hash_admin_password`); verification uses the same library.
//! - Sessions are server-side, random 256-bit ids, absolute expiry,
//!   rotated on every login (fixation-proof), invalidated on logout
//!   and on password change. Cookie: `HttpOnly; SameSite=Strict`,
//!   plus `Secure` whenever the dashboard is served over TLS (or the
//!   operator declares a TLS-terminating proxy in front).
//! - Every POST needs a CSRF token bound to the session (the login
//!   form uses a double-submit cookie issued with the form).
//! - Login failures are rate-limited per source address with a
//!   doubling lockout; error text never reveals whether a password
//!   was close or an account exists.
//! - Every Argon2 operation (login verify, password change, user
//!   create/reset) runs through one bounded gate (`Argon2Gate`):
//!   at most 2 concurrent + 4 queued, then fail-closed `429`.
//!   Argon2id's default working set is ~19 MiB per operation, so
//!   unbounded concurrent logins were a memory-exhaustion vector
//!   (measured lab.4: 8 concurrent logins peaked at ~159 MiB RSS
//!   before the gate). See `docs/resource-budget.md`.
//! - Every dashboard/portal handler runs through a second bounded
//!   gate (`handler_gate`, lab.27): at most 8 concurrent + 32
//!   queued on blocking threads, queue wait and execution both
//!   deadline-bound, then fail-closed counted `503`. Handler
//!   bodies call the synchronous store (one connection mutex,
//!   5 s busy timeout) everywhere; running them inline on async
//!   workers let one hung writer plus a portal flood occupy every
//!   worker and starve `/healthz`, WS handshakes and the public
//!   relay. `/healthz`, `/readyz` and loopback `/metrics` bypass
//!   the gate: they serve only the bounded-wait observability
//!   cache (lab.25/26) and never queue behind the store.
//! - RBAC (Wave 6): viewer/operator/admin/owner, enforced
//!   server-side on every route via `rbac::ROUTE_POLICY`. The
//!   password-file account is the bootstrap `owner`; extra users
//!   live in the SQLite store and their role/disabled state is
//!   re-read on every request, so demotion or disabling takes
//!   effect immediately. Roles never come from request parameters.
//! - Optional basic SSO/MFA (Wave 6 lane C, `crate::sso`): one OIDC
//!   provider (authorization-code + PKCE, `sub` allowlist) mapping
//!   to the bootstrap owner, and TOTP as a second factor for the
//!   bootstrap owner after either first factor. A half-authenticated
//!   (MFA-pending) session can reach only the MFA form. "Đăng xuất
//!   mọi phiên", an owner password change, a role change and the
//!   `BrokerHandle` revoke hook all drop the affected sessions.
//! - A plain-HTTP dashboard may only bind loopback. A non-loopback
//!   bind requires dashboard TLS. Tokens/passwords are never accepted
//!   or echoed in URLs; a freshly created/rotated token is rendered
//!   exactly once in the POST response with `Cache-Control: no-store`.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use tunnello_obs::doctor::CheckStatus as DoctorStatus;
use tunnello_proto::{Limits, TunnelKind};

use crate::abuse::{AccountStatus, ReportStatus, ReportTargetKind};
use crate::rbac::{can_manage_user, can_modify_token, required_role, Actor, Role, BOOTSTRAP_OWNER};
use crate::sso::{OidcClient, OidcConfig, TotpConfig, TotpGuard};
use crate::store::{NewToken, QuotaUpdate};
use crate::{now_unix_secs, BrokerError, BrokerState, TlsConfig, TokenRecord};

/// Login brute-force policy for the dashboard.
#[derive(Debug, Clone, Copy)]
pub struct LoginPolicy {
    /// Failures inside `window` that trigger a lockout.
    pub max_failures: u32,
    pub window: Duration,
    /// First lockout length; doubles per repeat lockout up to `lock_max`.
    pub lock_base: Duration,
    pub lock_max: Duration,
}

impl Default for LoginPolicy {
    fn default() -> Self {
        Self {
            max_failures: 5,
            window: Duration::from_secs(60),
            lock_base: Duration::from_secs(30),
            lock_max: Duration::from_secs(900),
        }
    }
}

/// Default concurrent-connection ceiling for the admin/portal
/// listener (lab.22 lane B). Before this cap the listener spawned
/// one task per accepted connection with no bound at all — the
/// only network surface in the broker without a semaphore (the WS
/// listener has the session cap, public HTTP/HTTPS/TCP share a
/// 4096 permit pool). That matters once `--portal` puts public
/// signup/login on this listener: a slowloris flood could hold
/// unbounded tasks/FDs, each buffering up to the 16 KiB head +
/// 64 KiB body caps. 256 is generous for an admin surface plus a
/// staging portal (one request per connection, no keep-alive)
/// while bounding the worst case; operators on small hosts can
/// lower it, larger portals can raise it inside the hard cap.
pub const DEFAULT_ADMIN_CONNECTIONS: usize = 256;
/// Hard cap on [`DashboardConfig::max_connections`], however
/// configured — aligned with the public-listener permit pool so
/// no single surface can be configured effectively unbounded.
/// 0 is never unlimited.
pub const MAX_ADMIN_CONNECTIONS: usize = 4096;

/// Embedded dashboard configuration. `None` in `BrokerConfig` means no
/// admin listener at all (the broker then exposes no dashboard and no
/// metrics endpoint).
#[derive(Debug, Clone)]
pub struct DashboardConfig {
    pub bind: SocketAddr,
    /// Argon2id PHC hash of the admin password, never the password.
    pub password_hash: String,
    /// When set, a password change from the dashboard rewrites this
    /// file (mode 600) with the new hash. Without it, a change lasts
    /// only for this process and the UI says so.
    pub password_file: Option<PathBuf>,
    /// TLS material for the admin listener. Required for any
    /// non-loopback bind; also forces the `Secure` cookie flag.
    pub tls: Option<TlsConfig>,
    /// Expected DNS names for the admin certificate (lab.17 lane
    /// B): the concrete host(s) operators dial. When non-empty, a
    /// hot-reload candidate whose leaf SANs do not cover every
    /// name (exact, or a single-label wildcard covering it) is
    /// rejected fail-closed and the previous certificate keeps
    /// serving; startup only warns. Empty (default) = no SAN
    /// expectation, as before. Setting names without `tls`
    /// refuses startup. CLI: `--admin-tls-expected-name`
    /// (repeatable).
    pub tls_expected_names: Vec<String>,
    /// Set the `Secure` cookie flag even on a plain listener, for a
    /// deployment where a TLS-terminating proxy fronts the dashboard.
    pub secure_cookie: bool,
    /// Absolute session lifetime.
    pub session_ttl: Duration,
    /// Concurrent connections admitted on the admin/portal
    /// listener; excess connections are dropped at accept time
    /// (fail-closed, before any TLS or request work). Must be
    /// within `1..=MAX_ADMIN_CONNECTIONS`; 0 is never unlimited.
    /// CLI: `serve --admin-max-connections <n>`.
    pub max_connections: usize,
    /// Show a visible "DEMO" badge (staging/screenshot data only).
    pub demo_label: bool,
    pub login_policy: LoginPolicy,
    /// Optional basic OIDC SSO (one IdP, `sub` allowlist; maps to
    /// the bootstrap owner). `None` keeps password-only login.
    /// See `crate::sso` for the scope boundary (SAML/SCIM/multi-IdP
    /// are commercial team tier, not core).
    pub oidc: Option<OidcConfig>,
    /// Optional TOTP second factor for the bootstrap owner,
    /// required after either first factor (password or OIDC).
    pub totp: Option<TotpConfig>,
    /// Customer self-service portal (lab.5, `crate::portal`) on
    /// this listener under `/portal`. Default OFF: public signup
    /// is a staging opt-in, never a surprise on an existing
    /// install. Needs the SQLite store; without it portal routes
    /// answer 503.
    pub portal_enabled: bool,
    /// Operator key file (base64, 32 bytes, mode 600) sealing
    /// portal customers' TOTP secrets at rest (lab.6,
    /// `crate::portal_mfa`). `None` = portal MFA enrolment refused
    /// and MFA-enabled customers cannot sign in (fail-closed,
    /// never a silent single-factor downgrade). Create with
    /// `admin portal-mfa-keygen`.
    pub portal_mfa_key_file: Option<PathBuf>,
    /// Lab.6 portal mail is MOCK-ONLY in this build: messages are
    /// captured in memory and optionally mirrored to this local
    /// outbox directory for the staging operator to read by hand.
    /// There is no SMTP client or credential anywhere in the
    /// broker, so nothing can be sent for real. `None` (default)
    /// keeps capture in memory only.
    pub portal_mail_outbox: Option<PathBuf>,
    /// Pre-built mock transport (tests inject one to inspect the
    /// captured mail). When set it wins over `portal_mail_outbox`.
    /// Still mock-only — the type has no network capability.
    pub portal_mock_mailer: Option<std::sync::Arc<crate::mail::MockSmtpTransport>>,
    /// Lab.7 portal passkey (WebAuthn) relying-party lock:
    /// operator-configured RP ID + origin, never derived from
    /// request headers. `None` (default) = passkey routes refuse
    /// and TOTP stays the only second factor (fail-closed, never a
    /// single-factor downgrade). Needs `portal_enabled`.
    pub portal_webauthn: Option<crate::portal_webauthn::PortalWebauthnConfig>,
}

impl DashboardConfig {
    pub fn new(bind: SocketAddr, password_hash: String) -> Self {
        Self {
            bind,
            password_hash,
            password_file: None,
            tls: None,
            tls_expected_names: Vec::new(),
            secure_cookie: false,
            session_ttl: Duration::from_secs(8 * 60 * 60),
            max_connections: DEFAULT_ADMIN_CONNECTIONS,
            demo_label: false,
            login_policy: LoginPolicy::default(),
            oidc: None,
            totp: None,
            portal_enabled: false,
            portal_mfa_key_file: None,
            portal_mail_outbox: None,
            portal_mock_mailer: None,
            portal_webauthn: None,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), BrokerError> {
        if self.tls.is_none() && !self.bind.ip().is_loopback() {
            return Err(BrokerError::Config(
                "refusing plain-HTTP dashboard on a non-loopback bind; \
                 bind loopback or configure dashboard TLS"
                    .to_string(),
            ));
        }
        if PasswordHash::new(&self.password_hash).is_err() {
            return Err(BrokerError::Config(
                "admin password hash is not a valid Argon2 PHC string".to_string(),
            ));
        }
        if self.max_connections == 0 || self.max_connections > MAX_ADMIN_CONNECTIONS {
            return Err(BrokerError::Config(format!(
                "dashboard max_connections must be within 1..={MAX_ADMIN_CONNECTIONS} \
                 (fail-closed, 0 is not unlimited)"
            )));
        }
        if self.session_ttl.is_zero() || self.session_ttl > Duration::from_secs(7 * 24 * 3600) {
            return Err(BrokerError::Config(
                "dashboard session_ttl must be within 1s..=7d".to_string(),
            ));
        }
        if self.login_policy.max_failures == 0
            || self.login_policy.window.is_zero()
            || self.login_policy.lock_base.is_zero()
        {
            return Err(BrokerError::Config(
                "dashboard login policy values must be > 0".to_string(),
            ));
        }
        if let Some(oidc) = &self.oidc {
            oidc.validate()?;
        }
        if let Some(totp) = &self.totp {
            // Load now so a broken MFA setup fails startup instead
            // of silently downgrading to single-factor login.
            TotpGuard::load(totp)?;
        }
        if let Some(key_file) = &self.portal_mfa_key_file {
            crate::portal_mfa::load_portal_mfa_key(key_file)?;
        }
        if let Some(webauthn) = &self.portal_webauthn {
            if !self.portal_enabled {
                return Err(BrokerError::Config(
                    "portal webauthn needs the portal enabled".to_string(),
                ));
            }
            // Build now so a bad RP ID/origin fails startup instead
            // of widening or silently disabling the origin check.
            webauthn.build()?;
        }
        Ok(())
    }

    fn cookie_secure(&self) -> bool {
        self.secure_cookie || self.tls.is_some()
    }
}

/// Hash an admin password with Argon2id (library default parameters).
/// The result is a PHC string safe to store in a mode-600 file.
pub fn hash_admin_password(password: &str) -> Result<String, BrokerError> {
    if password.chars().count() < 12 {
        return Err(BrokerError::Config(
            "admin password must be at least 12 characters".to_string(),
        ));
    }
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| BrokerError::Config(format!("cannot hash admin password: {e}")))
}

pub(crate) fn verify_admin_password(phc: &str, password: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Argon2 concurrency budget (lab.4, `docs/resource-budget.md`).
/// One operation allocates the Argon2id default working set
/// (m = 19,456 KiB) plus overhead; measured on lamqt-ev the broker
/// RSS peak grew ~19.6 MiB per extra concurrent login, unbounded
/// (1/2/4/8 concurrent logins: VmHWM 25.4/44.5/82.6/158.7 MiB).
/// Capping at 2 concurrent bounds the Argon2 peak delta to
/// ~39 MiB regardless of how many login attempts arrive; a short
/// queue absorbs a legitimate burst (a few operators signing in
/// at once), and anything beyond it fails closed with `429`
/// instead of allocating. These are constants, not operator
/// knobs, so the memory budget stays computable from the code.
pub(crate) const ARGON2_MAX_CONCURRENT: usize = 2;
pub(crate) const ARGON2_MAX_QUEUED: usize = 4;
/// Longest a queued operation waits for a slot. One verify took
/// ~46 ms on the lab host; even a 10x slower VPS drains the full
/// queue (2 rounds) in ~1 s, so 5 s only trips under real overload.
pub(crate) const ARGON2_QUEUE_TIMEOUT: Duration = Duration::from_secs(5);

/// Dashboard/portal handler gate budget (lab.27). Handler bodies
/// are synchronous-store work (session revalidation alone is
/// three store reads per portal request) and used to run inline
/// on async workers with no bound: one writer holding the store
/// mutex through its 5 s busy timeout plus a request flood could
/// occupy every worker (measured red: `/healthz` took 5.01 s on
/// a 2-worker runtime). The store serialises on one mutex anyway,
/// so 8 concurrent handlers is already generous parallelism for
/// rendering; 32 queued absorbs a legitimate burst (a portal
/// page load is a handful of requests). Beyond that, or when the
/// queue wait exceeds the deadline, the request fails closed
/// with a counted `503` instead of queueing unbounded. Constants,
/// not operator knobs, like the Argon2 budget above: the worst
/// case stays computable from the code (8 blocking threads +
/// 32 queued connection tasks, inside the connection ceiling).
pub(crate) const HANDLER_GATE_MAX_CONCURRENT: usize = 8;
pub(crate) const HANDLER_GATE_MAX_QUEUED: usize = 32;
/// Longest a queued handler waits for a slot. A healthy store
/// drains 40 handlers in well under a second (each is a few
/// indexed reads/writes serialised on the mutex); 2 s only trips
/// when the store is hung or genuinely overloaded, and then a
/// fast `503` + retry beats an unbounded silent queue.
pub(crate) const HANDLER_GATE_QUEUE_TIMEOUT: Duration = Duration::from_secs(2);
/// Longest an admitted handler may run before the caller is
/// answered `503` (counted). Generous on purpose: the slowest
/// legitimate handlers are domain verification (DNS, 5 s per
/// query with hops/retries) and OIDC callback (10 s HTTP
/// timeout). The blocking task itself cannot be cancelled, so
/// it keeps its gate permit until it actually finishes — the
/// bound on blocking threads holds even if the store never
/// recovers — but no connection or async worker waits on it
/// past this deadline. A mutation that lands after the deadline
/// is the same class as a client disconnect mid-POST today;
/// the operator/customer sees `503` and can re-check state.
pub(crate) const HANDLER_GATE_EXEC_TIMEOUT: Duration = Duration::from_secs(60);

/// The gate refused the work: full, queue deadline passed,
/// execution deadline passed, or the blocking task panicked.
/// Callers must fail closed (Argon2: `429` with no state change
/// and no password-failure record — the password was never
/// checked, and counting it would let a flood lock out a
/// legitimate operator; handler gate: counted `503`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GateBusy;

/// Admission slot (running or queued). Released on drop, including
/// queue timeout and caller cancellation.
struct GateAdmission {
    in_system: Arc<AtomicUsize>,
}

impl Drop for GateAdmission {
    fn drop(&mut self) {
        self.in_system.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Bounded-concurrency gate: admission (running + queued) is
/// capped, the queue wait is deadline-bound, and admitted work
/// runs on a blocking thread. The permit and the admission slot
/// move into the blocking task, so they are held for the whole
/// run even if the awaiting request future is cancelled or times
/// out (a client disconnect cannot free a slot while the work —
/// an Argon2 allocation, a store write — is still live).
pub(crate) struct BoundedGate {
    semaphore: Arc<Semaphore>,
    in_system: Arc<AtomicUsize>,
    max_in_system: usize,
    queue_timeout: Duration,
}

impl BoundedGate {
    fn new(max_concurrent: usize, max_queued: usize, queue_timeout: Duration) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_concurrent)),
            in_system: Arc::new(AtomicUsize::new(0)),
            max_in_system: max_concurrent + max_queued,
            queue_timeout,
        }
    }

    /// Take an admission slot and wait (deadline-bound) for a
    /// running permit. Both move into the blocking task.
    async fn admit(&self) -> Result<(OwnedSemaphorePermit, GateAdmission), GateBusy> {
        // Admission first: running + queued is bounded, so a flood
        // cannot pile up unbounded waiting tasks either.
        let mut current = self.in_system.load(Ordering::SeqCst);
        loop {
            if current >= self.max_in_system {
                return Err(GateBusy);
            }
            match self.in_system.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        let admission = GateAdmission {
            in_system: self.in_system.clone(),
        };
        let permit = match timeout(self.queue_timeout, self.semaphore.clone().acquire_owned()).await
        {
            Ok(Ok(permit)) => permit,
            // Queue timeout or a closed semaphore: fail closed.
            // `admission` drops here, freeing the queue slot.
            _ => return Err(GateBusy),
        };
        Ok((permit, admission))
    }

    pub(crate) async fn run<T, F>(&self, work: F) -> Result<T, GateBusy>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let (permit, admission) = self.admit().await?;
        // The work is deliberately expensive or synchronous-store
        // bound; keep it off the async workers. A panicked
        // blocking task also fails closed.
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _admission = admission;
            work()
        })
        .await
        .map_err(|_| GateBusy)
    }

    /// Run an async handler body on a blocking thread under the
    /// gate (lab.27 dashboard/portal). The handler is async only
    /// because a few sub-operations are (Argon2 gate, OIDC HTTP,
    /// domain-verify `spawn_blocking`); the bulk of it is
    /// synchronous store work that must not occupy an async
    /// worker. `Handle::block_on` on the blocking thread drives
    /// the handler future there; anything it spawns or awaits
    /// (timers, IO, nested `spawn_blocking`) still runs on the
    /// runtime. Execution is deadline-bound for the caller: on
    /// timeout the caller fails closed while the blocking task
    /// keeps its permit until it actually finishes, so the
    /// blocking-thread bound holds against a hung store.
    pub(crate) async fn run_handler<T, F, Fut>(
        &self,
        make_future: F,
        exec_timeout: Duration,
    ) -> Result<T, GateBusy>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = T>,
        T: Send + 'static,
    {
        let (permit, admission) = self.admit().await?;
        let handle = tokio::runtime::Handle::current();
        let join = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _admission = admission;
            handle.block_on(make_future())
        });
        match timeout(exec_timeout, join).await {
            Ok(Ok(value)) => Ok(value),
            // Panicked handler, or execution deadline: fail
            // closed. On deadline the detached blocking task
            // still holds its permit/admission until it returns.
            _ => Err(GateBusy),
        }
    }
}

/// The Argon2 gate is a `BoundedGate` with the Argon2 budget.
pub(crate) type Argon2Gate = BoundedGate;

impl Default for Argon2Gate {
    fn default() -> Self {
        Self::new(
            ARGON2_MAX_CONCURRENT,
            ARGON2_MAX_QUEUED,
            ARGON2_QUEUE_TIMEOUT,
        )
    }
}

pub(crate) fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn sha256_hex(data: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Constant-time equality for CSRF tokens (lengths are fixed in
/// practice; a length mismatch still scans the longer input).
pub(crate) fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

/// How the operator proved the first factor. Recorded on the
/// session and in audit details (never the OIDC subject itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthMethod {
    Password,
    Oidc,
}

impl AuthMethod {
    fn audit_tag(&self) -> &'static str {
        match self {
            AuthMethod::Password => "password",
            AuthMethod::Oidc => "oidc",
        }
    }
}

/// Lifetime of a half-authenticated session waiting for its TOTP
/// code. It can reach only the MFA form, nothing else.
const MFA_PENDING_TTL_SECS: i64 = 300;

struct AdminSession {
    csrf: String,
    expires_at: i64,
    actor: Actor,
    /// Session generation at mint time. Revoking every session
    /// bumps the generation, so even a session record that somehow
    /// survives the map clear is refused from then on.
    generation: u64,
    /// Store `session_generation` of a database user at mint time
    /// (`None` for the bootstrap owner, who has no store row). A
    /// role/disable/password change bumps the store value, so the
    /// session is refused on its next request even when the change
    /// came from the CLI or another broker (F-CLI-DEMOTE).
    user_generation: Option<i64>,
    method: AuthMethod,
    /// True between first factor and TOTP; such a session is not
    /// authenticated for any dashboard page or action.
    mfa_pending: bool,
}

#[derive(Default)]
struct LoginGuardEntry {
    failures: Vec<Instant>,
    locked_until: Option<Instant>,
    lock_level: u32,
}

pub(crate) struct DashboardState {
    password_hash: RwLock<String>,
    password_file: Option<PathBuf>,
    secure_cookie: bool,
    session_ttl: Duration,
    demo_label: bool,
    login_policy: LoginPolicy,
    /// Keyed by SHA-256 of the session id, so the raw id never sits
    /// in a map key that could be dumped or logged by accident.
    sessions: Mutex<HashMap<String, AdminSession>>,
    /// Bumped by every revoke-all; sessions minted under an older
    /// generation are dead even if their record lingers.
    generation: std::sync::atomic::AtomicU64,
    login_guard: Mutex<HashMap<IpAddr, LoginGuardEntry>>,
    /// Bounds concurrent Argon2 memory (see `Argon2Gate`).
    argon2_gate: Argon2Gate,
    /// Bounds dashboard/portal handler execution (lab.27): every
    /// handler runs on a blocking thread under this gate, so
    /// synchronous store work cannot occupy async workers.
    handler_gate: BoundedGate,
    /// Bounds concurrent admin/portal connections (lab.22 lane B):
    /// one permit per accepted connection, held for its whole
    /// lifetime (TLS handshake + request + response).
    conn_semaphore: Arc<Semaphore>,
    oidc: Option<Arc<OidcClient>>,
    totp: Option<Arc<TotpGuard>>,
    /// Customer portal (lab.5): own sessions/guards, shared
    /// Argon2 gate + cookie policy via the accessors below.
    pub(crate) portal: crate::portal::PortalState,
    portal_enabled: bool,
    /// Loaded portal-MFA sealing key, if configured. Never logged.
    portal_mfa_key: Option<[u8; 32]>,
    /// Lab.7 passkey verifier built from the locked RP config.
    portal_webauthn: Option<std::sync::Arc<webauthn_rs::Webauthn>>,
}

impl DashboardState {
    pub(crate) fn from_config(config: &DashboardConfig) -> Result<Self, BrokerError> {
        Ok(Self {
            password_hash: RwLock::new(config.password_hash.clone()),
            password_file: config.password_file.clone(),
            secure_cookie: config.cookie_secure(),
            session_ttl: config.session_ttl,
            demo_label: config.demo_label,
            login_policy: config.login_policy,
            sessions: Mutex::new(HashMap::new()),
            generation: std::sync::atomic::AtomicU64::new(1),
            login_guard: Mutex::new(HashMap::new()),
            argon2_gate: Argon2Gate::default(),
            handler_gate: BoundedGate::new(
                HANDLER_GATE_MAX_CONCURRENT,
                HANDLER_GATE_MAX_QUEUED,
                HANDLER_GATE_QUEUE_TIMEOUT,
            ),
            // `validate` refuses out-of-range values at startup;
            // clamp here too so no construction path can widen
            // past the hard cap or wedge at zero permits.
            conn_semaphore: Arc::new(Semaphore::new(
                config.max_connections.clamp(1, MAX_ADMIN_CONNECTIONS),
            )),
            oidc: config.oidc.clone().map(|c| Arc::new(OidcClient::new(c))),
            totp: match &config.totp {
                Some(totp) => Some(Arc::new(TotpGuard::load(totp)?)),
                None => None,
            },
            portal: crate::portal::PortalState::new(
                config.login_policy,
                config.portal_mock_mailer.clone().unwrap_or_else(|| {
                    std::sync::Arc::new(match &config.portal_mail_outbox {
                        Some(dir) => crate::mail::MockSmtpTransport::with_outbox_dir(dir.clone()),
                        None => crate::mail::MockSmtpTransport::in_memory(),
                    })
                }),
            ),
            portal_enabled: config.portal_enabled,
            portal_mfa_key: match &config.portal_mfa_key_file {
                Some(path) => Some(crate::portal_mfa::load_portal_mfa_key(path)?),
                None => None,
            },
            portal_webauthn: match &config.portal_webauthn {
                Some(cfg) => Some(std::sync::Arc::new(cfg.build()?)),
                None => None,
            },
        })
    }

    pub(crate) fn portal_mfa_key(&self) -> Option<&[u8; 32]> {
        self.portal_mfa_key.as_ref()
    }

    pub(crate) fn portal_webauthn(&self) -> Option<&webauthn_rs::Webauthn> {
        self.portal_webauthn.as_deref()
    }

    pub(crate) fn argon2_gate(&self) -> &Argon2Gate {
        &self.argon2_gate
    }

    pub(crate) fn cookie_secure(&self) -> bool {
        self.secure_cookie
    }

    pub(crate) fn demo_label(&self) -> bool {
        self.demo_label
    }

    pub(crate) fn session_ttl_secs(&self) -> u64 {
        self.session_ttl.as_secs()
    }

    fn session_cookie(&self, session_id: &str) -> String {
        self.session_cookie_max_age(session_id, self.session_ttl.as_secs())
    }

    fn session_cookie_max_age(&self, session_id: &str, max_age: u64) -> String {
        let mut cookie = format!(
            "tunnello_admin={session_id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}"
        );
        if self.secure_cookie {
            cookie.push_str("; Secure");
        }
        cookie
    }

    /// Cookie binding an OIDC flow to the browser that started it.
    /// `SameSite=Lax` (not Strict) because the IdP callback is a
    /// cross-site top-level GET; scoped to the callback path and
    /// short-lived. The session cookie stays `Strict`.
    fn oidc_binding_cookie(&self, binding: &str) -> String {
        let mut cookie = format!(
            "tunnello_oidc={binding}; HttpOnly; SameSite=Lax; Path=/login/oidc; Max-Age=600"
        );
        if self.secure_cookie {
            cookie.push_str("; Secure");
        }
        cookie
    }

    fn cleared_oidc_binding_cookie(&self) -> String {
        let mut cookie =
            "tunnello_oidc=; HttpOnly; SameSite=Lax; Path=/login/oidc; Max-Age=0".to_string();
        if self.secure_cookie {
            cookie.push_str("; Secure");
        }
        cookie
    }

    fn cleared_cookie(&self) -> String {
        let mut cookie =
            "tunnello_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0".to_string();
        if self.secure_cookie {
            cookie.push_str("; Secure");
        }
        cookie
    }

    fn create_session(
        &self,
        actor: Actor,
        method: AuthMethod,
        user_generation: Option<i64>,
    ) -> (String, String) {
        self.mint_session(
            actor,
            method,
            user_generation,
            false,
            self.session_ttl.as_secs() as i64,
        )
    }

    fn create_mfa_pending_session(&self, actor: Actor, method: AuthMethod) -> (String, String) {
        self.mint_session(actor, method, None, true, MFA_PENDING_TTL_SECS)
    }

    fn mint_session(
        &self,
        actor: Actor,
        method: AuthMethod,
        user_generation: Option<i64>,
        mfa_pending: bool,
        ttl_secs: i64,
    ) -> (String, String) {
        let session_id = random_hex(32);
        let csrf = random_hex(32);
        let mut sessions = self.sessions.lock().unwrap();
        let now = now_unix_secs();
        sessions.retain(|_, s| s.expires_at > now);
        sessions.insert(
            sha256_hex(&session_id),
            AdminSession {
                csrf: csrf.clone(),
                expires_at: now + ttl_secs,
                actor,
                generation: self.generation.load(std::sync::atomic::Ordering::SeqCst),
                user_generation,
                method,
                mfa_pending,
            },
        );
        (session_id, csrf)
    }

    /// Returns (CSRF token, actor) when the presented id is a live,
    /// fully authenticated session of the current generation.
    /// MFA-pending, expired and revoked-generation sessions are
    /// refused here, so no dashboard page or action can ever be
    /// reached half-authenticated.
    fn session_actor(&self, session_id: &str) -> Option<(String, Actor, Option<i64>)> {
        let key = sha256_hex(session_id);
        let generation = self.generation.load(std::sync::atomic::Ordering::SeqCst);
        let mut sessions = self.sessions.lock().unwrap();
        match sessions.get(&key) {
            Some(s)
                if s.expires_at > now_unix_secs()
                    && s.generation == generation
                    && !s.mfa_pending =>
            {
                Some((s.csrf.clone(), s.actor.clone(), s.user_generation))
            }
            Some(s) if s.mfa_pending && s.expires_at > now_unix_secs() => None,
            Some(_) => {
                sessions.remove(&key);
                None
            }
            None => None,
        }
    }

    /// The MFA form's view of a half-authenticated session:
    /// (csrf, actor, first-factor method). Anything else refused.
    fn mfa_pending_session(&self, session_id: &str) -> Option<(String, Actor, AuthMethod)> {
        let key = sha256_hex(session_id);
        let generation = self.generation.load(std::sync::atomic::Ordering::SeqCst);
        let mut sessions = self.sessions.lock().unwrap();
        match sessions.get(&key) {
            Some(s)
                if s.mfa_pending
                    && s.expires_at > now_unix_secs()
                    && s.generation == generation =>
            {
                Some((s.csrf.clone(), s.actor.clone(), s.method))
            }
            Some(s) if !s.mfa_pending && s.expires_at > now_unix_secs() => None,
            Some(_) => {
                sessions.remove(&key);
                None
            }
            None => None,
        }
    }

    /// Update the cached role of every session of one user after a
    /// role change (the per-request store re-read is authoritative;
    /// this keeps the session copy from going stale in between).
    fn refresh_actor_role(&self, username: &str, role: Role) {
        for session in self.sessions.lock().unwrap().values_mut() {
            if session.actor.username == username {
                session.actor.role = role;
            }
        }
    }

    fn drop_sessions_for(&self, username: &str) -> usize {
        let mut sessions = self.sessions.lock().unwrap();
        let before = sessions.len();
        sessions.retain(|_, s| s.actor.username != username);
        before - sessions.len()
    }

    fn drop_session(&self, session_id: &str) {
        self.sessions
            .lock()
            .unwrap()
            .remove(&sha256_hex(session_id));
    }

    /// Revoke every admin session (full and MFA-pending): bump the
    /// generation and clear the table. Used by the owner's
    /// "đăng xuất mọi phiên", an owner password change, and the
    /// `BrokerHandle` hook. Returns how many sessions were dropped.
    pub(crate) fn revoke_all_sessions(&self) -> usize {
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut sessions = self.sessions.lock().unwrap();
        let dropped = sessions.len();
        sessions.clear();
        dropped
    }

    fn login_locked(&self, ip: IpAddr) -> bool {
        let guard = self.login_guard.lock().unwrap();
        let now = Instant::now();
        match guard.get(&ip) {
            Some(entry) => entry.locked_until.map(|until| until > now).unwrap_or(false),
            // Full-locked fail-closed (lab.29 lane E
            // integrator), same named behaviour as the portal
            // guard: a new key is treated as locked while
            // every slot is locked.
            None => {
                guard.len() >= crate::portal::GUARD_MAP_CAP
                    && guard
                        .values()
                        .all(|e| e.locked_until.map(|u| u > now).unwrap_or(false))
            }
        }
    }

    /// Record a failed login; returns true when this failure started
    /// a lockout.
    fn record_login_failure(&self, ip: IpAddr) -> bool {
        let policy = self.login_policy;
        let mut guard = self.login_guard.lock().unwrap();
        if !guard.contains_key(&ip) && guard.len() >= crate::portal::GUARD_MAP_CAP {
            let now = Instant::now();
            let before = guard.len();
            guard.retain(|_, e| {
                e.locked_until.map(|u| u > now).unwrap_or(false)
                    || e.failures
                        .iter()
                        .any(|t| now.duration_since(*t) < policy.window)
            });
            crate::portal::note_guard_evicted(before - guard.len());
            if guard.len() >= crate::portal::GUARD_MAP_CAP {
                let mut candidates: Vec<(Option<Instant>, IpAddr)> = guard
                    .iter()
                    .filter(|(_, e)| e.locked_until.map(|u| u <= now).unwrap_or(true))
                    .map(|(k, e)| (e.failures.first().copied(), *k))
                    .collect();
                candidates.sort_by_key(|(t, _)| *t);
                for (_, k) in candidates {
                    if guard.len() < crate::portal::GUARD_MAP_CAP - 999 {
                        break;
                    }
                    if guard.remove(&k).is_some() {
                        crate::portal::note_guard_evicted(1);
                    }
                }
                if guard.len() >= crate::portal::GUARD_MAP_CAP {
                    // Full-locked: counted fail-closed; the
                    // new key is treated as locked by
                    // `login_locked`, never silently allowed
                    // with an unrecorded failure.
                    crate::portal::note_guard_fail_closed();
                    return false;
                }
            }
        }
        let entry = guard.entry(ip).or_default();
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
            true
        } else {
            false
        }
    }

    fn record_login_success(&self, ip: IpAddr) {
        self.login_guard.lock().unwrap().remove(&ip);
    }
}

// ---------------------------------------------------------------------------
// HTTP plumbing (hand-rolled like the rest of the broker; bounded head/body,
// one request per connection, security headers on every response)
// ---------------------------------------------------------------------------

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct Request {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: HashMap<String, String>,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) form: HashMap<String, String>,
    pub(crate) peer: SocketAddr,
}

impl Request {
    pub(crate) fn cookie(&self, name: &str) -> Option<String> {
        let raw = self.headers.get("cookie")?;
        for part in raw.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                if k == name && !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
        None
    }

    pub(crate) fn theme(&self) -> &'static str {
        match self.query.get("theme").map(|s| s.as_str()) {
            Some("dark") => "dark",
            Some("light") => "light",
            _ => "auto",
        }
    }
}

pub(crate) struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
    /// Content-Security-Policy override. `None` = the strict
    /// default (`default-src 'none'`, no script at all). Only the
    /// lab.7 portal passkey pages opt into a scoped script/connect
    /// policy, and only when passkey is configured.
    csp: Option<&'static str>,
}

impl Response {
    pub(crate) fn html(status: u16, body: String) -> Self {
        Self {
            status,
            content_type: "text/html; charset=utf-8",
            body: body.into_bytes(),
            headers: Vec::new(),
            csp: None,
        }
    }

    fn text(status: u16, content_type: &'static str, body: String) -> Self {
        Self {
            status,
            content_type,
            body: body.into_bytes(),
            headers: Vec::new(),
            csp: None,
        }
    }

    pub(crate) fn json(status: u16, body: String) -> Self {
        Self::text(status, "application/json", body)
    }

    pub(crate) fn with_csp(mut self, csp: &'static str) -> Self {
        self.csp = Some(csp);
        self
    }

    pub(crate) fn redirect(location: &str) -> Self {
        let mut r = Self::html(
            303,
            format!(
                "<!doctype html><html lang=\"vi\"><body><p>Đang chuyển tới \
                 <a href=\"{}\">trang quản trị</a>…</p></body></html>",
                esc(location)
            ),
        );
        r.headers.push(("Location".into(), location.into()));
        r
    }

    pub(crate) fn with_header(mut self, name: &str, value: String) -> Self {
        self.headers.push((name.into(), value));
        self
    }

    pub(crate) fn status(&self) -> u16 {
        self.status
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        303 => "See Other",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

async fn write_response<S: AsyncWrite + Unpin>(stream: &mut S, resp: &Response) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: {}\r\n",
        resp.status,
        reason(resp.status),
        resp.content_type,
        resp.body.len(),
        resp.csp.unwrap_or(
            "default-src 'none'; style-src 'unsafe-inline'; \
             form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        )
    );
    for (name, value) in &resp.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    // A reader that never drains must not hold its connection
    // permit forever (lab.22 lane B): the whole response write
    // shares the same total deadline as the request read.
    let _ = timeout(IO_TIMEOUT, async {
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(&resp.body).await;
        let _ = stream.shutdown().await;
    })
    .await;
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_pairs(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.entry(percent_decode(k))
            .or_insert_with(|| percent_decode(v));
    }
    map
}

async fn read_request<S: AsyncRead + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
) -> Result<Request, u16> {
    read_request_deadline(stream, peer, IO_TIMEOUT).await
}

/// Read one request under a **total** deadline (lab.22 lane B).
/// The per-read timeouts inside only bound gaps between reads, so
/// a client trickling one byte just inside each gap could hold a
/// connection (and its permit) for head-cap x gap — hours. The
/// public HTTP listener already wraps its head read in one total
/// timeout; the admin/portal listener now does the same for
/// head + body together. 10 s is generous for a <=64 KiB form.
async fn read_request_deadline<S: AsyncRead + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
    deadline: Duration,
) -> Result<Request, u16> {
    match timeout(deadline, read_request_inner(stream, peer)).await {
        Ok(result) => result,
        Err(_) => Err(400),
    }
}

async fn read_request_inner<S: AsyncRead + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
) -> Result<Request, u16> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let head_len = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEAD {
            return Err(431);
        }
        let mut chunk = [0u8; 4096];
        match timeout(IO_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => return Err(400),
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            _ => return Err(400),
        }
    };
    if head_len > MAX_HEAD {
        return Err(431);
    }
    let head = String::from_utf8_lossy(&buf[..head_len]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next().ok_or(400u16)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(400u16)?.to_string();
    let target = parts.next().ok_or(400u16)?.to_string();
    if !matches!(method.as_str(), "GET" | "POST") {
        return Err(405);
    }
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers
                .entry(k.trim().to_ascii_lowercase())
                .or_insert_with(|| v.trim().to_string());
        }
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_pairs(q)),
        None => (target, HashMap::new()),
    };
    let mut body: Vec<u8> = buf[head_len..].to_vec();
    if method == "POST" {
        let length: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .ok_or(400u16)?;
        if length > MAX_BODY {
            return Err(413);
        }
        while body.len() < length {
            let mut chunk = [0u8; 4096];
            match timeout(IO_TIMEOUT, stream.read(&mut chunk)).await {
                Ok(Ok(0)) => return Err(400),
                Ok(Ok(n)) => body.extend_from_slice(&chunk[..n]),
                _ => return Err(400),
            }
        }
        body.truncate(length);
    }
    let form = if method == "POST" {
        parse_pairs(&String::from_utf8_lossy(&body))
    } else {
        HashMap::new()
    };
    Ok(Request {
        method,
        path,
        query,
        headers,
        form,
        peer,
    })
}

/// Admin accept loop. Spawned by `start_broker` when a dashboard is
/// configured; stops on the broker shutdown signal.
pub(crate) async fn run_admin_listener(
    listener: TcpListener,
    state: Arc<BrokerState>,
    dash: Arc<DashboardState>,
    tls_acceptor: Option<TlsAcceptor>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let accepted = tokio::select! {
            _ = shutdown.changed() => break,
            a = listener.accept() => a,
        };
        let (stream, peer) = match accepted {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        // Fail-closed connection ceiling (lab.22 lane B), checked
        // before any TLS/request work: no permit, no task. Excess
        // connections are dropped without a response — on a TLS
        // listener there is no plain channel to answer on, and a
        // uniform drop gives a flooder no oracle. Legitimate
        // clients retry; the ceiling is operator-tunable inside
        // the hard cap (`--admin-max-connections`).
        let permit = match dash.conn_semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let state = state.clone();
        let dash = dash.clone();
        let tls_acceptor = tls_acceptor.clone();
        tokio::spawn(async move {
            let _permit = permit;
            match tls_acceptor {
                Some(acceptor) => {
                    if let Ok(Ok(mut tls_stream)) =
                        timeout(IO_TIMEOUT, acceptor.accept(stream)).await
                    {
                        serve_conn(&mut tls_stream, peer, &state, &dash).await;
                    }
                }
                None => {
                    let mut stream = stream;
                    serve_conn(&mut stream, peer, &state, &dash).await;
                }
            }
        });
    }
}

async fn serve_conn<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
) {
    let resp = match read_request(stream, peer).await {
        Ok(req) => match obs_bypass(state, &req) {
            // Health/readiness and loopback metrics never queue
            // behind the store or the handler gate (lab.27): they
            // serve only the bounded-wait observability cache.
            Some(resp) => resp,
            None => {
                // Every other dashboard/portal handler runs on a
                // blocking thread under the bounded handler gate:
                // its synchronous store work cannot occupy an
                // async worker, queue unbounded, or wait past the
                // queue/execution deadlines. Excess fails closed
                // with a counted 503; auth, tenant, CSRF and
                // rate-limit checks inside the handler are
                // unchanged — the gate only bounds where and how
                // many handlers run, never what they allow.
                let handler_state = state.clone();
                let handler_dash = dash.clone();
                match dash
                    .handler_gate
                    .run_handler(
                        move || handle(handler_state, handler_dash, req),
                        HANDLER_GATE_EXEC_TIMEOUT,
                    )
                    .await
                {
                    Ok(resp) => resp,
                    Err(GateBusy) => {
                        // Counted, not logged per request: a
                        // flood must not become log spam. The
                        // counter is the operator signal.
                        state.metrics.inc_admin_gate_rejected();
                        Response::html(
                            503,
                            simple_page(
                                "Hệ thống đang bận",
                                "Bảng điều khiển đang xử lý quá nhiều yêu cầu cùng lúc \
                                 (hoặc kho dữ liệu đang chậm). Hãy đợi vài giây, tải lại \
                                 trang để kiểm tra trạng thái rồi mới thử lại thao tác.",
                            ),
                        )
                        .with_header("Retry-After", "2".to_string())
                    }
                }
            }
        },
        Err(status) => Response::html(
            status,
            simple_page(
                "Yêu cầu không hợp lệ",
                "Trình duyệt gửi yêu cầu mà bảng điều khiển không đọc được. \
                 Hãy tải lại trang; nếu vẫn lỗi, kiểm tra kết nối tới broker.",
            ),
        ),
    };
    write_response(stream, &resp).await;
}

// ---------------------------------------------------------------------------
// Routing + actions
// ---------------------------------------------------------------------------

/// Metrics are aggregate-only, but still operator data: loopback peers
/// (the default bind) may scrape without a session; any other peer
/// must hold a valid admin session.
fn metrics_allowed(peer: IpAddr, authenticated: bool) -> bool {
    peer.is_loopback() || authenticated
}

fn forbidden_page(dash: &DashboardState, theme: &str, csrf: &str) -> Response {
    Response::html(
        403,
        layout(
            dash,
            "Không đủ quyền",
            "",
            theme,
            csrf,
            "<section class=\"card narrow\"><h2>Vai của bạn không được làm việc này</h2>\
             <p>Thao tác đã bị chặn ở máy chủ và được ghi vào nhật ký. Nếu bạn cần \
             quyền cao hơn, hãy nhờ quản trị viên nâng vai cho tài khoản của bạn.</p>\
             <p><a class=\"btn primary\" href=\"/overview\">Về Tổng quan</a></p></section>",
        ),
    )
}

/// Observability responses that bypass the handler gate
/// (lab.27): `/healthz` and `/readyz` always, `/metrics` for
/// loopback peers (the default scrape). They read only the
/// bounded-wait observability cache (`refresh_obs`, lab.25/26:
/// try-read or stale-counted, never a store-mutex queue), so a
/// hung store or a portal flood cannot starve health checks.
/// Non-loopback `/metrics` still goes through the gate and the
/// session check in `handle`, exactly as before. `None` = not a
/// bypass route; run the gated handler.
fn obs_bypass(state: &Arc<BrokerState>, req: &Request) -> Option<Response> {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/healthz") => Some(health_response(state, false)),
        ("GET", "/readyz") => Some(health_response(state, true)),
        ("GET", "/metrics") if req.peer.ip().is_loopback() => Some(metrics_response(state)),
        _ => None,
    }
}

fn health_response(state: &Arc<BrokerState>, ready: bool) -> Response {
    state.refresh_obs();
    let status = if ready {
        state.health.ready_http_status()
    } else {
        state.health.live_http_status()
    };
    Response::text(status, "application/json", state.health.render_json())
}

fn metrics_response(state: &Arc<BrokerState>) -> Response {
    state.refresh_obs();
    Response::text(
        200,
        "text/plain; version=0.0.4; charset=utf-8",
        state.metrics.render_prometheus(),
    )
}

/// Dashboard/portal handler. Runs on a blocking thread under
/// the handler gate (see `serve_conn`); takes owned `Arc`s so
/// the future can move into that thread. The body is unchanged
/// from the inline-async era: same auth, tenant, CSRF and
/// rate-limit checks in the same order.
async fn handle(state: Arc<BrokerState>, dash: Arc<DashboardState>, req: Request) -> Response {
    let state = &state;
    let dash = &dash;
    // Customer portal (lab.5): a separate surface with its own
    // cookie/session/store table. It runs before — and never
    // reads — the admin session, so portal and admin rights
    // cannot bleed into each other. Disabled = plain 404, the
    // same as any unknown path.
    if req.path == "/portal" || req.path.starts_with("/portal/") {
        if dash.portal_enabled {
            return crate::portal::handle_portal(state, dash, req).await;
        }
        return Response::html(
            404,
            simple_page(
                "Không tìm thấy trang",
                "Đường dẫn này không tồn tại trên broker này.",
            ),
        );
    }
    let session_id = req.cookie("tunnello_admin");
    let session = session_id.as_deref().and_then(|id| dash.session_actor(id));
    // Re-validate database users on every request: a demotion or
    // disable must take effect at once, not at next login. The
    // bootstrap owner has no database row and is always owner.
    let session = match (session, &session_id) {
        (Some((csrf, actor, user_generation)), Some(id)) if actor.username != BOOTSTRAP_OWNER => {
            match state
                .store()
                .and_then(|store| store.get_dashboard_user(&actor.username).ok().flatten())
            {
                // The generation must also match: a role, disable or
                // password change via CLI/dashboard/other broker
                // bumps it and revokes this session outright.
                Some(user)
                    if user.disabled_at.is_none()
                        && Some(user.session_generation) == user_generation =>
                {
                    Some((
                        csrf,
                        Actor {
                            username: actor.username,
                            role: user.role,
                        },
                    ))
                }
                _ => {
                    dash.drop_session(id);
                    None
                }
            }
        }
        (Some((csrf, actor, _)), _) => Some((csrf, actor)),
        (None, _) => None,
    };
    let csrf = session.as_ref().map(|(csrf, _)| csrf.clone());
    let theme = req.theme();

    match (req.method.as_str(), req.path.as_str()) {
        // Loopback health/metrics normally bypass the gate in
        // `serve_conn`; these arms keep the same answers for any
        // path that reaches the handler (non-loopback metrics
        // still needs a session, checked here as before).
        ("GET", "/healthz") => health_response(state, false),
        ("GET", "/readyz") => health_response(state, true),
        ("GET", "/metrics") => {
            if !metrics_allowed(req.peer.ip(), csrf.is_some()) {
                return Response::text(
                    401,
                    "text/plain; charset=utf-8",
                    "unauthorized\n".to_string(),
                );
            }
            metrics_response(state)
        }
        ("GET", "/login") => {
            if csrf.is_some() {
                return Response::redirect("/");
            }
            login_page(dash, theme, None, 200)
        }
        ("POST", "/login") => login_post(state, dash, &req, theme).await,
        ("GET", "/login/oidc") => oidc_begin(state, dash, &req, theme).await,
        ("GET", "/login/oidc/callback") => oidc_callback(state, dash, &req, theme).await,
        ("GET", "/login/mfa") => mfa_page(dash, &req, theme, None, 200),
        ("POST", "/login/mfa") => mfa_post(state, dash, &req, theme).await,
        ("GET", "/") => {
            if csrf.is_none() {
                return Response::redirect("/login");
            }
            Response::redirect("/overview")
        }
        _ => {
            // Everything below needs a live session.
            let (Some(session_id), Some((csrf, actor))) = (session_id, session) else {
                return Response::redirect("/login");
            };
            // RBAC: the route × role matrix is consulted before any
            // handler runs. Unknown routes fall through to 404/405.
            // Role comes only from the session/store — a `role=`
            // form/query/header value is never read here.
            if let Some(Some(required)) = required_role(&req.method, &req.path) {
                if !actor.role.at_least(required) {
                    state.audit_actor(
                        "rbac_denied",
                        None,
                        &format!(
                            "route={} {} required={}",
                            req.method,
                            req.path,
                            required.as_str()
                        ),
                        Some(&actor),
                    );
                    return forbidden_page(dash, theme, &csrf);
                }
            }
            // Ownership (IDOR) guard: an operator may only act on
            // tokens they created. Uniform 403 whether the token is
            // someone else's or does not exist, so ids cannot be
            // probed. Admin/owner are unrestricted.
            const TOKEN_OWNED_ROUTES: &[&str] = &[
                "/tokens/revoke",
                "/tokens/rotate",
                "/quota/set",
                "/domains/create",
                "/domains/verify",
                "/domains/revoke",
                "/domains/acme-begin",
                "/domains/acme-complete",
            ];
            if req.method == "POST"
                && TOKEN_OWNED_ROUTES.contains(&req.path.as_str())
                && actor.role == Role::Operator
            {
                let token_id = req.form.get("token_id").map(|s| s.as_str()).unwrap_or("");
                let created_by = state
                    .store()
                    .and_then(|store| store.token_created_by(token_id).ok().flatten().flatten());
                if !can_modify_token(&actor, created_by.as_deref()) {
                    state.audit_actor(
                        "rbac_denied",
                        None,
                        &format!("route={} {} reason=not_token_owner", req.method, req.path),
                        Some(&actor),
                    );
                    return forbidden_page(dash, theme, &csrf);
                }
            }
            if req.method == "POST" {
                let presented = req.form.get("csrf").map(|s| s.as_str()).unwrap_or("");
                if !ct_eq(presented, &csrf) {
                    return Response::html(
                        403,
                        layout(
                            dash,
                            "Không thực hiện được",
                            "",
                            theme,
                            &csrf,
                            "<section class=\"card narrow\"><h2>Phiên làm việc đã thay đổi</h2>\
                             <p>Yêu cầu thiếu mã xác nhận của phiên nên đã bị chặn để \
                             bảo vệ tài khoản quản trị. Hãy quay lại trang trước, tải lại \
                             rồi thử lại.</p>\
                             <p><a class=\"btn primary\" href=\"/overview\">Về Tổng quan</a></p></section>",
                        ),
                    );
                }
            }
            let resp = match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/overview") => overview_page(state, dash, theme, &csrf, &actor, None),
                ("GET", "/tunnels") => tunnels_page(state, dash, theme, &csrf),
                ("GET", "/tokens") => tokens_page(state, dash, theme, &csrf, None),
                ("GET", "/domains") => domains_page(state, dash, theme, &csrf, None),
                ("GET", "/quota") => quota_page(state, dash, theme, &csrf, None),
                ("GET", "/abuse") => abuse_page(state, dash, theme, &csrf, None),
                ("GET", "/logs") => logs_page(state, dash, theme, &csrf),
                ("POST", "/logout") => {
                    dash.drop_session(&session_id);
                    state.audit_actor("admin_logout", None, "via=dashboard", Some(&actor));
                    Response::redirect("/login")
                        .with_header("Set-Cookie", dash.cleared_cookie())
                }
                ("POST", "/logout-all") => {
                    // The owner revokes every account's sessions
                    // (incident response); any other role revokes
                    // only its own, so a viewer cannot kick the
                    // owner out.
                    let dropped = if actor.username == BOOTSTRAP_OWNER {
                        dash.revoke_all_sessions()
                    } else {
                        dash.drop_sessions_for(&actor.username)
                    };
                    state.audit_actor(
                        "admin_logout_all",
                        None,
                        &format!("via=dashboard sessions_revoked={dropped}"),
                        Some(&actor),
                    );
                    Response::redirect("/login")
                        .with_header("Set-Cookie", dash.cleared_cookie())
                }
                ("POST", "/tokens/create") => token_create(state, dash, &req, theme, &csrf, &actor),
                ("POST", "/tokens/revoke") => token_revoke(state, dash, &req, theme, &csrf),
                ("POST", "/tokens/rotate") => token_rotate(state, dash, &req, theme, &csrf),
                ("POST", "/domains/create") => domain_create(state, dash, &req, theme, &csrf),
                ("POST", "/domains/verify") => {
                    domain_verify(state, dash, &req, theme, &csrf).await
                }
                ("POST", "/domains/revoke") => domain_revoke(state, dash, &req, theme, &csrf),
                ("POST", "/domains/acme-begin") => {
                    domain_acme_begin(state, dash, &req, theme, &csrf)
                }
                ("POST", "/domains/acme-complete") => {
                    domain_acme_complete(state, dash, &req, theme, &csrf).await
                }
                ("POST", "/quota/set") => quota_set(state, dash, &req, theme, &csrf),
                ("POST", "/abuse/report") => abuse_report_create(state, dash, &req, theme, &csrf),
                ("POST", "/abuse/takedown") => abuse_takedown(state, dash, &req, theme, &csrf),
                ("POST", "/abuse/dismiss") => abuse_dismiss(state, dash, &req, theme, &csrf),
                ("POST", "/accounts/create") => account_create(state, dash, &req, theme, &csrf),
                ("POST", "/accounts/suspend") => account_suspend(state, dash, &req, theme, &csrf),
                ("POST", "/accounts/reactivate") => {
                    account_reactivate(state, dash, &req, theme, &csrf)
                }
                ("POST", "/users/create") => {
                    user_create(state, dash, &req, theme, &csrf, &actor).await
                }
                ("POST", "/users/role") => user_role(state, dash, &req, theme, &csrf, &actor),
                ("POST", "/users/disable") => {
                    user_disable(state, dash, &req, theme, &csrf, &actor)
                }
                ("POST", "/users/password") => {
                    user_password(state, dash, &req, theme, &csrf, &actor).await
                }
                ("POST", "/password/change") => {
                    password_change(state, dash, &req, theme, &csrf, &actor).await
                }
                ("GET", _) => Response::html(
                    404,
                    layout(
                        dash,
                        "Không tìm thấy trang",
                        "",
                        theme,
                        &csrf,
                        "<section class=\"card narrow\"><h2>Trang này không tồn tại</h2>\
                         <p>Đường dẫn có thể đã cũ. Hãy chọn một mục ở thanh điều hướng.</p>\
                         <p><a class=\"btn primary\" href=\"/overview\">Về Tổng quan</a></p></section>",
                    ),
                ),
                _ => Response::html(
                    405,
                    layout(
                        dash,
                        "Không hỗ trợ",
                        "",
                        theme,
                        &csrf,
                        "<section class=\"card narrow\"><h2>Thao tác không được hỗ trợ</h2>\
                         <p>Hãy quay lại trang trước và dùng nút trên giao diện.</p>\
                         <p><a class=\"btn primary\" href=\"/overview\">Về Tổng quan</a></p></section>",
                    ),
                ),
            };
            // Per-user audit for every mutating dashboard action.
            // Login/logout/password/user-management write their own
            // specific events; everything else lands here with the
            // actor, role, route and outcome status (never form
            // values beyond a well-formed token id).
            if req.method == "POST"
                && !matches!(
                    req.path.as_str(),
                    "/logout"
                        | "/logout-all"
                        | "/password/change"
                        | "/users/create"
                        | "/users/role"
                        | "/users/disable"
                        | "/users/password"
                )
                && required_role(&req.method, &req.path).is_some()
            {
                let token_id = req
                    .form
                    .get("token_id")
                    .filter(|id| {
                        id.starts_with("tok-")
                            && id.len() <= 128
                            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                    .map(|id| id.as_str());
                state.audit_actor(
                    "dashboard_action",
                    token_id,
                    &format!("route={} {} status={}", req.method, req.path, resp.status),
                    Some(&actor),
                );
            }
            resp
        }
    }
}

fn login_page(dash: &DashboardState, theme: &str, error: Option<&str>, status: u16) -> Response {
    // Double-submit CSRF for the login form: a fresh random value in
    // both the cookie and the hidden field; POST must present both.
    let anon_csrf = random_hex(32);
    let error_html = match error {
        Some(msg) => format!("<p class=\"alert danger\" role=\"alert\">{}</p>", esc(msg)),
        None => String::new(),
    };
    let demo = if dash.demo_label {
        "<span class=\"badge demo\">DEMO</span>"
    } else {
        ""
    };
    let sso = if dash.oidc.is_some() {
        "<p class=\"muted small\" style=\"text-align:center;margin:12px 0 0\">hoặc</p>\
         <p><a class=\"btn block\" href=\"/login/oidc\">Đăng nhập bằng SSO (OIDC)</a></p>"
    } else {
        ""
    };
    let body = format!(
        "<main class=\"login-wrap\"><section class=\"card login-card\">\
         <p class=\"brand\">Tunnello {demo}</p>\
         <h1>Đăng nhập quản trị</h1>\
         <p class=\"muted\">Bảng điều khiển của broker này. Chỉ người vận hành \
         mới cần đăng nhập.</p>{error_html}\
         <form method=\"post\" action=\"/login\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{anon_csrf}\">\
         <label for=\"username\">Tên đăng nhập</label>\
         <input id=\"username\" name=\"username\" type=\"text\" \
         autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" autofocus>\
         <p class=\"help\">Để trống nếu đăng nhập bằng mật khẩu chủ (owner).</p>\
         <label for=\"password\">Mật khẩu</label>\
         <input id=\"password\" name=\"password\" type=\"password\" \
         autocomplete=\"current-password\" required>\
         <button class=\"btn primary block\" type=\"submit\">Đăng nhập</button>\
         </form>{sso}\
         <p class=\"muted small\">Quên mật khẩu? Đặt lại trên máy chủ bằng lệnh \
         <code>tunnello-broker admin set-password</code>.</p>\
         </section></main>"
    );
    let mut cookie = format!(
        "tunnello_login_csrf={anon_csrf}; HttpOnly; SameSite=Strict; Path=/login; Max-Age=600"
    );
    if dash.secure_cookie {
        cookie.push_str("; Secure");
    }
    Response::html(status, page_shell("Đăng nhập quản trị", theme, &body))
        .with_header("Set-Cookie", cookie)
}

async fn login_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
) -> Response {
    let cookie_csrf = req.cookie("tunnello_login_csrf").unwrap_or_default();
    let form_csrf = req.form.get("csrf").cloned().unwrap_or_default();
    if cookie_csrf.is_empty() || !ct_eq(&cookie_csrf, &form_csrf) {
        return login_page(
            dash,
            theme,
            Some("Phiên đăng nhập đã hết hạn. Hãy thử lại."),
            403,
        );
    }
    if dash.login_locked(req.peer.ip()) {
        state.audit("admin_login_lockout", None, "via=dashboard");
        return login_page(
            dash,
            theme,
            Some("Đăng nhập sai nhiều lần. Hãy đợi một lúc rồi thử lại."),
            429,
        );
    }
    let password = req.form.get("password").cloned().unwrap_or_default();
    // Empty username (or the reserved name) = bootstrap owner via
    // the password file. Any other username must be a database user;
    // unknown/disabled users verify against the owner hash so the
    // response and timing do not reveal whether the account exists.
    let username = req
        .form
        .get("username")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let (phc, actor) = if username.is_empty() || username == BOOTSTRAP_OWNER {
        (
            dash.password_hash.read().unwrap().clone(),
            Actor {
                username: BOOTSTRAP_OWNER.into(),
                role: Role::Owner,
            },
        )
    } else {
        match state
            .store()
            .and_then(|store| store.get_dashboard_user(&username).ok().flatten())
        {
            Some(user) if user.disabled_at.is_none() => (
                user.password_hash.clone(),
                Actor {
                    username: user.username.clone(),
                    role: user.role,
                },
            ),
            _ => (
                dash.password_hash.read().unwrap().clone(),
                Actor {
                    username: username.clone(),
                    role: Role::Viewer,
                },
            ),
        }
    };
    let known_actor = actor.username == BOOTSTRAP_OWNER
        || state
            .store()
            .and_then(|store| store.get_dashboard_user(&actor.username).ok().flatten())
            .is_some_and(|u| u.disabled_at.is_none());
    // Through the Argon2 gate: bounded concurrency + queue, then
    // fail-closed 429. A busy rejection is not a password failure
    // (never recorded in the login guard) and is identical for
    // known and unknown usernames.
    let ok = match dash
        .argon2_gate
        .run(move || verify_admin_password(&phc, &password))
        .await
    {
        Ok(ok) => ok,
        Err(GateBusy) => {
            state.audit("admin_login_argon2_busy", None, "via=dashboard");
            return login_page(
                dash,
                theme,
                Some("Hệ thống đang bận xác thực đăng nhập. Hãy đợi vài giây rồi thử lại."),
                429,
            )
            .with_header("Retry-After", "2".to_string());
        }
    };
    if !ok || !known_actor {
        if dash.record_login_failure(req.peer.ip()) {
            state.audit("admin_login_lockout", None, "via=dashboard");
        }
        return login_page(
            dash,
            theme,
            Some("Mật khẩu chưa đúng, hoặc tên đăng nhập chưa đúng. Hãy thử lại."),
            401,
        );
    }
    dash.record_login_success(req.peer.ip());
    finish_first_factor(state, dash, req, actor, AuthMethod::Password)
}

/// Shared tail of both first factors (password, OIDC): kill any
/// pre-login session id (fixation-proof), then either mint the full
/// session or, when TOTP is configured for the bootstrap owner, a
/// short-lived MFA-pending session that can reach only the MFA
/// form. Database users have no TOTP enrolment in the core tier,
/// so MFA applies to the bootstrap owner only (per-user MFA is a
/// team-tier feature; see docs/sso.md).
fn finish_first_factor(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    actor: Actor,
    method: AuthMethod,
) -> Response {
    if let Some(old) = req.cookie("tunnello_admin") {
        dash.drop_session(&old);
    }
    if dash.totp.is_some() && actor.username == BOOTSTRAP_OWNER {
        let (session_id, _csrf) = dash.create_mfa_pending_session(actor.clone(), method);
        state.audit_actor(
            "admin_login_mfa_pending",
            None,
            &format!("via={}", method.audit_tag()),
            Some(&actor),
        );
        return Response::redirect("/login/mfa").with_header(
            "Set-Cookie",
            dash.session_cookie_max_age(&session_id, MFA_PENDING_TTL_SECS as u64),
        );
    }
    let user_generation = if actor.username == BOOTSTRAP_OWNER {
        None
    } else {
        state
            .store()
            .and_then(|store| store.get_dashboard_user(&actor.username).ok().flatten())
            .map(|user| user.session_generation)
    };
    let (session_id, _csrf) = dash.create_session(actor.clone(), method, user_generation);
    state.audit_actor(
        "admin_login",
        None,
        &format!("via={}", method.audit_tag()),
        Some(&actor),
    );
    Response::redirect("/overview").with_header("Set-Cookie", dash.session_cookie(&session_id))
}

async fn oidc_begin(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
) -> Response {
    let Some(oidc) = &dash.oidc else {
        return Response::redirect("/login");
    };
    if dash.login_locked(req.peer.ip()) {
        state.audit("admin_login_lockout", None, "via=oidc");
        return login_page(
            dash,
            theme,
            Some("Đăng nhập sai nhiều lần. Hãy đợi một lúc rồi thử lại."),
            429,
        );
    }
    match oidc.begin().await {
        Ok(flow) => Response::redirect(&flow.authorization_url).with_header(
            "Set-Cookie",
            dash.oidc_binding_cookie(&flow.browser_binding),
        ),
        Err(e) => {
            state.audit(
                "admin_login_oidc_failed",
                None,
                &format!("via=oidc reason={}", e.code()),
            );
            login_page(
                dash,
                theme,
                Some(
                    "Chưa kết nối được tới nhà cung cấp đăng nhập (SSO). \
                     Hãy thử lại, hoặc đăng nhập bằng mật khẩu quản trị.",
                ),
                502,
            )
        }
    }
}

async fn oidc_callback(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
) -> Response {
    let Some(oidc) = &dash.oidc else {
        return Response::redirect("/login");
    };
    let fail = |dash: &Arc<DashboardState>, status: u16| {
        login_page(
            dash,
            theme,
            Some(
                "Đăng nhập SSO chưa thành công. Hãy thử lại từ đầu, \
                 hoặc đăng nhập bằng mật khẩu quản trị.",
            ),
            status,
        )
        .with_header("Set-Cookie", dash.cleared_oidc_binding_cookie())
    };
    if dash.login_locked(req.peer.ip()) {
        state.audit("admin_login_lockout", None, "via=oidc");
        return fail(dash, 429);
    }
    // An IdP-side error (user cancelled, consent denied, ...) is a
    // plain failed login; its detail is never echoed to the page.
    let (Some(code), Some(flow_state)) = (req.query.get("code"), req.query.get("state")) else {
        state.audit("admin_login_oidc_failed", None, "via=oidc reason=idp_error");
        return fail(dash, 401);
    };
    let binding = req.cookie("tunnello_oidc");
    match oidc.complete(code, flow_state, binding.as_deref()).await {
        Ok(_identity) => {
            // The subject was checked against the allowlist inside
            // `complete`; it is deliberately not audited or stored.
            // Core-tier SSO maps to the bootstrap owner; mapping
            // IdP identities to RBAC users is team-tier.
            dash.record_login_success(req.peer.ip());
            let actor = Actor {
                username: BOOTSTRAP_OWNER.into(),
                role: Role::Owner,
            };
            finish_first_factor(state, dash, req, actor, AuthMethod::Oidc)
                .with_header("Set-Cookie", dash.cleared_oidc_binding_cookie())
        }
        Err(e) => {
            state.audit(
                "admin_login_oidc_failed",
                None,
                &format!("via=oidc reason={}", e.code()),
            );
            if dash.record_login_failure(req.peer.ip()) {
                state.audit("admin_login_lockout", None, "via=oidc");
            }
            fail(dash, 401)
        }
    }
}

fn mfa_page(
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    error: Option<&str>,
    status: u16,
) -> Response {
    let Some(session_id) = req.cookie("tunnello_admin") else {
        return Response::redirect("/login");
    };
    let Some((csrf, _actor, _method)) = dash.mfa_pending_session(&session_id) else {
        return Response::redirect("/login");
    };
    let error_html = match error {
        Some(msg) => format!("<p class=\"alert danger\" role=\"alert\">{}</p>", esc(msg)),
        None => String::new(),
    };
    let body = format!(
        "<main class=\"login-wrap\"><section class=\"card login-card\">\
         <p class=\"brand\">Tunnello</p>\
         <h1>Xác thực hai lớp</h1>\
         <p class=\"muted\">Nhập mã 6 số trong ứng dụng xác thực của bạn \
         để hoàn tất đăng nhập.</p>{error_html}\
         <form method=\"post\" action=\"/login/mfa\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <label for=\"totp_code\">Mã xác thực</label>\
         <input id=\"totp_code\" name=\"totp_code\" type=\"text\" \
         inputmode=\"numeric\" autocomplete=\"one-time-code\" \
         pattern=\"[0-9]{{6}}\" maxlength=\"6\" required autofocus>\
         <button class=\"btn primary block\" type=\"submit\">Xác nhận</button>\
         </form>\
         <p class=\"muted small\">Mất ứng dụng xác thực? Gỡ MFA trên máy chủ \
         bằng cách xoá tệp TOTP rồi khởi động lại broker (xem docs/sso.md).</p>\
         </section></main>"
    );
    Response::html(status, page_shell("Xác thực hai lớp", theme, &body))
}

async fn mfa_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
) -> Response {
    let Some(totp) = &dash.totp else {
        return Response::redirect("/login");
    };
    let Some(session_id) = req.cookie("tunnello_admin") else {
        return Response::redirect("/login");
    };
    let Some((csrf, actor, method)) = dash.mfa_pending_session(&session_id) else {
        return Response::redirect("/login");
    };
    let presented = req.form.get("csrf").map(|s| s.as_str()).unwrap_or("");
    if !ct_eq(presented, &csrf) {
        return mfa_page(
            dash,
            req,
            theme,
            Some("Phiên đăng nhập đã thay đổi. Hãy đăng nhập lại từ đầu."),
            403,
        );
    }
    if dash.login_locked(req.peer.ip()) {
        state.audit("admin_login_lockout", None, "via=mfa");
        return mfa_page(
            dash,
            req,
            theme,
            Some("Nhập sai nhiều lần. Hãy đợi một lúc rồi thử lại."),
            429,
        );
    }
    let code = req.form.get("totp_code").cloned().unwrap_or_default();
    if !totp.verify_and_consume(&code, now_unix_secs()) {
        state.audit_actor(
            "admin_login_mfa_failed",
            None,
            &format!("via={}", method.audit_tag()),
            Some(&actor),
        );
        if dash.record_login_failure(req.peer.ip()) {
            state.audit("admin_login_lockout", None, "via=mfa");
        }
        return mfa_page(
            dash,
            req,
            theme,
            Some("Mã xác thực chưa đúng hoặc đã được dùng. Hãy nhập mã mới nhất."),
            401,
        );
    }
    dash.record_login_success(req.peer.ip());
    // Rotate: the MFA-pending id dies, a fresh full session is minted.
    dash.drop_session(&session_id);
    let (new_session_id, _csrf) = dash.create_session(actor.clone(), method, None);
    state.audit_actor(
        "admin_login",
        None,
        &format!("via={} mfa=totp", method.audit_tag()),
        Some(&actor),
    );
    Response::redirect("/overview").with_header("Set-Cookie", dash.session_cookie(&new_session_id))
}

fn parse_optional_u64(raw: Option<&String>, field: &str) -> Result<Option<u64>, String> {
    match raw.map(|s| s.trim()) {
        None | Some("") => Ok(None),
        Some(v) => v
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("{field} phải là số nguyên không âm.")),
    }
}

fn token_create(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
    actor: &Actor,
) -> Response {
    let tenant = req
        .form
        .get("tenant")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let slug = req
        .form
        .get("slug")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut scopes = Vec::new();
    if req.form.contains_key("scope_http") {
        scopes.push(TunnelKind::Http);
    }
    if req.form.contains_key("scope_tcp") {
        scopes.push(TunnelKind::Tcp);
    }
    let monthly_mb = match parse_optional_u64(req.form.get("monthly_mb"), "Hạn mức tháng") {
        Ok(v) => v,
        Err(e) => return tokens_page(state, dash, theme, csrf, Some((400, e))),
    };
    let max_sessions = match parse_optional_u64(req.form.get("max_sessions"), "Số phiên") {
        Ok(v) => v,
        Err(e) => return tokens_page(state, dash, theme, csrf, Some((400, e))),
    };
    if scopes.is_empty() {
        return tokens_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                400,
                "Hãy chọn ít nhất một loại tunnel (HTTP hoặc TCP).".into(),
            )),
        );
    }
    let account_id = req
        .form
        .get("account_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let new = NewToken {
        tenant,
        account_id,
        slug,
        scopes,
        limits: Limits {
            monthly_bytes: monthly_mb.map(|mb| mb.saturating_mul(1024 * 1024)),
            ..NewToken::default().limits
        },
        max_sessions: max_sessions.map(|n| n.min(u32::MAX as u64) as u32),
        expires_at: None,
        created_by: Some(actor.username.clone()),
    };
    match state.create_token_dashboard(new) {
        Ok((record, token)) => {
            token_once_page(dash, theme, csrf, "Đã tạo token", &record, token.as_str())
        }
        Err(e) => tokens_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                400,
                format!("Chưa tạo được token: {e}. Hãy kiểm tra lại thông tin rồi thử lại."),
            )),
        ),
    }
}

fn token_revoke(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
) -> Response {
    let id = req.form.get("token_id").cloned().unwrap_or_default();
    if id.is_empty() || !state.revoke_token_by_id(&id) {
        return tokens_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                404,
                "Không tìm thấy token này. Danh sách có thể đã thay đổi; hãy tải lại trang.".into(),
            )),
        );
    }
    tokens_page(
        state,
        dash,
        theme,
        csrf,
        Some((
            200,
            "Đã thu hồi token và đóng các phiên đang dùng token đó.".into(),
        )),
    )
}

fn token_rotate(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
) -> Response {
    let id = req.form.get("token_id").cloned().unwrap_or_default();
    match state.rotate_token_by_id(&id) {
        Ok(Some(token)) => {
            let record = state
                .token_records(true)
                .ok()
                .and_then(|records| records.into_iter().find(|r| r.id == id));
            match record {
                Some(record) => {
                    token_once_page(dash, theme, csrf, "Đã xoay token", &record, token.as_str())
                }
                None => tokens_page(
                    state,
                    dash,
                    theme,
                    csrf,
                    Some((
                        500,
                        "Đã xoay token nhưng không đọc lại được bản ghi. Hãy tạo token mới.".into(),
                    )),
                ),
            }
        }
        Ok(None) => tokens_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                404,
                "Không tìm thấy token đang hoạt động này. Hãy tải lại trang.".into(),
            )),
        ),
        Err(e) => tokens_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                500,
                format!("Chưa xoay được token: {e}. Token cũ vẫn còn hiệu lực."),
            )),
        ),
    }
}

fn quota_set(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
) -> Response {
    let id = req.form.get("token_id").cloned().unwrap_or_default();
    if id.is_empty() {
        return quota_page(
            state,
            dash,
            theme,
            csrf,
            Some((400, "Hãy chọn token cần chỉnh hạn mức.".into())),
        );
    }
    let monthly_mb = match parse_optional_u64(req.form.get("monthly_mb"), "Hạn mức tháng") {
        Ok(v) => v,
        Err(e) => return quota_page(state, dash, theme, csrf, Some((400, e))),
    };
    let bandwidth_mbps = match parse_optional_u64(req.form.get("bandwidth_mbps"), "Băng thông") {
        Ok(v) => v,
        Err(e) => return quota_page(state, dash, theme, csrf, Some((400, e))),
    };
    let max_sessions = match parse_optional_u64(req.form.get("max_sessions"), "Số phiên") {
        Ok(v) => v,
        Err(e) => return quota_page(state, dash, theme, csrf, Some((400, e))),
    };
    let max_streams = match parse_optional_u64(req.form.get("max_streams"), "Số stream") {
        Ok(v) => v,
        Err(e) => return quota_page(state, dash, theme, csrf, Some((400, e))),
    };
    // Blank = keep current value; 0 = explicitly unlimited (for the
    // capped fields), matching the CLI contract.
    let update = QuotaUpdate {
        monthly_bytes: monthly_mb.map(|mb| {
            if mb == 0 {
                None
            } else {
                Some(mb.saturating_mul(1024 * 1024))
            }
        }),
        bandwidth_bps: bandwidth_mbps.map(|mbps| {
            if mbps == 0 {
                None
            } else {
                Some(mbps.saturating_mul(1_000_000))
            }
        }),
        max_sessions: max_sessions.map(|n| {
            if n == 0 {
                None
            } else {
                Some(n.min(u32::MAX as u64) as u32)
            }
        }),
        max_streams: max_streams.map(|n| n.min(u32::MAX as u64) as u32),
        max_tunnels: None,
    };
    match state.update_quota_dashboard(&id, &update) {
        Ok(true) => quota_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                200,
                "Đã lưu hạn mức mới. Phiên đang chạy áp dụng từ lần truyền dữ liệu kế tiếp.".into(),
            )),
        ),
        Ok(false) => quota_page(
            state,
            dash,
            theme,
            csrf,
            Some((404, "Không tìm thấy token này. Hãy tải lại trang.".into())),
        ),
        Err(e) => quota_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                400,
                format!("Chưa lưu được hạn mức: {e}. Giá trị cũ vẫn giữ nguyên."),
            )),
        ),
    }
}

async fn password_change(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
    csrf: &str,
    actor: &Actor,
) -> Response {
    // Self-service only: the account changed is always the session's
    // own. A `username=` form field is deliberately never read, so
    // nobody can reset someone else's password here (admins use
    // /users/password, bounded by can_manage_user).
    let current = req
        .form
        .get("current_password")
        .cloned()
        .unwrap_or_default();
    let new = req.form.get("new_password").cloned().unwrap_or_default();
    let confirm = req
        .form
        .get("confirm_password")
        .cloned()
        .unwrap_or_default();
    let notice = |status: u16, msg: String| {
        overview_page(state, dash, theme, csrf, actor, Some((status, msg)))
    };
    if new != confirm {
        return notice(
            400,
            "Mật khẩu mới nhập hai lần chưa khớp. Hãy nhập lại.".into(),
        );
    }
    let phc = if actor.username == BOOTSTRAP_OWNER {
        dash.password_hash.read().unwrap().clone()
    } else {
        match state
            .store()
            .and_then(|store| store.get_dashboard_user(&actor.username).ok().flatten())
        {
            Some(user) => user.password_hash,
            None => return notice(401, "Phiên không còn hợp lệ. Hãy đăng nhập lại.".into()),
        }
    };
    let check = current.clone();
    let ok = match dash
        .argon2_gate
        .run(move || verify_admin_password(&phc, &check))
        .await
    {
        Ok(ok) => ok,
        Err(GateBusy) => {
            return notice(
                429,
                "Hệ thống đang bận xác thực. Mật khẩu chưa thay đổi, \
                 hãy thử lại sau vài giây."
                    .into(),
            )
        }
    };
    if !ok {
        return notice(
            401,
            "Mật khẩu hiện tại chưa đúng. Mật khẩu chưa thay đổi.".into(),
        );
    }
    // Step-up: with MFA configured, the bootstrap owner changing
    // the password also needs a fresh TOTP code (consumed, so it
    // cannot be replayed for a login afterwards).
    if actor.username == BOOTSTRAP_OWNER {
        if let Some(totp) = &dash.totp {
            let code = req.form.get("totp_code").cloned().unwrap_or_default();
            if !totp.verify_and_consume(&code, now_unix_secs()) {
                state.audit_actor(
                    "admin_password_change_mfa_failed",
                    None,
                    "via=dashboard",
                    Some(actor),
                );
                return notice(
                    401,
                    "Mã xác thực hai lớp chưa đúng hoặc đã được dùng. \
                     Mật khẩu chưa thay đổi."
                        .into(),
                );
            }
        }
    }
    let new_hash = match dash
        .argon2_gate
        .run(move || hash_admin_password(&new))
        .await
    {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => return notice(400, format!("Chưa đổi được mật khẩu: {e}.")),
        Err(GateBusy) => {
            return notice(
                429,
                "Hệ thống đang bận xác thực. Mật khẩu chưa thay đổi, \
                 hãy thử lại sau vài giây."
                    .into(),
            )
        }
    };
    if actor.username == BOOTSTRAP_OWNER {
        if let Some(path) = &dash.password_file {
            if let Err(e) = crate::atomic_write_600(path, new_hash.as_bytes(), "admin-password") {
                return notice(
                    500,
                    format!("Không ghi được tệp mật khẩu: {e}. Mật khẩu cũ vẫn còn hiệu lực."),
                );
            }
        }
        *dash.password_hash.write().unwrap() = new_hash;
        // Bootstrap-owner change evicts every session (as before
        // RBAC): this also evicts any stolen session.
        dash.revoke_all_sessions();
    } else {
        let who = (actor.username.as_str(), actor.role.as_str());
        match state
            .store()
            .map(|store| store.set_dashboard_user_password(&actor.username, &new_hash, Some(who)))
        {
            Some(Ok(true)) => {}
            _ => return notice(500, "Chưa lưu được mật khẩu mới. Hãy thử lại.".into()),
        }
        dash.drop_sessions_for(&actor.username);
    }
    state.audit_actor("admin_password_change", None, "via=dashboard", Some(actor));
    Response::redirect("/login").with_header("Set-Cookie", dash.cleared_cookie())
}

// ---------------------------------------------------------------------------
// User management (admin+; bounded by rbac::can_manage_user). The
// target's current role is always read from the store, never from
// the request, so a crafted `role=`/`target_role=` parameter cannot
// widen what the actor may do.
// ---------------------------------------------------------------------------

fn user_target(state: &Arc<BrokerState>, req: &Request) -> Option<crate::store::DashboardUser> {
    let username = req.form.get("username").map(|s| s.trim()).unwrap_or("");
    state
        .store()
        .and_then(|store| store.get_dashboard_user(username).ok().flatten())
}

fn user_notice(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    csrf: &str,
    actor: &Actor,
    status: u16,
    msg: String,
) -> Response {
    overview_page(state, dash, theme, csrf, actor, Some((status, msg)))
}

async fn user_create(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
    actor: &Actor,
) -> Response {
    let username = req
        .form
        .get("username")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let role = req.form.get("role").and_then(|r| Role::parse(r.trim()));
    let password = req.form.get("password").cloned().unwrap_or_default();
    let Some(role) = role else {
        return user_notice(
            state,
            dash,
            theme,
            csrf,
            actor,
            400,
            "Vai chưa hợp lệ.".into(),
        );
    };
    // Creating = managing a notional user already at the new role.
    if !can_manage_user(actor, &username, role, role) {
        state.audit_actor(
            "rbac_denied",
            None,
            &format!("route=POST /users/create required_role={}", role.as_str()),
            Some(actor),
        );
        return forbidden_page(dash, theme, csrf);
    }
    let hash = match dash
        .argon2_gate
        .run(move || hash_admin_password(&password))
        .await
    {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => {
            return user_notice(
                state,
                dash,
                theme,
                csrf,
                actor,
                400,
                format!("Chưa tạo được người dùng: {e}."),
            )
        }
        Err(GateBusy) => {
            return user_notice(
                state,
                dash,
                theme,
                csrf,
                actor,
                429,
                "Hệ thống đang bận xác thực. Chưa tạo được người dùng, \
                 hãy thử lại sau vài giây."
                    .into(),
            )
        }
    };
    match state
        .store()
        .map(|store| store.create_dashboard_user(&username, &hash, role, Some(&actor.username)))
    {
        Some(Ok(_)) => user_notice(
            state,
            dash,
            theme,
            csrf,
            actor,
            200,
            format!("Đã tạo người dùng {username} với vai {}.", role.as_str()),
        ),
        Some(Err(e)) => user_notice(
            state,
            dash,
            theme,
            csrf,
            actor,
            400,
            format!("Chưa tạo được người dùng: {e}."),
        ),
        None => user_notice(
            state,
            dash,
            theme,
            csrf,
            actor,
            400,
            "Quản trị người dùng cần kho SQLite (--db).".into(),
        ),
    }
}

fn user_role(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
    actor: &Actor,
) -> Response {
    let Some(target) = user_target(state, req) else {
        return user_notice(
            state,
            dash,
            theme,
            csrf,
            actor,
            404,
            "Không tìm thấy người dùng này.".into(),
        );
    };
    let Some(new_role) = req.form.get("role").and_then(|r| Role::parse(r.trim())) else {
        return user_notice(
            state,
            dash,
            theme,
            csrf,
            actor,
            400,
            "Vai chưa hợp lệ.".into(),
        );
    };
    if !can_manage_user(actor, &target.username, target.role, new_role) {
        state.audit_actor(
            "rbac_denied",
            None,
            "route=POST /users/role reason=user_management_bound",
            Some(actor),
        );
        return forbidden_page(dash, theme, csrf);
    }
    let who = (actor.username.as_str(), actor.role.as_str());
    match state
        .store()
        .map(|store| store.set_dashboard_user_role(&target.username, new_role, Some(who)))
    {
        Some(Ok(true)) => {
            // A role change revokes the target's sessions outright
            // (Wave 6 lane C): they sign in again under the new
            // role instead of carrying a pre-change session. The
            // per-request store re-read remains as defence in depth.
            dash.drop_sessions_for(&target.username);
            dash.refresh_actor_role(&target.username, new_role);
            user_notice(
                state,
                dash,
                theme,
                csrf,
                actor,
                200,
                format!(
                    "Đã đổi vai của {} thành {}.",
                    target.username,
                    new_role.as_str()
                ),
            )
        }
        _ => user_notice(
            state,
            dash,
            theme,
            csrf,
            actor,
            500,
            "Chưa đổi được vai. Hãy thử lại.".into(),
        ),
    }
}

fn user_disable(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
    actor: &Actor,
) -> Response {
    let Some(target) = user_target(state, req) else {
        return user_notice(
            state,
            dash,
            theme,
            csrf,
            actor,
            404,
            "Không tìm thấy người dùng này.".into(),
        );
    };
    if !can_manage_user(actor, &target.username, target.role, target.role) {
        state.audit_actor(
            "rbac_denied",
            None,
            "route=POST /users/disable reason=user_management_bound",
            Some(actor),
        );
        return forbidden_page(dash, theme, csrf);
    }
    let disabled = req.form.get("disabled").map(|v| v == "1").unwrap_or(true);
    let who = (actor.username.as_str(), actor.role.as_str());
    match state
        .store()
        .map(|store| store.set_dashboard_user_disabled(&target.username, disabled, Some(who)))
    {
        Some(Ok(true)) => {
            if disabled {
                dash.drop_sessions_for(&target.username);
            }
            user_notice(
                state,
                dash,
                theme,
                csrf,
                actor,
                200,
                if disabled {
                    format!("Đã khoá người dùng {}.", target.username)
                } else {
                    format!("Đã mở khoá người dùng {}.", target.username)
                },
            )
        }
        _ => user_notice(
            state,
            dash,
            theme,
            csrf,
            actor,
            500,
            "Chưa cập nhật được người dùng. Hãy thử lại.".into(),
        ),
    }
}

async fn user_password(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
    actor: &Actor,
) -> Response {
    let Some(target) = user_target(state, req) else {
        return user_notice(
            state,
            dash,
            theme,
            csrf,
            actor,
            404,
            "Không tìm thấy người dùng này.".into(),
        );
    };
    if !can_manage_user(actor, &target.username, target.role, target.role) {
        state.audit_actor(
            "rbac_denied",
            None,
            "route=POST /users/password reason=user_management_bound",
            Some(actor),
        );
        return forbidden_page(dash, theme, csrf);
    }
    let password = req.form.get("password").cloned().unwrap_or_default();
    let hash = match dash
        .argon2_gate
        .run(move || hash_admin_password(&password))
        .await
    {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => {
            return user_notice(
                state,
                dash,
                theme,
                csrf,
                actor,
                400,
                format!("Chưa đặt lại được mật khẩu: {e}."),
            )
        }
        Err(GateBusy) => {
            return user_notice(
                state,
                dash,
                theme,
                csrf,
                actor,
                429,
                "Hệ thống đang bận xác thực. Mật khẩu chưa thay đổi, \
                 hãy thử lại sau vài giây."
                    .into(),
            )
        }
    };
    let who = (actor.username.as_str(), actor.role.as_str());
    match state
        .store()
        .map(|store| store.set_dashboard_user_password(&target.username, &hash, Some(who)))
    {
        Some(Ok(true)) => {
            dash.drop_sessions_for(&target.username);
            user_notice(
                state,
                dash,
                theme,
                csrf,
                actor,
                200,
                format!("Đã đặt lại mật khẩu cho {}.", target.username),
            )
        }
        _ => user_notice(
            state,
            dash,
            theme,
            csrf,
            actor,
            500,
            "Chưa đặt lại được mật khẩu. Hãy thử lại.".into(),
        ),
    }
}

// ---------------------------------------------------------------------------
// Rendering. One primary action per screen, tabular numbers, >=44px
// targets, light/dark from the same semantic tokens. Every dynamic
// string passes through `esc` — slug/tenant/audit are operator- or
// client-influenced and must never become markup.
// ---------------------------------------------------------------------------

pub(crate) fn esc(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

pub(crate) fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Unix seconds -> "YYYY-MM-DD HH:MM UTC" (civil-from-days algorithm).
pub(crate) fn fmt_time(unix: i64) -> String {
    if unix <= 0 {
        return "—".to_string();
    }
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (hh, mm) = (secs / 3600, (secs % 3600) / 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02} UTC")
}

pub(crate) fn fmt_opt_bytes(v: Option<u64>) -> String {
    v.map(fmt_bytes).unwrap_or_else(|| "Không giới hạn".into())
}

fn fmt_bps(v: Option<u64>) -> String {
    match v {
        None => "Không giới hạn".into(),
        Some(bps) if bps >= 1_000_000 => format!("{:.1} Mbit/s", bps as f64 / 1_000_000.0),
        Some(bps) => format!("{bps} bit/s"),
    }
}

const CSS: &str = r#"
*{box-sizing:border-box}
html{scrollbar-gutter:stable}
:root{--bg:#f4f6f9;--surface:#ffffff;--surface2:#edf1f7;--text:#16233a;
--muted:#43536b;--border:#d3dce8;--accent:#0b5cad;--btn:#1d5fc4;--btn-text:#ffffff;
--danger:#b42318;--danger-bg:#fef3f2;--ok:#05603a;--ok-bg:#ecfdf3;
--warn:#93370d;--warn-bg:#fffaeb;--gold:#8a5a00;--gold-bg:#fff6e0;--focus:#0b5cad}
html[data-theme="dark"]{--bg:#0d1320;--surface:#151e30;--surface2:#1d2a44;
--text:#edf2fa;--muted:#bcc9dd;--border:#2b3c5c;--accent:#8fbcff;--btn:#2563eb;
--btn-text:#ffffff;--danger:#fda29b;--danger-bg:#3a1712;--ok:#6ce9a6;
--ok-bg:#0c2b1d;--warn:#fec84b;--warn-bg:#33270a;--gold:#ffd166;
--gold-bg:#33270a;--focus:#8fbcff}
@media (prefers-color-scheme:dark){html[data-theme="auto"]{--bg:#0d1320;
--surface:#151e30;--surface2:#1d2a44;--text:#edf2fa;--muted:#bcc9dd;
--border:#2b3c5c;--accent:#8fbcff;--btn:#2563eb;--danger:#fda29b;
--danger-bg:#3a1712;--ok:#6ce9a6;--ok-bg:#0c2b1d;--warn:#fec84b;
--warn-bg:#33270a;--gold:#ffd166;--gold-bg:#33270a;--focus:#8fbcff}}
body{margin:0;background:var(--bg);color:var(--text);
font-family:system-ui,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
font-size:16px;line-height:1.5;font-variant-numeric:tabular-nums}
a{color:var(--accent)}
h1{font-size:28px;line-height:1.2;margin:0 0 8px;font-weight:700}
h2{font-size:19px;line-height:1.3;margin:0 0 12px;font-weight:650}
p{margin:0 0 12px}
.muted{color:var(--muted)}
.small{font-size:13px}
.brand{font-size:20px;font-weight:750;letter-spacing:.2px;margin:0 0 16px}
.badge{display:inline-block;white-space:nowrap;padding:2px 10px;border-radius:999px;font-size:13px;
font-weight:650;line-height:1.6;vertical-align:middle}
.badge.demo{background:var(--gold-bg);color:var(--gold)}
.badge.ok{background:var(--ok-bg);color:var(--ok)}
.badge.warn{background:var(--warn-bg);color:var(--warn)}
.badge.danger{background:var(--danger-bg);color:var(--danger)}
.badge.neutral{background:var(--surface2);color:var(--muted)}
.card{background:var(--surface);border:1px solid var(--border);
border-radius:16px;padding:20px;margin:0 0 16px}
.card.narrow{max-width:560px}
.alert{border-radius:12px;padding:12px 16px;margin:0 0 16px;font-weight:550}
.alert.danger{background:var(--danger-bg);color:var(--danger)}
.alert.ok{background:var(--ok-bg);color:var(--ok)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;
height:44px;padding:0 18px;border-radius:12px;border:1px solid var(--border);white-space:nowrap;
background:var(--surface);color:var(--text);font-size:15px;font-weight:600;
text-decoration:none;cursor:pointer;font-family:inherit}
.btn.primary{background:var(--btn);border-color:var(--btn);color:var(--btn-text)}
.btn.danger{background:var(--danger-bg);border-color:var(--danger);color:var(--danger)}
.btn.block{display:flex;width:100%}
.btn:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,
summary:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
label{display:block;font-weight:600;margin:14px 0 6px}
input[type="text"],input[type="password"],input[type="number"],select{
width:100%;height:44px;padding:0 12px;border:1px solid var(--border);
border-radius:12px;background:var(--surface);color:var(--text);font-size:16px;
font-family:inherit}
input[readonly]{background:var(--surface2);font-family:ui-monospace,Menlo,Consolas,monospace;font-size:14px}
.check{display:flex;align-items:center;gap:10px;min-height:44px;font-weight:550}
.check input{width:22px;height:22px;flex:none}
form .btn{margin-top:16px}
.help{color:var(--muted);font-size:13px;margin:4px 0 0}
.shell{display:flex;min-height:100vh}
.sidebar{width:232px;flex:none;background:var(--surface);position:sticky;top:0;height:100vh;
border-right:1px solid var(--border);padding:24px 16px;display:flex;
flex-direction:column;gap:4px}
.sidebar .brand{padding:0 8px}
.nav a{display:flex;align-items:center;min-height:44px;padding:10px 12px;
border-radius:12px;color:var(--text);text-decoration:none;font-weight:550}
.nav .nav-short{display:none}
.nav a.active{background:var(--surface2);font-weight:700}
.sidebar .spacer{flex:1}
.sidebar form{margin:0}
.sidebar form .btn{margin-top:8px;width:100%}
.theme-row{display:flex;gap:8px;padding:8px}
.theme-row a{display:inline-flex;flex:1;align-items:center;justify-content:center;height:44px;padding:0 12px;
border:1px solid var(--border);border-radius:999px;text-decoration:none;color:var(--text);font-size:14px}
.main{flex:1;min-width:0;padding:32px;max-width:1160px;margin:0 auto;width:100%}
.page-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:20px}
.page-head p{color:var(--muted);margin:0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:16px;margin-bottom:16px}
.stat .num{font-size:30px;font-weight:750;line-height:1.15;min-height:40px;display:flex;align-items:center;margin:0 0 6px}
.stat{display:flex;flex-direction:column}
.stat .cap{color:var(--muted);font-weight:600;font-size:14px}
.stat .muted.small{margin-top:auto}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;min-width:620px}
th,td{text-align:left;padding:12px 14px;border-bottom:1px solid var(--border);vertical-align:middle}
th{color:var(--muted);font-size:13px;text-transform:uppercase;letter-spacing:.4px;
white-space:nowrap;vertical-align:bottom}
td.num,th.num{text-align:right}
tr:last-child td{border-bottom:none}
.row-actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.row-actions form{margin:0}
.row-actions .btn{margin-top:0}
.row-actions .btn,.row-actions details.confirm summary,td .btn,td details.confirm summary{min-width:124px;justify-content:center}
details.confirm summary{display:inline-flex;align-items:center;height:44px;
padding:0 18px;white-space:nowrap;border-radius:12px;border:1px solid var(--danger);
background:var(--danger-bg);color:var(--danger);font-weight:600;cursor:pointer;list-style:none}
details.confirm summary::-webkit-details-marker{display:none}
details.confirm .btn{margin-top:8px}
.empty{text-align:left;padding:8px 0}
.empty h2{margin-bottom:6px}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:0 20px}
.login-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.login-card{width:100%;max-width:420px;padding:28px;margin:0}
code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:14px;
background:var(--surface2);padding:1px 6px;border-radius:6px}
.token-once{font-size:15px;word-break:break-all}
@media (max-width:760px){
table{min-width:0}
thead{display:none}
tr{display:block;padding:8px 0;border-bottom:1px solid var(--border)}
tr:last-child{border-bottom:none}
td{display:flex;justify-content:space-between;align-items:center;gap:16px;
border-bottom:none;padding:6px 2px;text-align:right;word-break:break-word}
td::before{content:attr(data-label);color:var(--muted);font-weight:650;
text-align:left;flex:none}
td.num{text-align:right}
td:has(code){flex-direction:column;align-items:stretch;text-align:left;gap:4px}
td code{word-break:break-all;text-align:left}
td:has(form):not(:has(.row-actions)){flex-direction:column;align-items:stretch;text-align:left;gap:4px}
td:has(form):not(:has(.row-actions)) form{width:100%}
.row-actions{justify-content:flex-end}
.shell{flex-direction:column}
.sidebar{width:auto;height:auto;border-right:none;border-bottom:1px solid var(--border);
padding:14px 16px 10px;position:sticky;top:0;z-index:5}
.sidebar .brand{margin:0;padding:0}
.sidebar .spacer,.theme-row{display:none}
.nav{position:fixed;left:0;right:0;bottom:0;background:var(--surface);
border-top:1px solid var(--border);display:flex;align-items:stretch;z-index:6;
padding:6px 4px calc(6px + env(safe-area-inset-bottom))}
.nav a{flex:1 1 0;min-width:0;justify-content:center;text-align:center;
padding:8px 0;font-size:11px;line-height:1.25;min-height:52px;
white-space:nowrap;border-radius:10px}
.nav .nav-full{display:none}
.nav .nav-short{display:inline;white-space:nowrap}
.sidebar form .btn{width:auto;margin-top:0}
.sidebar .logout-row{display:flex;justify-content:flex-end;margin-top:-40px}
.main{padding:20px 16px 88px}
.page-head{flex-direction:column;align-items:stretch}
.page-head .btn{width:100%}
.grid{grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:12px}
.stat .badge{white-space:normal;text-align:center}
.stat .num{font-size:26px;min-height:34px}
.stat .cap{font-size:13px}
h1{font-size:24px}
.card{padding:16px}
}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
"#;

pub(crate) fn page_shell(title: &str, theme: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"vi\" data-theme=\"{theme}\"><head>\
         <meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{} · Tunnello</title><style>{CSS}</style></head><body>{body}</body></html>",
        esc(title)
    )
}

fn simple_page(title: &str, message: &str) -> String {
    page_shell(
        title,
        "auto",
        &format!(
            "<main class=\"login-wrap\"><section class=\"card login-card\">\
             <p class=\"brand\">Tunnello</p><h1>{}</h1><p>{}</p>\
             <p><a class=\"btn primary\" href=\"/\">Về trang quản trị</a></p>\
             </section></main>",
            esc(title),
            esc(message)
        ),
    )
}

/// (key, href, full label, short phone label) — seven items share a
/// ~390px bottom bar, so phone labels are one short word each and
/// never wrap; the full label stays for desktop and screen readers
/// via `aria-label`.
const NAV: [(&str, &str, &str, &str); 7] = [
    ("overview", "/overview", "Tổng quan", "Chính"),
    ("tunnels", "/tunnels", "Tunnel", "Tunnel"),
    ("tokens", "/tokens", "Token", "Token"),
    ("domains", "/domains", "Tên miền", "Miền"),
    ("quota", "/quota", "Quota", "Quota"),
    ("abuse", "/abuse", "Chống lạm dụng", "Lạm"),
    ("logs", "/logs", "Nhật ký", "Nhật"),
];

fn layout(
    dash: &DashboardState,
    title: &str,
    active: &str,
    theme: &str,
    csrf: &str,
    content: &str,
) -> String {
    let demo = if dash.demo_label {
        " <span class=\"badge demo\">DEMO</span>"
    } else {
        ""
    };
    let mut nav = String::new();
    for (key, href, label, short) in NAV {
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
    let body = format!(
        "<div class=\"shell\">\
         <aside class=\"sidebar\">\
         <p class=\"brand\">Tunnello{demo}</p>\
         <nav class=\"nav\" aria-label=\"Điều hướng chính\">{nav}</nav>\
         <div class=\"spacer\"></div>\
         <div class=\"theme-row\" aria-label=\"Giao diện\">\
         <a href=\"?theme=light\">Sáng</a><a href=\"?theme=dark\">Tối</a></div>\
         <div class=\"logout-row\"><form method=\"post\" action=\"/logout\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <button class=\"btn\" type=\"submit\">Đăng xuất</button></form></div>\
         </aside>\
         <main class=\"main\">{content}</main></div>"
    );
    page_shell(title, theme, &body)
}

pub(crate) fn page_head(title: &str, subtitle: &str, primary: &str) -> String {
    format!(
        "<div class=\"page-head\"><div><h1>{}</h1><p>{}</p></div>{primary}</div>",
        esc(title),
        esc(subtitle)
    )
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

fn status_badge(record: &TokenRecord) -> String {
    match record.status_at(now_unix_secs()) {
        "active" => "<span class=\"badge ok\">Đang hoạt động</span>".into(),
        "expired" => "<span class=\"badge warn\">Hết hạn</span>".into(),
        "suspended" => "<span class=\"badge danger\">Tài khoản bị khoá</span>".into(),
        _ => "<span class=\"badge danger\">Đã thu hồi</span>".into(),
    }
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

fn overview_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    csrf: &str,
    actor: &Actor,
    notice: Option<(u16, String)>,
) -> Response {
    state.refresh_obs();
    let stats = state.stats_snapshot();
    let snap = state.metrics.snapshot();
    let records = state.token_records(true).unwrap_or_default();
    let active_tokens = records
        .iter()
        .filter(|r| r.status_at(now_unix_secs()) == "active")
        .count();
    let health = state.health.body();
    let health_badge = if health.ready && !state.health.degraded() {
        "<span class=\"badge ok\">Sẵn sàng</span>"
    } else if health.ready {
        "<span class=\"badge warn\">Sẵn sàng, có cảnh báo</span>"
    } else {
        "<span class=\"badge danger\">Chưa sẵn sàng</span>"
    };
    let audit = state.audit_entries(5);
    let audit_rows = if audit.is_empty() {
        "<p class=\"muted\">Chưa có sự kiện nào. Sự kiện đăng nhập, tạo/thu hồi token \
         và phiên tunnel sẽ xuất hiện tại đây.</p>"
            .to_string()
    } else {
        let mut rows = String::new();
        for entry in &audit {
            rows.push_str(&format!(
                "<tr><td data-label=\"Thời gian\">{}</td><td data-label=\"Sự kiện\">{}</td><td data-label=\"Token\">{}</td></tr>",
                esc(&fmt_time(entry.ts)),
                esc(&entry.event),
                esc(entry.token_id.as_deref().unwrap_or("—"))
            ));
        }
        format!(
            "<div class=\"table-wrap\"><table><thead><tr><th>Thời gian</th>\
             <th>Sự kiện</th><th>Token</th></tr></thead><tbody>{rows}</tbody></table></div>"
        )
    };
    // User management card: admin+ only (server enforces the POSTs
    // regardless of what is rendered). No extra nav screen, so the
    // seven-screen layout and phone nav stay as they are.
    let users_card = if actor.role.at_least(Role::Admin) {
        let users = state
            .store()
            .and_then(|store| store.list_dashboard_users().ok())
            .unwrap_or_default();
        let mut rows = String::new();
        for user in &users {
            let state_label = if user.disabled_at.is_some() {
                "<span class=\"badge danger\">Đã khoá</span>"
            } else {
                "<span class=\"badge ok\">Đang hoạt động</span>"
            };
            rows.push_str(&format!(
                "<tr><td data-label=\"Người dùng\"><strong>{}</strong></td>\
                 <td data-label=\"Vai\">{}</td><td data-label=\"Trạng thái\">{state_label}</td>\
                 <td data-label=\"Thao tác\">\
                 <form method=\"post\" action=\"/users/role\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                 <input type=\"hidden\" name=\"username\" value=\"{name}\">\
                 <select name=\"role\" aria-label=\"Vai mới\">\
                 <option value=\"viewer\">viewer</option>\
                 <option value=\"operator\">operator</option>\
                 <option value=\"admin\">admin</option>\
                 <option value=\"owner\">owner</option></select>\
                 <button class=\"btn\" type=\"submit\">Đổi vai</button></form>\
                 <form method=\"post\" action=\"/users/disable\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                 <input type=\"hidden\" name=\"username\" value=\"{name}\">\
                 <input type=\"hidden\" name=\"disabled\" value=\"{toggle}\">\
                 <button class=\"btn\" type=\"submit\">{toggle_label}</button></form>\
                 </td></tr>",
                esc(&user.username),
                user.role.as_str(),
                name = esc(&user.username),
                toggle = if user.disabled_at.is_some() { "0" } else { "1" },
                toggle_label = if user.disabled_at.is_some() {
                    "Mở khoá"
                } else {
                    "Khoá"
                },
            ));
        }
        let table = if users.is_empty() {
            "<p class=\"muted\">Chưa có người dùng nào ngoài owner. Tạo người dùng \
             viewer/operator/admin ở biểu mẫu dưới đây; cần kho SQLite (--db).</p>"
                .to_string()
        } else {
            format!(
                "<div class=\"table-wrap\"><table><thead><tr><th>Người dùng</th>\
                 <th>Vai</th><th>Trạng thái</th><th>Thao tác</th></tr></thead>\
                 <tbody>{rows}</tbody></table></div>"
            )
        };
        format!(
            "<section class=\"card\"><h2>Người dùng và vai</h2>\
             <p class=\"muted\">viewer chỉ xem · operator vận hành token của mình · \
             admin quản trị tài khoản và người dùng viewer/operator · owner toàn quyền.\
             </p>{table}\
             <form method=\"post\" action=\"/users/create\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <label for=\"new_username\">Tên đăng nhập mới</label>\
             <input id=\"new_username\" name=\"username\" type=\"text\" required \
             autocapitalize=\"none\" spellcheck=\"false\">\
             <label for=\"new_user_role\">Vai</label>\
             <select id=\"new_user_role\" name=\"role\">\
             <option value=\"viewer\">viewer</option>\
             <option value=\"operator\">operator</option>\
             <option value=\"admin\">admin</option>\
             <option value=\"owner\">owner</option></select>\
             <label for=\"new_user_password\">Mật khẩu (ít nhất 12 ký tự)</label>\
             <input id=\"new_user_password\" name=\"password\" type=\"password\" \
             autocomplete=\"new-password\" required minlength=\"12\">\
             <button class=\"btn\" type=\"submit\">Tạo người dùng</button></form></section>"
        )
    } else {
        String::new()
    };
    let content = format!(
        "{head}{notice}\
         <div class=\"grid\">\
         <section class=\"card stat\"><p class=\"cap\">Phiên tunnel đang mở</p>\
         <p class=\"num\">{sessions}</p><p class=\"muted small\">{streams} stream đang truyền</p></section>\
         <section class=\"card stat\"><p class=\"cap\">Token đang hoạt động</p>\
         <p class=\"num\">{active_tokens}</p><p class=\"muted small\">trên tổng {total_tokens} token</p></section>\
         <section class=\"card stat\"><p class=\"cap\">Dữ liệu đã truyền</p>\
         <p class=\"num\">{bytes}</p><p class=\"muted small\">vào {bytes_in} · ra {bytes_out}</p></section>\
         <section class=\"card stat\"><p class=\"cap\">Tình trạng broker</p>\
         <p class=\"num\">{health_badge}</p><p class=\"muted small\">quota cảnh báo {qw} · đã cạn {qe}</p></section>\
         </div>\
         <section class=\"card\"><h2>Sự kiện gần đây</h2>{audit_rows}\
         <p><a href=\"/logs\">Xem nhật ký và kiểm tra hệ thống</a></p></section>\
         {users_card}\
         <section class=\"card narrow\"><h2>Đổi mật khẩu của tôi</h2>\
         <p class=\"muted\">Bạn đang đăng nhập là <strong>{actor_name}</strong> \
         (vai {actor_role}).</p>\
         <p class=\"muted\">Đổi xong, mọi phiên đăng nhập hiện tại sẽ bị đăng xuất \
         và cần đăng nhập lại bằng mật khẩu mới.</p>\
         {password_file_note}\
         <form method=\"post\" action=\"/password/change\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <label for=\"current_password\">Mật khẩu hiện tại</label>\
         <input id=\"current_password\" name=\"current_password\" type=\"password\" autocomplete=\"current-password\" required>\
         <label for=\"new_password\">Mật khẩu mới (ít nhất 12 ký tự)</label>\
         <input id=\"new_password\" name=\"new_password\" type=\"password\" autocomplete=\"new-password\" required minlength=\"12\">\
         <label for=\"confirm_password\">Nhập lại mật khẩu mới</label>\
         <input id=\"confirm_password\" name=\"confirm_password\" type=\"password\" autocomplete=\"new-password\" required minlength=\"12\">\
         {totp_field}\
         <button class=\"btn\" type=\"submit\">Đổi mật khẩu</button></form></section>\
         <section class=\"card narrow\"><h2>Phiên đăng nhập</h2>\
         <p class=\"muted\">{logout_all_note}</p>\
         <form method=\"post\" action=\"/logout-all\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <button class=\"btn\" type=\"submit\">Đăng xuất mọi phiên</button></form></section>",
        head = page_head(
            "Tổng quan",
            "Broker đang chạy thế nào, nhìn trong vài giây.",
            "<a class=\"btn primary\" href=\"/tokens\">Tạo token mới</a>",
        ),
        notice = notice_html(&notice),
        sessions = stats.sessions,
        streams = stats.streams,
        total_tokens = records.len(),
        bytes = fmt_bytes(stats.bytes_in.saturating_add(stats.bytes_out)),
        bytes_in = fmt_bytes(stats.bytes_in),
        bytes_out = fmt_bytes(stats.bytes_out),
        password_file_note = if dash.password_file.is_some() {
            ""
        } else {
            "<p class=\"alert danger\" role=\"alert\">Broker chưa gắn tệp mật khẩu: \
             mật khẩu mới chỉ có hiệu lực tới lần khởi động lại. Hãy chạy với \
             --admin-password-file để lưu bền.</p>"
        },
        qw = snap.quota_accounts_warning,
        qe = snap.quota_accounts_exhausted,
        totp_field = if dash.totp.is_some() && actor.username == BOOTSTRAP_OWNER {
            "<label for=\"totp_code\">Mã xác thực hai lớp</label>\
             <input id=\"totp_code\" name=\"totp_code\" type=\"text\" \
             inputmode=\"numeric\" autocomplete=\"one-time-code\" \
             pattern=\"[0-9]{6}\" maxlength=\"6\" required>"
        } else {
            ""
        },
        logout_all_note = if actor.username == BOOTSTRAP_OWNER {
            "Đăng xuất khỏi mọi phiên quản trị của mọi tài khoản trên mọi \
             thiết bị, kể cả phiên này. Dùng khi nghi ngờ cookie phiên bị lộ."
        } else {
            "Đăng xuất khỏi mọi phiên của tài khoản này trên mọi thiết bị, \
             kể cả phiên này. Dùng khi nghi ngờ cookie phiên bị lộ."
        },
        users_card = users_card,
        actor_name = esc(&actor.username),
        actor_role = actor.role.as_str(),
    );
    Response::html(
        notice_status(&notice),
        layout(dash, "Tổng quan", "overview", theme, csrf, &content),
    )
}

fn tunnels_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    csrf: &str,
) -> Response {
    let sessions = state.session_infos();
    let body = if sessions.is_empty() {
        "<section class=\"card empty\"><h2>Chưa có tunnel nào đang mở</h2>\
         <p class=\"muted\">Khi client kết nối bằng một token hợp lệ, phiên tunnel \
         sẽ xuất hiện tại đây kèm địa chỉ và số stream.</p>\
         <p><a class=\"btn primary\" href=\"/tokens\">Tạo token để kết nối</a></p></section>"
            .to_string()
    } else {
        let mut rows = String::new();
        for s in &sessions {
            let kinds = s
                .kinds
                .iter()
                .map(|k| match k {
                    TunnelKind::Http => "HTTP",
                    TunnelKind::Tcp => "TCP",
                    TunnelKind::Udp => "UDP",
                })
                .collect::<Vec<_>>()
                .join(" + ");
            let mut address = format!("{}.{}", s.slug, state.base_domain);
            if let Some(port) = s.tcp_port {
                address.push_str(&format!(" · cổng TCP {port}"));
            }
            if let Some(port) = s.udp_port {
                address.push_str(&format!(" · cổng UDP {port}"));
            }
            rows.push_str(&format!(
                "<tr><td data-label=\"Địa chỉ\">{}</td><td data-label=\"Loại\">{}</td><td class=\"num\" data-label=\"Stream\">{}</td><td data-label=\"Token\">{}</td></tr>",
                esc(&address),
                esc(&kinds),
                s.streams,
                esc(&s.token_id)
            ));
        }
        format!(
            "<section class=\"card\"><div class=\"table-wrap\"><table>\
             <thead><tr><th>Địa chỉ tunnel</th><th>Loại</th>\
             <th class=\"num\">Stream</th><th>Token</th></tr></thead>\
             <tbody>{rows}</tbody></table></div></section>"
        )
    };
    let primary = if sessions.is_empty() {
        ""
    } else {
        "<a class=\"btn primary\" href=\"/tokens\">Quản lý token</a>"
    };
    let content = format!(
        "{}{}",
        page_head(
            "Tunnel",
            "Các phiên client đang kết nối tới broker này.",
            primary
        ),
        body
    );
    Response::html(
        200,
        layout(dash, "Tunnel", "tunnels", theme, csrf, &content),
    )
}

fn tokens_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    csrf: &str,
    notice: Option<(u16, String)>,
) -> Response {
    let records = state.token_records(true).unwrap_or_default();
    let usage = state.usage_map();
    let list = if records.is_empty() {
        "<section class=\"card empty\"><h2>Chưa có token nào</h2>\
         <p class=\"muted\">Tạo token đầu tiên ở biểu mẫu bên dưới, rồi dùng token đó \
         để client mở tunnel. Token chỉ hiện một lần khi tạo.</p></section>"
            .to_string()
    } else {
        let mut rows = String::new();
        for record in &records {
            let used = usage.get(&record.id).map(|u| u.total()).unwrap_or(0);
            let actions = if record.is_revoked() {
                "<span class=\"muted small\">Đã đóng</span>".to_string()
            } else {
                format!(
                    "<div class=\"row-actions\">\
                     <form method=\"post\" action=\"/tokens/rotate\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"token_id\" value=\"{id}\">\
                     <button class=\"btn\" type=\"submit\">Xoay token</button></form>\
                     <details class=\"confirm\"><summary>Thu hồi</summary>\
                     <form method=\"post\" action=\"/tokens/revoke\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"token_id\" value=\"{id}\">\
                     <button class=\"btn danger\" type=\"submit\">Thu hồi ngay, đóng phiên</button>\
                     </form></details></div>",
                    id = esc(&record.id)
                )
            };
            rows.push_str(&format!(
                "<tr><td data-label=\"Slug\"><span><strong>{}</strong><br><span class=\"muted small\">{} · {}</span></span></td>\
                 <td data-label=\"Trạng thái\">{}</td><td data-label=\"Phạm vi\">{}</td><td class=\"num\" data-label=\"Tháng này\">{} / {}</td><td data-label=\"Hành động\">{}</td></tr>",
                esc(record.slug.as_deref().unwrap_or("(slug ngẫu nhiên)")),
                esc(&record.id),
                esc(record.tenant.as_deref().unwrap_or("không gắn khách")),
                status_badge(record),
                esc(&scope_label(record)),
                fmt_bytes(used),
                fmt_opt_bytes(record.limits.monthly_bytes),
                actions
            ));
        }
        format!(
            "<section class=\"card\"><div class=\"table-wrap\"><table>\
             <thead><tr><th>Slug · token</th><th>Trạng thái</th><th>Phạm vi</th>\
             <th class=\"num\">Tháng này</th><th>Hành động</th></tr></thead>\
             <tbody>{rows}</tbody></table></div></section>"
        )
    };
    let content = format!(
        "{head}{notice}{list}\
         <section class=\"card\"><h2>Tạo token mới</h2>\
         <p class=\"muted\">Token hiện đúng một lần sau khi tạo. Hãy sao chép và lưu \
         vào nơi an toàn; broker chỉ lưu bản băm.</p>\
         <form method=\"post\" action=\"/tokens/create\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <div class=\"form-grid\">\
         <div><label for=\"tenant\">Khách / nhóm</label>\
         <input id=\"tenant\" name=\"tenant\" type=\"text\" maxlength=\"128\" autocomplete=\"off\"><p class=\"help\">Không bắt buộc.</p></div>\
         <div><label for=\"account_id\">Tài khoản hosted (account_id)</label>\
         <input id=\"account_id\" name=\"account_id\" type=\"text\" maxlength=\"128\" autocomplete=\"off\"><p class=\"help\">Không bắt buộc; xem màn Chống lạm dụng.</p></div>\
         <div><label for=\"slug\">Slug cố định</label>\
         <input id=\"slug\" name=\"slug\" type=\"text\" maxlength=\"63\" autocomplete=\"off\">\
         <p class=\"help\">Để trống để cấp slug ngẫu nhiên.</p></div>\
         <div><label for=\"monthly_mb\">Hạn mức tháng (MiB)</label>\
         <input id=\"monthly_mb\" name=\"monthly_mb\" type=\"number\" min=\"1\" inputmode=\"numeric\"><p class=\"help\">Không bắt buộc.</p></div>\
         <div><label for=\"max_sessions\">Số phiên đồng thời</label>\
         <input id=\"max_sessions\" name=\"max_sessions\" type=\"number\" min=\"1\" inputmode=\"numeric\"><p class=\"help\">Không bắt buộc.</p></div>\
         </div>\
         <label class=\"check\"><input type=\"checkbox\" name=\"scope_http\" checked> Tunnel HTTP</label>\
         <label class=\"check\"><input type=\"checkbox\" name=\"scope_tcp\" checked> Tunnel TCP</label>\
         <button class=\"btn primary\" type=\"submit\">Tạo token</button></form></section>",
        head = page_head(
            "Token",
            "Cấp, xoay và thu hồi quyền mở tunnel. Thu hồi đóng phiên ngay.",
            "",
        ),
        notice = notice_html(&notice),
    );
    Response::html(
        notice_status(&notice),
        layout(dash, "Token", "tokens", theme, csrf, &content),
    )
}

fn token_once_page(
    dash: &DashboardState,
    theme: &str,
    csrf: &str,
    title: &str,
    record: &TokenRecord,
    token: &str,
) -> Response {
    let content = format!(
        "{head}\
         <section class=\"card narrow\">\
         <p class=\"alert warn\" role=\"alert\" style=\"background:var(--warn-bg);color:var(--warn)\">\
         Token dưới đây chỉ hiện <strong>một lần duy nhất</strong>. Sao chép ngay và lưu \
         vào trình quản lý mật khẩu; rời trang này là không xem lại được, chỉ có thể xoay token mới.</p>\
         <label for=\"token_once\">Token cho {slug}</label>\
         <input id=\"token_once\" class=\"token-once\" type=\"text\" readonly value=\"{token}\" autocomplete=\"off\">\
         <p class=\"muted small\">Mã token: {id} · phạm vi {scope}</p>\
         <p><a class=\"btn primary\" href=\"/tokens\">Đã lưu, về danh sách token</a></p>\
         </section>",
        head = page_head(title, "Lưu token ngay bây giờ.", ""),
        slug = esc(record.slug.as_deref().unwrap_or("slug ngẫu nhiên")),
        token = esc(token),
        id = esc(&record.id),
        scope = esc(&scope_label(record)),
    );
    Response::html(200, layout(dash, title, "tokens", theme, csrf, &content))
}

fn quota_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    csrf: &str,
    notice: Option<(u16, String)>,
) -> Response {
    let records = state.token_records(false).unwrap_or_default();
    let usage = state.usage_map();
    let snapshots: HashMap<String, crate::TokenQuotaSnapshot> = state
        .quota_snapshots()
        .into_iter()
        .map(|s| (s.token_id.clone(), s))
        .collect();
    let (table, form) = if records.is_empty() {
        (
            "<section class=\"card empty\"><h2>Chưa có token để đặt hạn mức</h2>\
             <p class=\"muted\">Tạo token trước; hạn mức tháng, băng thông và số phiên \
             sẽ chỉnh được tại đây.</p>\
             <p><a class=\"btn primary\" href=\"/tokens\">Tạo token</a></p></section>"
                .to_string(),
            String::new(),
        )
    } else {
        let mut rows = String::new();
        let mut options = String::new();
        for record in &records {
            let used = usage.get(&record.id).map(|u| u.total()).unwrap_or(0);
            let pct = match record.limits.monthly_bytes {
                Some(cap) if cap > 0 => {
                    format!(" ({:.0}%)", used as f64 * 100.0 / cap as f64)
                }
                _ => String::new(),
            };
            let live = snapshots
                .get(&record.id)
                .map(|s| format!("{} phiên · {} stream", s.active_sessions, s.active_streams))
                .unwrap_or_else(|| "0 phiên · 0 stream".into());
            rows.push_str(&format!(
                "<tr><td data-label=\"Token\"><span><strong>{}</strong><br><span class=\"muted small\">{}</span></span></td>\
                 <td class=\"num\" data-label=\"Tháng này\">{} / {}{}</td><td class=\"num\" data-label=\"Băng thông\">{}</td>\
                 <td data-label=\"Đang chạy\">{}</td><td class=\"num\" data-label=\"Tối đa phiên\">{}</td></tr>",
                esc(record.slug.as_deref().unwrap_or("(slug ngẫu nhiên)")),
                esc(&record.id),
                fmt_bytes(used),
                fmt_opt_bytes(record.limits.monthly_bytes),
                pct,
                fmt_bps(record.limits.bandwidth_bps),
                esc(&live),
                record
                    .max_sessions
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "—".into())
            ));
            options.push_str(&format!(
                "<option value=\"{}\">{} ({})</option>",
                esc(&record.id),
                esc(record.slug.as_deref().unwrap_or("slug ngẫu nhiên")),
                esc(&record.id)
            ));
        }
        let table = format!(
            "<section class=\"card\"><div class=\"table-wrap\"><table>\
             <thead><tr><th>Token</th><th class=\"num\">Tháng này</th>\
             <th class=\"num\">Băng thông</th><th>Đang chạy</th>\
             <th class=\"num\">Tối đa phiên</th></tr></thead>\
             <tbody>{rows}</tbody></table></div></section>"
        );
        let form = format!(
            "<section class=\"card\"><h2>Chỉnh hạn mức</h2>\
             <p class=\"muted\">Để trống ô nào là giữ nguyên giá trị đó. Nhập 0 để bỏ giới hạn \
             (tháng, băng thông, số phiên).</p>\
             <form method=\"post\" action=\"/quota/set\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <label for=\"token_id\">Token</label>\
             <select id=\"token_id\" name=\"token_id\" required>{options}</select>\
             <div class=\"form-grid\">\
             <div><label for=\"q_monthly\">Hạn mức tháng, MiB</label>\
             <input id=\"q_monthly\" name=\"monthly_mb\" type=\"number\" min=\"0\" inputmode=\"numeric\"></div>\
             <div><label for=\"q_bw\">Băng thông, Mbit/s</label>\
             <input id=\"q_bw\" name=\"bandwidth_mbps\" type=\"number\" min=\"0\" inputmode=\"numeric\"></div>\
             <div><label for=\"q_sessions\">Số phiên đồng thời</label>\
             <input id=\"q_sessions\" name=\"max_sessions\" type=\"number\" min=\"0\" inputmode=\"numeric\"></div>\
             <div><label for=\"q_streams\">Số stream đồng thời</label>\
             <input id=\"q_streams\" name=\"max_streams\" type=\"number\" min=\"1\" inputmode=\"numeric\"></div>\
             </div>\
             <button class=\"btn primary\" type=\"submit\">Lưu hạn mức</button></form></section>"
        );
        (table, form)
    };
    let content = format!(
        "{}{}{}{}",
        page_head(
            "Quota",
            "Hạn mức theo từng token, gộp mọi phiên của token đó.",
            ""
        ),
        notice_html(&notice),
        table,
        form
    );
    Response::html(
        notice_status(&notice),
        layout(dash, "Quota", "quota", theme, csrf, &content),
    )
}

fn doctor_label(name: &str) -> &'static str {
    match name {
        "cert" => "Chứng chỉ TLS",
        "quota" => "Hạn mức",
        "store" => "Kho token",
        "handshake_pool" => "Pool bắt tay WebSocket",
        "clock" => "Đồng hồ hệ thống",
        "disk" => "Dung lượng đĩa",
        _ => "Kiểm tra",
    }
}

fn first_number(detail: &str) -> Option<String> {
    let mut num = String::new();
    for c in detail.chars() {
        if c.is_ascii_digit() {
            num.push(c);
        } else if !num.is_empty() {
            break;
        }
    }
    (!num.is_empty()).then_some(num)
}

fn doctor_detail_vn(check: &tunnello_obs::DoctorCheck) -> String {
    use DoctorStatus::*;
    match (check.name, check.status) {
        ("cert", Pass) => match first_number(&check.detail) {
            Some(days) => format!("Chứng chỉ còn hạn {days} ngày."),
            None => "Chứng chỉ còn hạn.".into(),
        },
        ("cert", Warn) => {
            if check.detail.contains("reload failed") {
                "Lần nạp lại chứng chỉ gần nhất bị từ chối; chứng chỉ cũ vẫn đang phục vụ, hãy kiểm tra cặp file cert/key.".into()
            } else if check.detail.contains("not configured") {
                "Broker chưa cấu hình TLS.".into()
            } else {
                match first_number(&check.detail) {
                    Some(days) => format!("Chứng chỉ còn {days} ngày; nên lên lịch gia hạn."),
                    None => "Chứng chỉ sắp hết hạn.".into(),
                }
            }
        }
        ("cert", Fail) => match first_number(&check.detail) {
            Some(days) if check.detail.contains("expires in") => {
                format!("Chứng chỉ còn {days} ngày; gia hạn ngay trước khi hết hạn.")
            }
            _ => "Chứng chỉ hết hạn, chưa hiệu lực hoặc thiếu khi cần TLS.".into(),
        },
        ("quota", Pass) => "Mọi tài khoản còn dưới ngưỡng cảnh báo hạn mức.".into(),
        ("quota", Warn) if check.detail.contains("stale") => {
            "Số hạn mức đang là bản cache cũ vì kho token đang bận/treo lúc đo; broker sẽ tự làm mới nền, kiểm tra store nếu kéo dài.".into()
        }
        ("quota", Warn) => "Có tài khoản gần hoặc đã cạn hạn mức tháng.".into(),
        ("quota", Fail) => "Có hạn mức lưu không hợp lệ; hãy sửa cấu hình.".into(),
        ("store", Pass) => "Kho token đọc/ghi được.".into(),
        ("store", Warn) => "Đang dùng tệp token cũ; nên chuyển sang cơ sở dữ liệu.".into(),
        ("store", Fail) => "Không truy cập được kho token.".into(),
        ("handshake_pool", Pass) => {
            "Pool bắt tay còn chỗ trống; chưa có kết nối nào bị từ chối vì bão reconnect."
                .into()
        }
        ("handshake_pool", Warn) => {
            "Pool bắt tay/cổng store từng đầy, admission từng quá hạn, hoặc auth reload/quota từng phải chờ store (store chậm/treo); xem số đếm chi tiết, cân nhắc nâng --ws-max-handshakes/--ws-max-admissions."
                .into()
        }
        ("handshake_pool", Fail) => {
            "Pool bắt tay đang bão hoà: đăng nhập mới nhận 503. Nâng --ws-max-handshakes hoặc kiểm tra store/handshake chậm."
                .into()
        }
        ("clock", Pass) => "Đồng hồ hệ thống khớp mốc tham chiếu.".into(),
        ("clock", Warn) => "Chưa có mốc giờ tin cậy để đối chiếu độ lệch.".into(),
        ("clock", Fail) => "Đồng hồ lệch nhiều; hạn token/chứng chỉ có thể sai.".into(),
        ("disk", Pass) => "Dung lượng đĩa còn đủ.".into(),
        ("disk", Warn) => "Chưa đo dung lượng đĩa, hoặc đĩa bắt đầu chật.".into(),
        ("disk", Fail) => "Đĩa sắp đầy.".into(),
        _ => check.detail.clone(),
    }
}

fn doctor_next_step(name: &str, status: DoctorStatus) -> &'static str {
    match (name, status) {
        (_, DoctorStatus::Pass) => "Không cần làm gì.",
        ("cert", _) => "Kiểm tra gia hạn chứng chỉ trước khi hết hạn.",
        ("quota", _) => "Xem trang Quota để nâng hạn mức cho khách sắp cạn.",
        ("store", _) => "Kiểm tra tệp cơ sở dữ liệu và quyền truy cập của broker.",
        ("handshake_pool", _) => {
            "Xem metric tunnello_handshake_pool_* và tunnello_admission_gate_*; nâng --ws-max-handshakes (trần 4096) nếu bão reconnect hợp lệ, --ws-max-admissions (trần 128) nếu cổng store đầy mà store khoẻ, hoặc xử lý store chậm nếu admission timeout/deferred/stale tăng."
        }
        ("clock", _) => "Bật đồng bộ giờ trên máy chủ rồi kiểm tra lại.",
        ("disk", _) => "Giải phóng dung lượng hoặc mở rộng đĩa.",
        _ => "Xem chi tiết và xử lý theo hướng dẫn vận hành.",
    }
}

fn logs_page(state: &Arc<BrokerState>, dash: &DashboardState, theme: &str, csrf: &str) -> Response {
    state.refresh_obs();
    let report = state.doctor_report();
    let mut doctor_rows = String::new();
    for check in &report.checks {
        let badge = match check.status {
            DoctorStatus::Pass => "<span class=\"badge ok\">Đạt</span>",
            DoctorStatus::Warn => "<span class=\"badge warn\">Cảnh báo</span>",
            DoctorStatus::Fail => "<span class=\"badge danger\">Lỗi</span>",
        };
        doctor_rows.push_str(&format!(
            "<tr><td data-label=\"Hạng mục\">{}</td><td data-label=\"Trạng thái\">{}</td><td data-label=\"Chi tiết\">{}</td><td data-label=\"Việc tiếp theo\">{}</td></tr>",
            esc(doctor_label(check.name)),
            badge,
            esc(&doctor_detail_vn(check)),
            esc(doctor_next_step(check.name, check.status))
        ));
    }
    let audit = state.audit_entries(50);
    let audit_body = if audit.is_empty() {
        "<p class=\"muted\">Chưa có sự kiện nào được ghi. Đăng nhập, tạo/thu hồi token \
         và phiên tunnel sẽ xuất hiện tại đây.</p>"
            .to_string()
    } else {
        let mut rows = String::new();
        for entry in &audit {
            rows.push_str(&format!(
                "<tr><td data-label=\"Thời gian\">{}</td><td data-label=\"Sự kiện\">{}</td><td data-label=\"Người thực hiện\">{}</td><td data-label=\"Token\">{}</td><td data-label=\"Chi tiết\">{}</td></tr>",
                esc(&fmt_time(entry.ts)),
                esc(&entry.event),
                esc(&match (&entry.actor, &entry.actor_role) {
                    (Some(name), Some(role)) => format!("{name} ({role})"),
                    (Some(name), None) => name.clone(),
                    _ => "hệ thống/CLI".to_string(),
                }),
                esc(entry.token_id.as_deref().unwrap_or("—")),
                esc(&entry.detail)
            ));
        }
        format!(
            "<div class=\"table-wrap\"><table><thead><tr><th>Thời gian</th>\
             <th>Sự kiện</th><th>Người thực hiện</th><th>Token</th><th>Chi tiết</th></tr></thead>\
             <tbody>{rows}</tbody></table></div>"
        )
    };
    let content = format!(
        "{head}\
         <section class=\"card\"><h2>Kiểm tra hệ thống</h2>\
         <div class=\"table-wrap\"><table><thead><tr><th>Hạng mục</th>\
         <th>Trạng thái</th><th>Chi tiết</th><th>Việc tiếp theo</th></tr></thead>\
         <tbody>{doctor_rows}</tbody></table></div></section>\
         <section class=\"card\"><h2>Nhật ký sự kiện</h2>{audit_body}</section>",
        head = page_head(
            "Nhật ký / Doctor",
            "Sức khỏe broker và sự kiện quản trị gần nhất. Nhật ký không chứa token hay mật khẩu.",
            "<a class=\"btn primary\" href=\"/logs\">Tải lại</a>",
        )
    );
    Response::html(
        200,
        layout(dash, "Nhật ký / Doctor", "logs", theme, csrf, &content),
    )
}

// ---------------------------------------------------------------------------
// Custom domains screen (Wave 4 Track B)
// ---------------------------------------------------------------------------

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

fn cert_status_label(domain: &crate::CustomDomain) -> String {
    match domain.cert_status {
        crate::CertStatus::None => "Chưa có".to_string(),
        crate::CertStatus::ChallengePending => format!(
            "Đang chờ thử thách {} (mô phỏng)",
            domain
                .cert_challenge_type
                .map(|t| t.as_str())
                .unwrap_or("ACME")
        ),
        crate::CertStatus::IssuedMock => format!(
            "Đã cấp mô phỏng, hết hạn {} (chưa phải chứng chỉ thật)",
            domain
                .cert_not_after
                .map(fmt_time)
                .unwrap_or_else(|| "—".into())
        ),
        crate::CertStatus::Failed => "Cấp mô phỏng lỗi".to_string(),
    }
}

fn domains_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    csrf: &str,
    notice: Option<(u16, String)>,
) -> Response {
    let domains = match state.custom_domain_list(true) {
        Ok(domains) => domains,
        Err(e) => {
            let content = format!(
                "{}{}<section class=\"card empty\"><h2>Chưa dùng được tên miền riêng</h2>\
                 <p class=\"muted\">{}</p>\
                 <p><a class=\"btn primary\" href=\"/tokens\">Quản lý token</a></p></section>",
                page_head(
                    "Tên miền riêng",
                    "Tên miền của khách trỏ về tunnel của đúng token sở hữu.",
                    ""
                ),
                notice_html(&notice),
                esc(&e.to_string())
            );
            return Response::html(
                200,
                layout(dash, "Tên miền riêng", "domains", theme, csrf, &content),
            );
        }
    };
    let records = state.token_records(false).unwrap_or_default();
    let http_tokens: Vec<&TokenRecord> = records
        .iter()
        .filter(|r| r.scopes.contains(&TunnelKind::Http) && !r.is_revoked())
        .collect();

    let list = if domains.is_empty() {
        "<section class=\"card empty\"><h2>Chưa có tên miền riêng nào</h2>\
         <p class=\"muted\">Thêm tên miền của khách ở biểu mẫu bên dưới, rồi khách \
         đăng bản ghi DNS xác minh sở hữu. Chỉ tên miền đã xác minh mới được \
         định tuyến tới tunnel.</p></section>"
            .to_string()
    } else {
        let mut rows = String::new();
        for domain in &domains {
            let (rec_name, rec_type, rec_value) = domain.verification_record(&state.base_domain);
            let proof = if domain.is_revoked() {
                "<span class=\"muted small\">Đã đóng định tuyến</span>".to_string()
            } else {
                format!(
                    "<span class=\"small\">{} <code>{}</code><br>→ <code>{}</code></span>",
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
                let acme = if domain.status == crate::DomainStatus::Verified {
                    if domain.cert_status == crate::CertStatus::ChallengePending {
                        format!(
                            "<form method=\"post\" action=\"/domains/acme-complete\">\
                             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                             <input type=\"hidden\" name=\"token_id\" value=\"{tid}\">\
                             <input type=\"hidden\" name=\"domain\" value=\"{dom}\">\
                             <button class=\"btn\" type=\"submit\">Hoàn tất ACME mô phỏng</button></form>",
                            tid = esc(&domain.token_id),
                            dom = esc(&domain.domain)
                        )
                    } else {
                        format!(
                            "<form method=\"post\" action=\"/domains/acme-begin\">\
                             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                             <input type=\"hidden\" name=\"token_id\" value=\"{tid}\">\
                             <input type=\"hidden\" name=\"domain\" value=\"{dom}\">\
                             <input type=\"hidden\" name=\"challenge_type\" value=\"dns-01\">\
                             <button class=\"btn\" type=\"submit\">ACME DNS-01 mô phỏng</button></form>\
                             <form method=\"post\" action=\"/domains/acme-begin\">\
                             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                             <input type=\"hidden\" name=\"token_id\" value=\"{tid}\">\
                             <input type=\"hidden\" name=\"domain\" value=\"{dom}\">\
                             <input type=\"hidden\" name=\"challenge_type\" value=\"http-01\">\
                             <button class=\"btn\" type=\"submit\">ACME HTTP-01 mô phỏng</button></form>",
                            tid = esc(&domain.token_id),
                            dom = esc(&domain.domain)
                        )
                    }
                } else {
                    String::new()
                };
                format!(
                    "<div class=\"row-actions\">\
                     <form method=\"post\" action=\"/domains/verify\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"token_id\" value=\"{tid}\">\
                     <input type=\"hidden\" name=\"domain\" value=\"{dom}\">\
                     <button class=\"btn\" type=\"submit\">{verify_label}</button></form>\
                     {acme}\
                     <details class=\"confirm\"><summary>Thu hồi</summary>\
                     <form method=\"post\" action=\"/domains/revoke\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"token_id\" value=\"{tid}\">\
                     <input type=\"hidden\" name=\"domain\" value=\"{dom}\">\
                     <button class=\"btn danger\" type=\"submit\">Thu hồi ngay, đóng định tuyến</button>\
                     </form></details></div>",
                    tid = esc(&domain.token_id),
                    dom = esc(&domain.domain)
                )
            };
            rows.push_str(&format!(
                "<tr><td data-label=\"Tên miền\"><span><strong>{}</strong><br>\
                 <span class=\"muted small\" style=\"white-space:nowrap\">token {}</span></span></td>\
                 <td data-label=\"Trạng thái\">{}<br><span class=\"muted small\">{}</span>{}</td>\
                 <td data-label=\"Bản ghi xác minh\">{}</td>\
                 <td data-label=\"Chứng chỉ\">{}</td>\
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
                esc(&cert_status_label(domain)),
                actions
            ));
        }
        format!(
            "<section class=\"card\"><div class=\"table-wrap\"><table>\
             <thead><tr><th>Tên miền</th><th>Trạng thái</th>\
             <th>Bản ghi xác minh</th><th>Chứng chỉ</th><th>Hành động</th></tr></thead>\
             <tbody>{rows}</tbody></table></div>\
             <p class=\"muted small\">Giữ bản ghi xác minh trên DNS: bấm Kiểm tra lại mà \
             bản ghi đã bị gỡ thì tên miền bị hạ xuống lỗi và đóng định tuyến. \
             Chứng chỉ ở đây là mô phỏng ACME, chưa phải chứng chỉ thật.</p></section>"
        )
    };

    let form = if http_tokens.is_empty() {
        "<section class=\"card empty\"><h2>Chưa có token HTTP nào</h2>\
         <p class=\"muted\">Tên miền riêng chỉ gắn được vào token có phạm vi HTTP. \
         Hãy tạo token trước.</p>\
         <p><a class=\"btn primary\" href=\"/tokens\">Tạo token</a></p></section>"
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
             <p class=\"muted\">Sau khi thêm, khách đăng bản ghi TXT hoặc CNAME hiện trong \
             danh sách để chứng minh sở hữu, rồi bấm Xác minh. Tên miền đã xác minh của \
             token khác không đăng ký lại được.</p>\
             <form method=\"post\" action=\"/domains/create\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <div class=\"form-grid\">\
             <div><label for=\"domain\">Tên miền của khách</label>\
             <input id=\"domain\" name=\"domain\" type=\"text\" maxlength=\"253\" \
             autocomplete=\"off\" placeholder=\"shop.example.com\" required>\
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
             <button class=\"btn primary\" type=\"submit\">Thêm tên miền</button></form></section>"
        )
    };

    let content = format!(
        "{}{}{}{}",
        page_head(
            "Tên miền riêng",
            "Tên miền của khách, xác minh sở hữu bằng DNS, chỉ định tuyến khi đã xác minh.",
            ""
        ),
        notice_html(&notice),
        list,
        form
    );
    Response::html(
        notice_status(&notice),
        layout(dash, "Tên miền riêng", "domains", theme, csrf, &content),
    )
}

fn domain_form_fields(req: &Request) -> (String, String) {
    (
        req.form.get("token_id").cloned().unwrap_or_default(),
        req.form
            .get("domain")
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
    )
}

fn domain_create(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
) -> Response {
    let (token_id, domain) = domain_form_fields(req);
    let method = crate::VerificationMethod::parse(
        req.form.get("method").map(|s| s.as_str()).unwrap_or("txt"),
    )
    .unwrap_or(crate::VerificationMethod::Txt);
    if token_id.is_empty() || domain.is_empty() {
        return domains_page(
            state,
            dash,
            theme,
            csrf,
            Some((400, "Hãy nhập tên miền và chọn token sở hữu.".into())),
        );
    }
    match state.register_domain(&token_id, &domain, method) {
        Ok(row) => domains_page(
            state,
            dash,
            theme,
            csrf,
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
            csrf,
            Some((400, format!("Chưa thêm được tên miền: {e}"))),
        ),
    }
}

async fn domain_verify(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
) -> Response {
    let (token_id, domain) = domain_form_fields(req);
    // DNS is blocking I/O; keep it off the async workers and
    // behind the lab.29 lane D domain task gate.
    let blocking_state = state.clone();
    let result = state
        .run_domain_task(move || blocking_state.verify_domain(&token_id, &domain))
        .await;
    match result {
        crate::DomainTaskOutcome::Busy | crate::DomainTaskOutcome::TimedOut => domains_page(
            state,
            dash,
            theme,
            csrf,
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
            csrf,
            Some((
                200,
                format!(
                    "Đã xác minh {}. Tên miền này giờ định tuyến tới tunnel của token sở hữu khi client đang kết nối.",
                    row.domain
                ),
            )),
        ),
        crate::DomainTaskOutcome::Completed(Ok(row)) => domains_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                400,
                format!(
                    "Chưa xác minh được {} ({}). Hãy kiểm tra bản ghi DNS đã đăng đúng và đã lan truyền, rồi thử lại.",
                    row.domain,
                    row.last_error.as_deref().unwrap_or("dns_mismatch")
                ),
            )),
        ),
        crate::DomainTaskOutcome::Completed(Err(e)) => domains_page(
            state,
            dash,
            theme,
            csrf,
            Some((400, format!("Chưa xác minh được tên miền: {e}"))),
        ),
        crate::DomainTaskOutcome::Failed => domains_page(
            state,
            dash,
            theme,
            csrf,
            Some((500, "Kiểm tra DNS bị gián đoạn. Hãy thử lại.".into())),
        ),
    }
}

fn domain_revoke(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
) -> Response {
    let (token_id, domain) = domain_form_fields(req);
    match state.revoke_domain(&token_id, &domain) {
        Ok(true) => domains_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                200,
                "Đã thu hồi tên miền và đóng định tuyến ngay. Token khác không đăng ký lại được trong thời gian đóng băng chống chiếm.".into(),
            )),
        ),
        Ok(false) => domains_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                404,
                "Không tìm thấy tên miền đang hoạt động của token này. Hãy tải lại trang.".into(),
            )),
        ),
        Err(e) => domains_page(
            state,
            dash,
            theme,
            csrf,
            Some((400, format!("Chưa thu hồi được tên miền: {e}"))),
        ),
    }
}

fn domain_acme_begin(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
) -> Response {
    let (token_id, domain) = domain_form_fields(req);
    let challenge_type = crate::AcmeChallengeType::parse(
        req.form
            .get("challenge_type")
            .map(|s| s.as_str())
            .unwrap_or("dns-01"),
    )
    .unwrap_or(crate::AcmeChallengeType::Dns01);
    match state.begin_acme_mock(&token_id, &domain, challenge_type) {
        Ok(challenge) => {
            let instruction = match challenge_type {
                crate::AcmeChallengeType::Dns01 => format!(
                    "Đăng bản ghi TXT {} → {} rồi bấm Hoàn tất ACME mô phỏng.",
                    challenge.txt_name, challenge.txt_value
                ),
                crate::AcmeChallengeType::Http01 => format!(
                    "Broker đang phục vụ thử thách tại /.well-known/acme-challenge/{} cho đúng tên miền này; bấm Hoàn tất ACME mô phỏng để kiểm tra.",
                    challenge.token
                ),
            };
            domains_page(
                state,
                dash,
                theme,
                csrf,
                Some((
                    200,
                    format!(
                        "Đã bắt đầu ACME {} mô phỏng cho {}. {} Đây là mô phỏng, chưa cấp chứng chỉ thật.",
                        challenge_type.as_str(),
                        challenge.domain,
                        instruction
                    ),
                )),
            )
        }
        Err(e) => domains_page(
            state,
            dash,
            theme,
            csrf,
            Some((400, format!("Chưa bắt đầu được ACME mô phỏng: {e}"))),
        ),
    }
}

async fn domain_acme_complete(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
) -> Response {
    let (token_id, domain) = domain_form_fields(req);
    let blocking_state = state.clone();
    let result = state
        .run_domain_task(move || blocking_state.complete_acme_mock(&token_id, &domain))
        .await;
    match result {
        crate::DomainTaskOutcome::Busy | crate::DomainTaskOutcome::TimedOut => domains_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                503,
                "Hệ thống đang xử lý tên miền cho nhiều khách hoặc kiểm tra ACME mô phỏng phản hồi chậm. Hãy thử lại sau ít giây.".into(),
            )),
        )
        .with_header("Retry-After", "5".to_string()),
        crate::DomainTaskOutcome::Completed(Ok(row)) => domains_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                200,
                format!(
                    "ACME mô phỏng cho {} đã hoàn tất ({}). Chưa có chứng chỉ thật nào được cấp.",
                    row.domain,
                    cert_status_label(&row)
                ),
            )),
        ),
        crate::DomainTaskOutcome::Completed(Err(e)) => domains_page(
            state,
            dash,
            theme,
            csrf,
            Some((400, format!("ACME mô phỏng chưa hoàn tất: {e}"))),
        ),
        crate::DomainTaskOutcome::Failed => domains_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                500,
                "Kiểm tra ACME mô phỏng bị gián đoạn. Hãy thử lại.".into(),
            )),
        ),
    }
}

// ---------------------------------------------------------------------------
// Anti-abuse screen (Wave 5 Track A): accounts, abuse reports,
// takedown, anomaly counters. Operator-only (admin session + CSRF
// like every POST); counters are aggregate counts, audit detail
// never carries target/IP/token identity.
// ---------------------------------------------------------------------------

fn abuse_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    csrf: &str,
    notice: Option<(u16, String)>,
) -> Response {
    let snap = state.anomaly.snapshot();
    let limiters = state
        .limiter_stats()
        .iter()
        .map(|(name, len, cap)| format!("{name} {len}/{cap}"))
        .collect::<Vec<_>>()
        .join(" · ");
    let stats = format!(
        "<div class=\"grid\">\
         <section class=\"card stat\"><p class=\"cap\">Báo cáo đang mở</p>\
         <p class=\"num\">{open}</p><p class=\"muted small\">đã mở trong phiên chạy này: {opened}</p></section>\
         <section class=\"card stat\"><p class=\"cap\">Bị giới hạn tốc độ</p>\
         <p class=\"num\">{limited}</p><p class=\"muted small\">WS {ws} · phiên {sess} · công khai {pub_}</p></section>\
         <section class=\"card stat\"><p class=\"cap\">Khoá đăng nhập / quota</p>\
         <p class=\"num\">{lockouts}</p><p class=\"muted small\">quota từ chối {quota} · slug bị chặn {slug}</p></section>\
         <section class=\"card stat\"><p class=\"cap\">Gỡ bỏ (takedown)</p>\
         <p class=\"num\">{takedowns}</p><p class=\"muted small\">bộ giới hạn: {limiters}</p></section>\
         </div>",
        open = state.open_abuse_reports(),
        opened = snap.abuse_reports_opened,
        limited = snap.ws_rate_limited + snap.session_rate_limited + snap.public_rate_limited,
        ws = snap.ws_rate_limited,
        sess = snap.session_rate_limited,
        pub_ = snap.public_rate_limited,
        lockouts = snap.auth_lockouts,
        quota = snap.quota_refused,
        slug = snap.blocked_slug_attempts,
        takedowns = snap.takedowns,
        limiters = esc(&limiters),
    );

    let accounts = state.account_list().unwrap_or_default();
    let account_rows = if accounts.is_empty() {
        "<p class=\"muted\">Chưa có tài khoản hosted nào. Tạo tài khoản để gom nhiều token \
         dưới một hạn mức tổng; token không gắn tài khoản vẫn hoạt động như trước.</p>"
            .to_string()
    } else {
        let mut rows = String::new();
        for account in &accounts {
            let badge = match account.status {
                AccountStatus::Active => "<span class=\"badge ok\">Đang hoạt động</span>",
                AccountStatus::Suspended => "<span class=\"badge danger\">Đã khoá</span>",
            };
            let action = match account.status {
                AccountStatus::Active => format!(
                    "<form method=\"post\" action=\"/accounts/suspend\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"account_id\" value=\"{}\">\
                     <button class=\"btn\" type=\"submit\">Khoá tài khoản</button></form>",
                    esc(&account.id)
                ),
                AccountStatus::Suspended => format!(
                    "<form method=\"post\" action=\"/accounts/reactivate\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"account_id\" value=\"{}\">\
                     <button class=\"btn\" type=\"submit\">Mở khoá</button></form>",
                    esc(&account.id)
                ),
            };
            rows.push_str(&format!(
                "<tr><td data-label=\"Tài khoản\"><strong>{}</strong><br><span class=\"muted small\">{}</span></td>\
                 <td data-label=\"Trạng thái\">{badge}</td>\
                 <td class=\"num\" data-label=\"Hạn mức tháng\">{}</td>\
                 <td class=\"num\" data-label=\"Tối đa phiên\">{}</td>\
                 <td data-label=\"Thao tác\">{action}</td></tr>",
                esc(&account.label),
                esc(&account.id),
                account
                    .monthly_bytes
                    .map(fmt_bytes)
                    .unwrap_or_else(|| "không giới hạn".into()),
                account
                    .max_sessions
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "không giới hạn".into()),
            ));
        }
        format!(
            "<div class=\"table-wrap\"><table><thead><tr><th>Tài khoản</th><th>Trạng thái</th>\
             <th class=\"num\">Hạn mức tháng</th><th class=\"num\">Tối đa phiên</th><th>Thao tác</th>\
             </tr></thead><tbody>{rows}</tbody></table></div>"
        )
    };

    let reports = state.abuse_report_list(None, 50).unwrap_or_default();
    let report_rows = if reports.is_empty() {
        "<p class=\"muted\">Chưa có báo cáo lạm dụng nào.</p>".to_string()
    } else {
        let mut rows = String::new();
        for report in &reports {
            let status = match report.status {
                ReportStatus::Open => "<span class=\"badge warn\">Đang mở</span>",
                ReportStatus::Actioned => "<span class=\"badge ok\">Đã gỡ</span>",
                ReportStatus::Dismissed => "<span class=\"badge\">Đã bỏ qua</span>",
            };
            let actions = if report.status == ReportStatus::Open {
                format!(
                    "<form method=\"post\" action=\"/abuse/takedown\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"report_id\" value=\"{rid}\">\
                     <input type=\"hidden\" name=\"target_kind\" value=\"{kind}\">\
                     <input type=\"hidden\" name=\"target_ref\" value=\"{target}\">\
                     <input type=\"hidden\" name=\"reason\" value=\"{cat}\">\
                     <button class=\"btn\" type=\"submit\">Gỡ bỏ ngay</button></form>\
                     <form method=\"post\" action=\"/abuse/dismiss\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"report_id\" value=\"{rid}\">\
                     <button class=\"btn\" type=\"submit\">Bỏ qua</button></form>",
                    rid = esc(&report.id),
                    kind = report.target_kind.as_str(),
                    target = esc(&report.target_ref),
                    cat = esc(&report.category),
                )
            } else {
                "<span class=\"muted small\">Đã xử lý</span>".to_string()
            };
            rows.push_str(&format!(
                "<tr><td data-label=\"Thời gian\">{}</td>\
                 <td data-label=\"Mục tiêu\">{}: <code>{}</code><br><span class=\"muted small\">{}</span></td>\
                 <td data-label=\"Loại\">{}</td><td data-label=\"Trạng thái\">{status}</td>\
                 <td data-label=\"Thao tác\">{actions}</td></tr>",
                esc(&fmt_time(report.created_at)),
                report.target_kind.as_str(),
                esc(&report.target_ref),
                esc(&report.detail),
                esc(&report.category),
            ));
        }
        format!(
            "<div class=\"table-wrap\"><table><thead><tr><th>Thời gian</th><th>Mục tiêu</th>\
             <th>Loại</th><th>Trạng thái</th><th>Thao tác</th></tr></thead>\
             <tbody>{rows}</tbody></table></div>"
        )
    };

    let content = format!(
        "{head}{notice}{stats}\
         <section class=\"card\"><h2>Báo cáo lạm dụng</h2>{report_rows}\
         <form method=\"post\" action=\"/abuse/report\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <div class=\"form-grid\">\
         <div><label for=\"target_kind\">Loại mục tiêu</label>\
         <select id=\"target_kind\" name=\"target_kind\">\
         <option value=\"slug\">slug</option><option value=\"domain\">tên miền</option>\
         <option value=\"token\">token</option><option value=\"account\">tài khoản</option></select></div>\
         <div><label for=\"target_ref\">Mục tiêu</label>\
         <input id=\"target_ref\" name=\"target_ref\" type=\"text\" maxlength=\"253\" required autocomplete=\"off\"></div>\
         <div><label for=\"category\">Loại lạm dụng</label>\
         <select id=\"category\" name=\"category\">\
         <option value=\"phishing\">phishing</option><option value=\"abuse\">abuse</option>\
         <option value=\"spam\">spam</option><option value=\"fraud\">fraud</option>\
         <option value=\"malware\">malware</option><option value=\"impersonation\">impersonation</option>\
         <option value=\"other\">other</option></select></div>\
         <div><label for=\"detail\">Chi tiết ngắn</label>\
         <input id=\"detail\" name=\"detail\" type=\"text\" maxlength=\"500\" autocomplete=\"off\">\
         <p class=\"help\">Không nhập token, IP hay thông tin cá nhân; hệ thống tự che và cắt ngắn.</p></div>\
         </div><button class=\"btn primary\" type=\"submit\">Ghi báo cáo</button></form></section>\
         <section class=\"card\"><h2>Tài khoản hosted</h2>{account_rows}\
         <form method=\"post\" action=\"/accounts/create\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <div class=\"form-grid\">\
         <div><label for=\"label\">Tên tài khoản</label>\
         <input id=\"label\" name=\"label\" type=\"text\" maxlength=\"128\" required autocomplete=\"off\"></div>\
         <div><label for=\"acct_monthly\">Hạn mức tháng tổng, MiB</label>\
         <input id=\"acct_monthly\" name=\"monthly_mb\" type=\"number\" min=\"0\" inputmode=\"numeric\">\
         <p class=\"help\">Để trống = không giới hạn tổng. Áp dụng cho mọi token của tài khoản cộng lại.</p></div>\
         <div><label for=\"acct_sessions\">Tối đa phiên tổng</label>\
         <input id=\"acct_sessions\" name=\"max_sessions\" type=\"number\" min=\"0\" inputmode=\"numeric\"></div>\
         </div><button class=\"btn primary\" type=\"submit\">Tạo tài khoản</button></form></section>",
        head = page_head(
            "Chống lạm dụng",
            "Tài khoản hosted, báo cáo lạm dụng, gỡ bỏ và cảnh báo bất thường.",
            "",
        ),
        notice = notice_html(&notice),
    );
    Response::html(
        notice_status(&notice),
        layout(dash, "Chống lạm dụng", "abuse", theme, csrf, &content),
    )
}

fn abuse_err(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    csrf: &str,
    e: crate::BrokerError,
) -> Response {
    abuse_page(
        state,
        dash,
        theme,
        csrf,
        Some((400, format!("Chưa thực hiện được: {e}"))),
    )
}

fn abuse_report_create(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
) -> Response {
    let kind = req
        .form
        .get("target_kind")
        .and_then(|s| ReportTargetKind::parse(s))
        .unwrap_or(ReportTargetKind::Slug);
    let target = req.form.get("target_ref").cloned().unwrap_or_default();
    let category = req
        .form
        .get("category")
        .cloned()
        .unwrap_or_else(|| "abuse".into());
    let detail = req.form.get("detail").cloned().unwrap_or_default();
    match state.create_abuse_report(kind, &target, &category, &detail) {
        Ok(_) => abuse_page(
            state,
            dash,
            theme,
            csrf,
            Some((200, "Đã ghi báo cáo lạm dụng.".into())),
        ),
        Err(e) => abuse_err(state, dash, theme, csrf, e),
    }
}

fn abuse_takedown(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
) -> Response {
    let kind = req
        .form
        .get("target_kind")
        .and_then(|s| ReportTargetKind::parse(s))
        .unwrap_or(ReportTargetKind::Slug);
    let target = req.form.get("target_ref").cloned().unwrap_or_default();
    let reason = req
        .form
        .get("reason")
        .cloned()
        .unwrap_or_else(|| "abuse".into());
    let report_id = req
        .form
        .get("report_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    match state.takedown(kind, &target, &reason, report_id.as_deref()) {
        Ok(outcome) => abuse_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                200,
                format!(
                    "Đã gỡ bỏ: thu hồi {} token{} và đóng các phiên liên quan.",
                    outcome.revoked_token_ids.len(),
                    if outcome.suspended_account_id.is_some() {
                        ", khoá 1 tài khoản"
                    } else {
                        ""
                    }
                ),
            )),
        ),
        Err(e) => abuse_err(state, dash, theme, csrf, e),
    }
}

fn abuse_dismiss(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
) -> Response {
    let report_id = req.form.get("report_id").cloned().unwrap_or_default();
    match state.dismiss_abuse_report(&report_id) {
        Ok(_) => abuse_page(
            state,
            dash,
            theme,
            csrf,
            Some((200, "Đã bỏ qua báo cáo.".into())),
        ),
        Err(e) => abuse_err(state, dash, theme, csrf, e),
    }
}

fn account_create(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
) -> Response {
    let label = req.form.get("label").cloned().unwrap_or_default();
    let monthly_mb = match parse_optional_u64(req.form.get("monthly_mb"), "Hạn mức tháng") {
        Ok(v) => v,
        Err(e) => return abuse_page(state, dash, theme, csrf, Some((400, e))),
    };
    let max_sessions = match parse_optional_u64(req.form.get("max_sessions"), "Số phiên") {
        Ok(v) => v,
        Err(e) => return abuse_page(state, dash, theme, csrf, Some((400, e))),
    };
    match state.create_account(
        &label,
        monthly_mb.map(|mb| mb.saturating_mul(1024 * 1024)),
        max_sessions.map(|n| n.min(u32::MAX as u64) as u32),
    ) {
        Ok(account) => abuse_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                200,
                format!(
                    "Đã tạo tài khoản {} ({}). Gắn token bằng trường account_id khi tạo token hoặc CLI.",
                    account.label, account.id
                ),
            )),
        ),
        Err(e) => abuse_err(state, dash, theme, csrf, e),
    }
}

fn account_suspend(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
) -> Response {
    let id = req.form.get("account_id").cloned().unwrap_or_default();
    match state.set_account_status(&id, AccountStatus::Suspended, Some("abuse")) {
        Ok(Some(_)) => abuse_page(
            state,
            dash,
            theme,
            csrf,
            Some((
                200,
                "Đã khoá tài khoản và đóng các phiên đang chạy của tài khoản.".into(),
            )),
        ),
        Ok(None) => abuse_page(
            state,
            dash,
            theme,
            csrf,
            Some((404, "Không tìm thấy tài khoản này.".into())),
        ),
        Err(e) => abuse_err(state, dash, theme, csrf, e),
    }
}

fn account_reactivate(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    csrf: &str,
) -> Response {
    let id = req.form.get("account_id").cloned().unwrap_or_default();
    match state.set_account_status(&id, AccountStatus::Active, None) {
        Ok(Some(_)) => abuse_page(
            state,
            dash,
            theme,
            csrf,
            Some((200, "Đã mở khoá tài khoản.".into())),
        ),
        Ok(None) => abuse_page(
            state,
            dash,
            theme,
            csrf,
            Some((404, "Không tìm thấy tài khoản này.".into())),
        ),
        Err(e) => abuse_err(state, dash, theme, csrf, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_connection_ceiling_default_and_validate_bounds() {
        let hash = hash_admin_password("correct horse battery staple").unwrap();
        let mut config = DashboardConfig::new("127.0.0.1:0".parse().unwrap(), hash);
        assert_eq!(config.max_connections, DEFAULT_ADMIN_CONNECTIONS);
        assert_eq!(DEFAULT_ADMIN_CONNECTIONS, 256);
        assert_eq!(MAX_ADMIN_CONNECTIONS, 4096);
        config.validate().unwrap();
        for ok in [1, 256, MAX_ADMIN_CONNECTIONS] {
            config.max_connections = ok;
            config.validate().unwrap();
        }
        for bad in [0, MAX_ADMIN_CONNECTIONS + 1, usize::MAX] {
            config.max_connections = bad;
            let err = config.validate().unwrap_err().to_string();
            assert!(err.contains("max_connections"), "{err}");
        }
    }

    #[tokio::test]
    async fn read_request_total_deadline_cuts_trickling_head() {
        // A head that never terminates, with the writer held open:
        // per-read gaps are unbounded here, so only the total
        // deadline can cut it. Before lab.22 lane B this held the
        // connection for the full per-read timeout per chunk.
        let (mut client, mut server) = tokio::io::duplex(4096);
        client
            .write_all(b"GET /login HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let started = Instant::now();
        let result = read_request_deadline(&mut server, peer, Duration::from_millis(150)).await;
        assert_eq!(result.err(), Some(400));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "total deadline must cut well before the per-read timeout"
        );
        drop(client);
        // A complete request inside the deadline still parses.
        let (mut client, mut server) = tokio::io::duplex(4096);
        client
            .write_all(b"GET /login HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let req = read_request_deadline(&mut server, peer, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/login");
    }

    #[test]
    fn metrics_requires_auth_off_loopback() {
        assert!(metrics_allowed("127.0.0.1".parse().unwrap(), false));
        assert!(metrics_allowed("::1".parse().unwrap(), false));
        assert!(!metrics_allowed("203.0.113.9".parse().unwrap(), false));
        assert!(metrics_allowed("203.0.113.9".parse().unwrap(), true));
    }

    #[test]
    fn esc_neutralises_markup() {
        assert_eq!(
            esc("<script>alert('x')</script>"),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"
        );
    }

    #[test]
    fn verify_admin_password_accepts_argon2_05_phc() {
        // Generated by argon2 0.5.3 Argon2::default() (the pre-
        // lab.13 dependency) for this test-only password with a
        // fixed salt. Stored admin/portal hashes from older
        // brokers must keep verifying after the argon2 0.6 move.
        let phc = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$ISO7kkvFzh19GM8qB7patN3C3Y9HHsjlVTfEZ9T600Y";
        assert!(verify_admin_password(phc, "correct horse battery staple"));
        assert!(!verify_admin_password(phc, "correct horse battery staple!"));
        // New hashes keep the same PHC shape and parameters.
        let fresh = hash_admin_password("correct horse battery staple").unwrap();
        assert!(
            fresh.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{fresh}"
        );
        assert!(verify_admin_password(
            &fresh,
            "correct horse battery staple"
        ));
    }

    #[tokio::test]
    async fn argon2_gate_caps_concurrency_and_rejects_overflow() {
        // 2 running + 1 queued admitted; the 4th concurrent caller
        // fails closed instead of allocating a 3rd Argon2 working
        // set. Work sleeps long enough that all four callers
        // overlap deterministically.
        let gate = Arc::new(Argon2Gate::new(2, 1, Duration::from_secs(5)));
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let gate = gate.clone();
            let running = running.clone();
            let peak = peak.clone();
            tasks.push(tokio::spawn(async move {
                gate.run(move || {
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(200));
                    running.fetch_sub(1, Ordering::SeqCst);
                    now
                })
                .await
            }));
        }
        let mut ok = 0;
        let mut busy = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(_) => ok += 1,
                Err(GateBusy) => busy += 1,
            }
        }
        assert_eq!((ok, busy), (3, 1), "2 running + 1 queued, 1 rejected");
        assert_eq!(peak.load(Ordering::SeqCst), 2, "never 3 concurrent");
        assert_eq!(gate.in_system.load(Ordering::SeqCst), 0, "slots released");
    }

    #[tokio::test]
    async fn argon2_gate_queue_timeout_fails_closed_and_releases() {
        let gate = Arc::new(Argon2Gate::new(1, 1, Duration::from_millis(50)));
        let started = Arc::new(AtomicUsize::new(0));
        let first = {
            let gate = gate.clone();
            let started = started.clone();
            tokio::spawn(async move {
                gate.run(move || {
                    started.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(300));
                    1
                })
                .await
            })
        };
        // Wait until the first operation is actually running.
        while started.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Queued behind it, the wait exceeds the 50 ms budget.
        let second = gate.run(|| 2).await;
        assert_eq!(second, Err(GateBusy), "queue timeout fails closed");
        assert_eq!(first.await.unwrap(), Ok(1));
        // Admission was released on both paths: the gate works again.
        assert_eq!(gate.run(|| 3).await, Ok(3));
        assert_eq!(gate.in_system.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn argon2_gate_panic_fails_closed_and_releases() {
        let gate = Argon2Gate::new(1, 0, Duration::from_secs(5));
        let panicked: Result<(), GateBusy> = gate.run(|| panic!("boom")).await;
        assert_eq!(panicked, Err(GateBusy));
        assert_eq!(gate.run(|| 7).await, Ok(7), "slot released after panic");
    }

    #[tokio::test]
    async fn handler_gate_caps_concurrency_and_rejects_overflow() {
        // Lab.27: 2 running + 1 queued admitted on blocking
        // threads; the 4th concurrent handler fails closed
        // instead of occupying another thread/worker. The
        // handler future itself sleeps synchronously, standing
        // in for synchronous store work on the blocking thread.
        let gate = Arc::new(BoundedGate::new(2, 1, Duration::from_secs(5)));
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let gate = gate.clone();
            let running = running.clone();
            let peak = peak.clone();
            tasks.push(tokio::spawn(async move {
                gate.run_handler(
                    move || async move {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(200));
                        running.fetch_sub(1, Ordering::SeqCst);
                        now
                    },
                    Duration::from_secs(5),
                )
                .await
            }));
        }
        let mut ok = 0;
        let mut busy = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(_) => ok += 1,
                Err(GateBusy) => busy += 1,
            }
        }
        assert_eq!((ok, busy), (3, 1), "2 running + 1 queued, 1 rejected");
        assert_eq!(peak.load(Ordering::SeqCst), 2, "never 3 concurrent");
        assert_eq!(gate.in_system.load(Ordering::SeqCst), 0, "slots released");
    }

    #[tokio::test]
    async fn handler_gate_exec_timeout_fails_closed_but_holds_permit() {
        // Lab.27: an admitted handler past its execution
        // deadline answers the caller fail-closed, but its
        // permit stays held until the blocking work actually
        // finishes — the next handler must queue/reject, not
        // run beside it past the concurrency cap.
        let gate = Arc::new(BoundedGate::new(1, 0, Duration::from_secs(5)));
        let started = Arc::new(AtomicUsize::new(0));
        let first = {
            let gate = gate.clone();
            let started = started.clone();
            tokio::spawn(async move {
                gate.run_handler(
                    move || async move {
                        started.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(400));
                        1
                    },
                    Duration::from_millis(50),
                )
                .await
            })
        };
        while started.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(first.await.unwrap(), Err(GateBusy), "exec deadline");
        // Permit still held by the detached blocking task and
        // the queue is zero: immediate fail-closed, no overlap.
        let second = gate
            .run_handler(|| async { 2 }, Duration::from_secs(5))
            .await;
        assert_eq!(second, Err(GateBusy), "permit held past exec timeout");
        // Once the blocking work finishes, the gate recovers.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match gate
                .run_handler(|| async { 3 }, Duration::from_secs(5))
                .await
            {
                Ok(3) => break,
                _ => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "gate never recovered after exec timeout"
                    );
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
        assert_eq!(gate.in_system.load(Ordering::SeqCst), 0, "slots released");
    }

    #[tokio::test]
    async fn handler_gate_panic_fails_closed_and_releases() {
        let gate = BoundedGate::new(1, 0, Duration::from_secs(5));
        let panicked: Result<(), GateBusy> = gate
            .run_handler(|| async { panic!("boom") }, Duration::from_secs(5))
            .await;
        assert_eq!(panicked, Err(GateBusy));
        assert_eq!(
            gate.run_handler(|| async { 7 }, Duration::from_secs(5))
                .await,
            Ok(7),
            "slot released after panic"
        );
    }

    #[test]
    fn fmt_time_known_dates() {
        assert_eq!(fmt_time(0), "—");
        assert_eq!(fmt_time(1_767_225_600), "2026-01-01 00:00 UTC");
        assert_eq!(fmt_time(1_700_000_000), "2023-11-14 22:13 UTC");
    }
}
