//! Tunnello broker (Wave 1): WSS tunnel broker with HTTP/TCP reverse proxy.
//!
//! Contract: `docs/protocol.md` (protocol v2). Security posture:
//! - Token only in the `Authorization: Bearer` upgrade header; the broker
//!   stores SHA-256 hashes and compares in constant time
//!   (`tunnello_proto::verify_token_hash`). Tokens never appear in frames,
//!   argv or logs.
//! - `Open` frames carry only the tunnel kind — never a destination
//!   (anti-SSRF invariant; the client dials its locally configured target).
//! - Plain (non-TLS) WebSocket is refused on non-loopback binds unless the
//!   operator explicitly sets `allow_plain_dev`.
//! - The broker terminates TLS, so it sees plaintext HTTP inside the tunnel.
//!   This is not end-to-end encryption and nothing here claims otherwise.

#![forbid(unsafe_code)]

pub mod abuse;
mod bandwidth;
mod capped_file;
mod cert_watch;
pub mod dashboard;
pub mod domain;
pub mod ha;
pub mod mail;
pub mod portal;
pub mod portal_mfa;
pub mod portal_webauthn;
pub mod quota;
pub mod rbac;
mod session;
pub mod sso;
pub mod store;
mod udp;

use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{timeout, timeout_at, Instant as TokioInstant};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;

use abuse::AnomalyKind as AK;
pub use abuse::{
    is_blocked_slug, is_blocked_slug_with_allowlist, parse_blocklist_file, AbusePolicy,
    AbuseReport, Account, AccountStatus, AnomalyCounters, AnomalyKind, AnomalySnapshot,
    BoundedRateLimiter, RateDecision, ReportStatus, ReportTargetKind, TakedownOutcome,
    MAX_LIMITER_ENTRIES, REASON_CODES,
};
pub use cert_watch::{CertReloadOutcome, CertReloadReport, CertReloadSlotReport, CertStatusInfo};
pub use dashboard::{
    hash_admin_password, DashboardConfig, LoginPolicy, DEFAULT_ADMIN_CONNECTIONS,
    MAX_ADMIN_CONNECTIONS,
};
pub use domain::{
    acme_txt_record_name, check_acme_challenge, check_ownership, cname_target,
    normalize_host_header, normalize_hostname, reverify_delay_secs, txt_record_name,
    txt_record_value, validate_custom_domain, AcmeChallenge, AcmeChallengeType, AcmeHttpFetcher,
    CertStatus, CustomDomain, DnsError, DnsResolver, DnssecStatus, DomainStatus, OwnershipFailure,
    StaticResolver, SystemDnsResolver, VerificationMethod, DOMAIN_REVOKE_FREEZE_SECS,
    MAX_DOMAINS_PER_TOKEN, PENDING_CLAIM_TTL_SECS, REVERIFY_BATCH, REVERIFY_GRACE_SECS,
    REVERIFY_INTERVAL_SECS, REVERIFY_LEASE_SECS,
};
pub use ha::{restore_snapshot, BrokerHeartbeat, HaConfig, LeaseRefusal, RestoreReport, SlugLease};
pub use mail::{MockSmtpTransport, OutboundMail, MOCK_MAIL_CAPTURE_CAP};
pub use portal::{
    PORTAL_ABUSE_MAX_PER_DAY, PORTAL_ACCOUNT_MAX_SESSIONS, PORTAL_ACCOUNT_MONTHLY_BYTES,
    PORTAL_DOMAIN_VERIFY_MAX_PER_HOUR, PORTAL_EMAIL_MAX_PER_HOUR, PORTAL_EMAIL_RESEND_MAX_PER_HOUR,
    PORTAL_EMAIL_TOKEN_SUBMIT_MAX_PER_HOUR, PORTAL_EMAIL_VERIFY_TTL_SECS, PORTAL_MAX_ACTIVE_TOKENS,
    PORTAL_MAX_SESSIONS_PER_CUSTOMER, PORTAL_PASSWORD_RESET_TTL_SECS, PORTAL_REGISTER_MAX_PER_HOUR,
    PORTAL_ROUTES, PORTAL_TOKEN_MAX_SESSIONS,
};
pub use portal_mfa::{
    generate_portal_mfa_key_file, load_portal_mfa_key, PortalMfaEnroll, PortalMfaError,
    PortalMfaProof, PortalMfaStatus, PORTAL_MFA_ENROLL_MAX_PER_HOUR, PORTAL_MFA_ENROLL_TTL_SECS,
    PORTAL_MFA_LOCK_BASE_SECS, PORTAL_MFA_LOCK_MAX_SECS, PORTAL_MFA_MAX_FAILURES,
    PORTAL_MFA_PENDING_TTL_SECS, PORTAL_MFA_RECOVERY_CODES, PORTAL_MFA_STEP_UP_SECS,
};
pub use portal_webauthn::{
    PortalPasskeyError, PortalPasskeyInfo, PortalWebauthnConfig, PORTAL_PASSKEY_CEREMONY_TTL_SECS,
    PORTAL_PASSKEY_LABEL_MAX_CHARS, PORTAL_PASSKEY_MAX_PER_CUSTOMER,
    PORTAL_PASSKEY_START_MAX_PER_HOUR,
};
pub use quota::{
    presented_hash_prefix, utc_period, AuthGuard, AuthPolicy, ChargeOutcome, Direction,
    QuotaRefusal, QuotaRegistry, TokenQuotaSnapshot, TokenRuntime, MAX_AUTH_GUARD_ENTRIES,
};
pub use rbac::{can_manage_user, can_modify_token, required_role, Actor, Role, ROUTE_POLICY};
use session::{run_session, InboundEvent, Outbound, SessionHandle, StreamConn, OUTBOUND_QUEUE};
pub use sso::{enroll_totp, pkce_challenge, totp_code, OidcConfig, SsoError, TotpConfig};
pub use store::{
    normalize_portal_email, redact_audit_detail, validate_token_record, AuditEntry, DashboardUser,
    ImportReport, NewToken, PortalCustomer, PortalEmailTokenKind, QuotaUpdate, ReverifyReport,
    TokenStore, Usage, DEFAULT_AUDIT_RETENTION_DAYS, MAX_AUDIT_RETENTION_DAYS, SCHEMA_VERSION,
};
pub use tunnello_obs::{DoctorReport, HealthBody, MetricsSnapshot};
use tunnello_proto::{
    generate_slug, generate_token, is_reserved_slug, is_valid_slug, parse_token, verify_token_hash,
    Frame, Hello, HelloAck, Opcode, ProtoError, HEADER_LEN, MAX_FRAME_PAYLOAD, PROTOCOL_VERSION,
};
pub use tunnello_proto::{hash_token, Limits, Token, TunnelKind, MAX_STREAMS, MAX_TUNNELS};
pub use udp::{
    UdpLimits, MAX_UDP_RATE_SESSION_BYTES, MAX_UDP_RATE_SESSION_PACKETS, MAX_UDP_RATE_SOURCE_BYTES,
    MAX_UDP_RATE_SOURCE_PACKETS, MAX_UDP_REPLY_ALLOWANCE_BYTES, MAX_UDP_REPLY_FACTOR,
};

use tunnello_obs::doctor::{
    DoctorInputs, DoctorThresholds, HandshakePoolStatus, QuotaUsage, StoreStatus,
};
use tunnello_obs::{
    quota_counts, run_doctor, AuthFailureReason, CheckId, Component, Health, HealthCheckStatus,
    Metrics, Protocol, SessionResult, StreamResult,
};

#[derive(Debug, thiserror::Error)]
pub enum BrokerError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid broker configuration: {0}")]
    Config(String),
    #[error("tls configuration error: {0}")]
    Tls(String),
    #[error("token store error: {0}")]
    Store(String),
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("session closed")]
    SessionClosed,
    #[error("tunnel kind {0:?} not granted for this session")]
    TunnelNotGranted(TunnelKind),
    #[error("too many concurrent streams for this session")]
    TooManyStreams,
    #[error("client rejected stream open: {0}")]
    OpenRejected(String),
    #[error("timed out waiting for OpenAck")]
    OpenTimeout,
    #[error("slug unavailable: {0}")]
    SlugUnavailable(String),
}

/// TLS material for the WebSocket listener. Paths to PEM files; the key file
/// should be mode 600 (operator responsibility, checked nowhere here beyond
/// readability — see report caveats).
#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub cert_pem: PathBuf,
    pub key_pem: PathBuf,
}

/// Operator-supplied certificate for one custom domain, served only
/// while that domain is verified (and not routing-frozen) for a
/// token that is still active with HTTP scope. Renewal is a file
/// replacement: the broker hot-reloads changed cert/key files without
/// a restart (validated first; a bad candidate keeps the previous
/// certificate serving — see `cert_watch`).
#[derive(Debug, Clone)]
pub struct CustomDomainTlsConfig {
    pub domain: String,
    pub tls: TlsConfig,
}

/// Public HTTPS (visitor) TLS termination with SNI certificate
/// selection (lab.12). `default_cert` must cover the base domain and
/// `*.<base-domain>` (the wildcard ACME pair); it is presented only
/// for the apex and single-label slug names under the base domain.
/// A custom domain gets its own certificate from `custom_certs`, and
/// only while verified and routable — an unknown, missing,
/// unverified, revoked or frozen SNI aborts the handshake instead of
/// falling back to another tenant's (or the wildcard) certificate.
#[derive(Debug, Clone)]
pub struct PublicTlsConfig {
    pub default_cert: TlsConfig,
    pub custom_certs: Vec<CustomDomainTlsConfig>,
}

/// Hard cap on operator-configured custom-domain certificates, so a
/// config mistake cannot make startup load unbounded key material.
pub const MAX_CUSTOM_DOMAIN_CERTS: usize = 256;

/// Hard cap on broker-wide concurrent sessions (lab.21):
/// `serve --max-sessions` (default 1024) is validated against
/// this in [`validate_config`], so neither the CLI nor a library
/// caller can configure an effectively unbounded session table.
/// 0 is never unlimited.
pub const MAX_BROKER_SESSIONS: usize = 65_536;

/// Default concurrent WebSocket handshakes admitted on the tunnel
/// listener (lab.23 lane B). A handshake permit is held from accept
/// through TLS, the WS upgrade and the Hello frame, then released
/// once the session is established, so unauthenticated or stalled
/// peers can occupy at most this many connection tasks/FDs and at
/// most this many of the `max_sessions` permits — a handshake flood
/// cannot starve established sessions or lock out every new login
/// behind slowloris peers. 256 is generous for a reconnect storm
/// (a legitimate handshake is a few RTTs; excess clients get a
/// uniform 503 and retry with backoff) while bounding the worst
/// case far below the session cap. CLI:
/// `serve --ws-max-handshakes <n>`.
pub const DEFAULT_MAX_CONCURRENT_HANDSHAKES: usize = 256;
/// Hard cap on [`BrokerConfig::max_concurrent_handshakes`], however
/// configured — aligned with the admin/public listener permit pools
/// so no single surface can be configured effectively unbounded.
/// 0 is never unlimited.
pub const MAX_CONCURRENT_HANDSHAKES: usize = 4096;

/// Default concurrent blocking-store tasks admitted by the gate
/// (lab.24 lane A, operator-configurable since lab.25). The gate
/// bounds every synchronous store task run off async workers:
/// post-Hello admission, session cleanup, auth-reload and quota
/// background refresh, and the session-open audit write. The store
/// serialises on one connection mutex, so 32 already far exceed
/// the serialisation point — more would only queue blocking
/// threads. CLI: `serve --ws-max-admissions <n>`.
pub const DEFAULT_MAX_CONCURRENT_ADMISSIONS: usize = 32;
/// Hard cap on [`BrokerConfig::max_concurrent_admissions`],
/// however configured (lab.25): no operator value can turn the
/// blocking-store gate effectively unbounded, and 0 is never
/// unlimited. Excess work queues asynchronously (admission and
/// cleanup, bounded by the handshake/session pools) or defers
/// with a counter (auth reload, quota scrape) — never as
/// unbounded blocking tasks.
pub const MAX_CONCURRENT_ADMISSIONS: usize = 128;

/// Default concurrent public visitor connections admitted by the
/// shared HTTP/HTTPS/TCP relay pool (lab.27 lane B; previously a
/// hardcoded 4096 semaphore). One permit per accepted public
/// connection, held until its relay ends, so visitor floods can
/// occupy at most this many connection tasks/FDs. CLI:
/// `serve --public-max-connections <n>`.
pub const DEFAULT_MAX_PUBLIC_CONNECTIONS: usize = 4096;
/// Hard cap on [`BrokerConfig::max_public_connections`], however
/// configured. 0 is never unlimited.
pub const MAX_PUBLIC_CONNECTIONS: usize = 16_384;
/// Default concurrent public connections one source IP may hold
/// (lab.27 lane B). The per-IP rate limit bounds *new* connections
/// per minute, but without a concurrency cap one source could
/// accumulate idle relays until it held the whole pool; 256 is
/// generous for shared-NAT visitors (a browser holds a handful
/// per host) while one source can hold at most 1/16 of the
/// default pool. CLI: `serve --public-max-per-ip <n>`.
pub const DEFAULT_PUBLIC_MAX_CONCURRENT_PER_IP: usize = 256;
/// Hard cap on [`BrokerConfig::public_max_concurrent_per_ip`],
/// however configured. 0 is never unlimited; the shared pool
/// still bounds the total when this is set above it.
pub const MAX_PUBLIC_MAX_CONCURRENT_PER_IP: usize = 4096;
/// Default public relay idle deadline (lab.27 lane B): a relay
/// with no bytes in either direction for this long is closed and
/// its pool/per-IP permits released, so a visitor that sends a
/// valid head then goes silent (or a blocked write/credit wait)
/// cannot hold a permit forever. Activity in either direction
/// resets the deadline, so SSE/WebSocket/TCP streams that keep
/// moving bytes are unaffected; a stream silent for the full
/// window is closed fail-closed. CLI:
/// `serve --public-idle-timeout-secs <n>`.
pub const DEFAULT_PUBLIC_IDLE_TIMEOUT: Duration = Duration::from_secs(900);
/// Shortest accepted [`BrokerConfig::public_idle_timeout`].
pub const MIN_PUBLIC_IDLE_TIMEOUT: Duration = Duration::from_millis(10);
/// Longest accepted [`BrokerConfig::public_idle_timeout`]: there
/// is no disable/unlimited value.
pub const MAX_PUBLIC_IDLE_TIMEOUT: Duration = Duration::from_secs(86_400);

/// One operator-issued token as stored by the broker: hash only, never the
/// raw token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRecord {
    pub id: String,
    pub token_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    #[serde(default)]
    pub scopes: Vec<TunnelKind>,
    /// Missing limits in an old store file default narrow, never unlimited
    /// (SEC-19 fail-closed).
    #[serde(default = "narrow_limits")]
    pub limits: Limits,
    /// Unix seconds after which this token must be refused (SEC-03).
    /// `None` = no expiry configured (legacy records and tokens created
    /// without `--ttl`); an expired token is refused at upgrade with the
    /// same uniform 401 as a wrong token, and a live session is closed
    /// when its token expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// Owning tenant label (dashboard grouping / quota isolation unit).
    /// `None` for legacy records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Concurrent-session cap for this token, aggregate across sessions.
    /// `None` = no per-token cap (broker-wide cap still applies);
    /// `Some(0)` is invalid, never unlimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<u32>,
    /// Unix seconds when the token was revoked (soft delete in the
    /// store). A revoked token never authenticates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
    /// Unix seconds when the token was created, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
    /// Owning hosted account (Wave 5), when issued under one.
    /// Legacy/operator tokens have none and keep Wave 3 semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    /// Denormalised from the account row at load: a suspended
    /// account's tokens never authenticate (uniform 401).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub account_suspended: bool,
    /// Account-aggregate caps denormalised at load (see quota).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_monthly_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_max_sessions: Option<u32>,
}

impl Default for TokenRecord {
    fn default() -> Self {
        Self {
            id: String::new(),
            token_hash: String::new(),
            slug: None,
            scopes: Vec::new(),
            limits: narrow_limits(),
            expires_at: None,
            tenant: None,
            max_sessions: None,
            revoked_at: None,
            created_at: None,
            account_id: None,
            account_suspended: false,
            account_monthly_bytes: None,
            account_max_sessions: None,
        }
    }
}

impl TokenRecord {
    /// True when `expires_at` is set and `now_unix` has reached it.
    /// Fail-closed: a non-positive `expires_at` is already expired.
    pub fn is_expired_at(&self, now_unix: i64) -> bool {
        matches!(self.expires_at, Some(exp) if now_unix >= exp)
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    /// `"active"` / `"expired"` / `"revoked"` for `token list` and logs.
    pub fn status_at(&self, now_unix: i64) -> &'static str {
        if self.is_revoked() {
            "revoked"
        } else if self.account_suspended {
            "suspended"
        } else if self.is_expired_at(now_unix) {
            "expired"
        } else {
            "active"
        }
    }
}

/// Current Unix time in seconds (0 if the system clock is before the epoch,
/// which makes every expiry check fail closed for dated tokens).
pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Default slug freeze after release: 30 days (SEC-10).
pub const DEFAULT_SLUG_FREEZE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// Upper bound accepted for a configured slug freeze / token TTL.
pub const MAX_SLUG_FREEZE: Duration = Duration::from_secs(3650 * 24 * 60 * 60);

fn narrow_limits() -> Limits {
    Limits {
        max_streams: 128,
        max_tunnels: 2,
        bandwidth_bps: None,
        monthly_bytes: None,
        initial_window: tunnello_proto::INITIAL_WINDOW,
    }
}

#[derive(Clone)]
pub struct BrokerConfig {
    pub ws_bind: SocketAddr,
    pub http_bind: SocketAddr,
    /// Interface the per-session public TCP listeners bind to.
    pub tcp_bind_ip: IpAddr,
    /// Interface the per-session public UDP socket binds to. The
    /// socket is bound only after the client registers its fixed
    /// local UDP target (lab.18); before that no UDP port exists
    /// for the session.
    pub udp_bind_ip: IpAddr,
    /// Idle lifetime of one UDP source mapping, measured from the
    /// last inbound datagram. Must be within 1ms..=300s: zero would
    /// expire every mapping instantly and an unbounded value would
    /// keep a spoofed-source mapping alive, so both refuse startup
    /// (fail-closed).
    pub udp_idle_timeout: Duration,
    /// Operator UDP rate-limit + reply-budget caps (lab.19).
    /// Defaults are the lab.18 constants; validation refuses
    /// startup on zero, over-ceiling or incoherent values
    /// (fail-closed, no unlimited value). CLI: `--udp-rate-*` /
    /// `--udp-reply-*` on `serve`.
    pub udp_limits: UdpLimits,
    pub base_domain: String,
    pub tls: Option<TlsConfig>,
    /// Expected DNS names for the tunnel-WS certificate (lab.17
    /// lane B): the concrete host(s) clients dial. When non-empty,
    /// a hot-reload candidate whose leaf SANs do not cover every
    /// name (exact, or a single-label wildcard covering it) is
    /// rejected fail-closed and the previous certificate keeps
    /// serving; startup only warns, like the other slots. Empty
    /// (default) keeps the previous behaviour: no SAN expectation
    /// for this slot. Setting names without `tls` refuses startup
    /// rather than silently doing nothing. CLI:
    /// `--tls-expected-name` (repeatable).
    pub ws_tls_expected_names: Vec<String>,
    /// Public HTTPS visitor listener (lab.12 SNI termination).
    /// `https_bind` and `https_tls` must be set together; with
    /// neither set there is no HTTPS listener and custom domains
    /// stay plain-HTTP only, exactly as before.
    pub https_bind: Option<SocketAddr>,
    pub https_tls: Option<PublicTlsConfig>,
    /// How often the broker checks TLS cert/key files for changes
    /// and hot-reloads a validated renewal (lab.13). Applies to every
    /// TLS listener (tunnel WS, public HTTPS default + custom, admin).
    /// `Duration::ZERO` disables the poll watcher; expiry
    /// doctor/metrics still work and an explicit reload (SIGHUP in
    /// the CLI, [`BrokerHandle::reload_certs_now`]) still applies a
    /// validated renewal immediately, without a restart.
    pub cert_reload_interval: Duration,
    pub tokens: Vec<TokenRecord>,
    /// Operator ceiling for every session: the effective limit is
    /// the narrower of this and the token's own limits, so raising
    /// a token alone never widens a session past the broker.
    /// Defaults to [`Limits::default`] (`max_tunnels` 2); the CLI
    /// raises the tunnel ceiling with
    /// `serve --max-tunnels-per-session <n>` inside the hard cap
    /// [`MAX_TUNNELS`]. Validated fail-closed at startup by
    /// [`Limits::validate`] (0 and over-cap refuse, never
    /// unlimited).
    pub limits: Limits,
    pub max_sessions: usize,
    /// Concurrent WS handshakes admitted on the tunnel listener
    /// (lab.23 lane B): one permit per accepted connection, held
    /// from accept until the Hello is acked, excess connections
    /// refused 503 at accept time before any TLS/auth work
    /// (fail-closed). Must be within
    /// `1..=MAX_CONCURRENT_HANDSHAKES`; 0 is never unlimited.
    /// CLI: `serve --ws-max-handshakes <n>`.
    pub max_concurrent_handshakes: usize,
    /// Concurrent blocking-store tasks admitted by the gate
    /// (lab.25): post-Hello admission, session cleanup, auth
    /// reload-on-miss and quota background refresh, and the
    /// session-open audit write all run synchronous store work
    /// off async workers under this bound, so a hung store cannot
    /// accumulate unbounded blocking threads or hold a
    /// handshake/session permit or a scrape hostage. Must be
    /// within `1..=MAX_CONCURRENT_ADMISSIONS`; 0 is never
    /// unlimited. CLI: `serve --ws-max-admissions <n>`.
    pub max_concurrent_admissions: usize,
    /// Concurrent public visitor connections admitted by the
    /// shared HTTP/HTTPS/TCP relay pool (lab.27 lane B): one
    /// permit per accepted connection, excess refused at accept
    /// time before head parsing/TLS (fail-closed). Must be within
    /// `1..=MAX_PUBLIC_CONNECTIONS`; 0 is never unlimited.
    /// CLI: `serve --public-max-connections <n>`.
    pub max_public_connections: usize,
    /// Concurrent public connections one source IP may hold
    /// across HTTP/HTTPS/TCP (lab.27 lane B), on top of the
    /// per-IP new-connection rate limit: excess connections from
    /// a saturated source are refused at accept time while other
    /// sources keep their allowance. Must be within
    /// `1..=MAX_PUBLIC_MAX_CONCURRENT_PER_IP`; 0 is never
    /// unlimited. CLI: `serve --public-max-per-ip <n>`.
    pub public_max_concurrent_per_ip: usize,
    /// Public relay idle deadline (lab.27 lane B): no bytes in
    /// either direction for this long closes the relay and
    /// releases its permits; a write/credit wait that outlives
    /// the deadline closes it too. Must be within
    /// `MIN_PUBLIC_IDLE_TIMEOUT..=MAX_PUBLIC_IDLE_TIMEOUT`;
    /// zero never disables it. CLI:
    /// `serve --public-idle-timeout-secs <n>`.
    pub public_idle_timeout: Duration,
    /// Explicit dev escape hatch: allow plain WS on a non-loopback bind.
    /// Never set this in production; a warning is logged when it takes effect.
    pub allow_plain_dev: bool,
    pub ping_interval: Duration,
    pub pong_deadline: Duration,
    /// One overall deadline, measured from accept, for the whole
    /// handshake: TLS (when configured) + WS upgrade + Hello frame
    /// must all complete within it (lab.23 lane B; previously each
    /// phase got its own full timeout, so a trickling peer could
    /// hold a handshake permit for up to 3x this value). A peer
    /// that stalls in any phase is dropped at the deadline and its
    /// handshake permit is released.
    pub handshake_timeout: Duration,
    /// How long a released slug stays frozen before a *different* token may
    /// claim it (SEC-10). The same token may always reclaim its slug
    /// immediately (reconnect). `Duration::ZERO` disables the freeze and
    /// must be an explicit operator choice.
    pub slug_freeze: Duration,
    /// Optional file persisting frozen slugs across broker restarts
    /// (JSON, mode 600, hashes only). The CLI sets this next to the token
    /// store; `None` keeps the freeze in memory only.
    pub slug_freeze_file: Option<PathBuf>,
    /// SQLite token/quota/audit store. When set, usage meters and audit
    /// entries persist there and slug freezes load/persist through it
    /// (in addition to `slug_freeze_file` when both are configured).
    /// Tokens themselves still arrive via `tokens` / `replace_tokens`;
    /// the CLI polls the store and reloads, so CLI revoke/rotate closes
    /// live sessions within one poll interval. An authentication miss
    /// also reloads from the store when it changed since the last
    /// reload (throttled, single-flight), so a token just created or
    /// rotated by the CLI authenticates immediately instead of
    /// failing 401 until the next poll.
    pub store: Option<TokenStore>,
    /// Legacy JSON token store file (`serve --store`). Same
    /// reload-on-auth-miss as `store`, for the JSON backend: the CLI
    /// sets this to the `--store` path. `None` with no `store` means
    /// the token set only changes via `replace_tokens`.
    pub token_store_file: Option<PathBuf>,
    /// Brute-force policy for upgrade authentication.
    pub auth_policy: AuthPolicy,
    /// Embedded admin dashboard + `/metrics` `/healthz` `/readyz`
    /// listener. `None` = no admin surface at all.
    pub dashboard: Option<DashboardConfig>,
    /// Audit-log retention in days (default
    /// [`DEFAULT_AUDIT_RETENTION_DAYS`] = 90). When a store is
    /// configured, audit rows older than this are pruned at broker
    /// startup and daily while running. Must be within
    /// `1..=MAX_AUDIT_RETENTION_DAYS`; there is no keep-forever value.
    pub audit_retention_days: i64,
    /// DNS resolver for custom-domain ownership / mock ACME DNS-01
    /// checks. `None` builds a [`SystemDnsResolver`] from
    /// `/etc/resolv.conf` on first use; tests inject
    /// [`StaticResolver`] so no real customer domain is ever queried.
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
    /// HTTP-01 fetcher for the mock ACME issuer. `None` (the
    /// default) makes mock HTTP-01 completion fail honestly — this
    /// build never fetches a real customer domain for ACME.
    pub acme_http_fetcher: Option<Arc<dyn AcmeHttpFetcher>>,
    /// Automatic custom-domain re-verification (lab.5): a background
    /// sweep re-checks verified domains on their schedule, starts
    /// grace on proof loss, freezes routing after grace (bogus
    /// immediately). On by default when a store is configured;
    /// disabling it is an explicit operator choice that re-opens
    /// the transferred-domain-keeps-routing hole.
    pub domain_reverify_enabled: bool,
    /// How often the sweep looks for due domains. The per-domain
    /// schedule (interval/backoff/jitter) lives in the store; this
    /// is only the wake-up granularity.
    pub domain_reverify_tick: Duration,
    /// Hosted anti-abuse rate limits (Wave 5). Defaults are
    /// generous for shared-NAT clients; every limiter map is
    /// hard-capped regardless of configuration.
    pub abuse_policy: AbusePolicy,
    /// Operator-private extra slug blocklist entries (brand names
    /// the operator must not publish in this MIT core). Loaded by
    /// the CLI from `--blocked-slug-file`; checked at token
    /// creation and again at slug claim.
    pub extra_blocked_slugs: Vec<String>,
    /// Operator allowlist of exact ordinary slugs the generic
    /// impersonation heuristic would otherwise refuse (appeal path
    /// for a legitimate shop name). Loaded by the CLI from
    /// `--allowed-slug-file`; exact-match only, never overrides a
    /// reserved name or an extra-blocked entry.
    pub allowed_slugs: Vec<String>,
    /// Wave 6 HA: stable identity of this broker process in the
    /// shared store's lease/heartbeat tables. `None` generates
    /// `broker-<random>-<pid>` at startup. Operators running a pair
    /// should set distinct ids (e.g. `broker-a` / `broker-b`) so
    /// `ha status` is readable; uniqueness is what matters — two
    /// live brokers sharing one id would fence each other.
    pub broker_id: Option<String>,
    /// Wave 6 HA lease/heartbeat timing (see `ha.rs`). Only takes
    /// effect when `store` is set; without a store the broker is
    /// single-process exactly as before.
    pub ha: HaConfig,
}

impl std::fmt::Debug for BrokerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerConfig")
            .field("ws_bind", &self.ws_bind)
            .field("http_bind", &self.http_bind)
            .field("base_domain", &self.base_domain)
            .field("https_bind", &self.https_bind)
            // Count only: expected names are operator hostnames and
            // stay out of debug/log surfaces like every other name.
            .field("ws_tls_expected_names", &self.ws_tls_expected_names.len())
            .field(
                "https_custom_certs",
                &self.https_tls.as_ref().map(|t| t.custom_certs.len()),
            )
            .field("tokens", &self.tokens.len())
            .field("max_sessions", &self.max_sessions)
            .field("max_concurrent_handshakes", &self.max_concurrent_handshakes)
            .field("max_concurrent_admissions", &self.max_concurrent_admissions)
            .field("max_public_connections", &self.max_public_connections)
            .field(
                "public_max_concurrent_per_ip",
                &self.public_max_concurrent_per_ip,
            )
            .field("public_idle_timeout", &self.public_idle_timeout)
            .field("store", &self.store.is_some())
            .field("dashboard", &self.dashboard.is_some())
            .field("dns_resolver", &self.dns_resolver.is_some())
            .field("acme_http_fetcher", &self.acme_http_fetcher.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            ws_bind: "127.0.0.1:0".parse().unwrap(),
            http_bind: "127.0.0.1:0".parse().unwrap(),
            tcp_bind_ip: "127.0.0.1".parse().unwrap(),
            udp_bind_ip: "127.0.0.1".parse().unwrap(),
            udp_idle_timeout: Duration::from_secs(tunnello_proto::UDP_IDLE_TIMEOUT_SECS),
            udp_limits: UdpLimits::default(),
            base_domain: "localhost".to_string(),
            tls: None,
            ws_tls_expected_names: Vec::new(),
            https_bind: None,
            https_tls: None,
            cert_reload_interval: Duration::from_secs(30),
            tokens: Vec::new(),
            limits: Limits::default(),
            max_sessions: 1024,
            max_concurrent_handshakes: DEFAULT_MAX_CONCURRENT_HANDSHAKES,
            max_concurrent_admissions: DEFAULT_MAX_CONCURRENT_ADMISSIONS,
            max_public_connections: DEFAULT_MAX_PUBLIC_CONNECTIONS,
            public_max_concurrent_per_ip: DEFAULT_PUBLIC_MAX_CONCURRENT_PER_IP,
            public_idle_timeout: DEFAULT_PUBLIC_IDLE_TIMEOUT,
            allow_plain_dev: false,
            ping_interval: Duration::from_secs(20),
            pong_deadline: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
            slug_freeze: DEFAULT_SLUG_FREEZE,
            slug_freeze_file: None,
            store: None,
            token_store_file: None,
            auth_policy: AuthPolicy::default(),
            dashboard: None,
            audit_retention_days: DEFAULT_AUDIT_RETENTION_DAYS,
            dns_resolver: None,
            acme_http_fetcher: None,
            domain_reverify_enabled: true,
            domain_reverify_tick: Duration::from_secs(60),
            abuse_policy: AbusePolicy::default(),
            extra_blocked_slugs: Vec::new(),
            allowed_slugs: Vec::new(),
            broker_id: None,
            ha: HaConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct BrokerStats {
    pub sessions: usize,
    pub streams: usize,
    /// Data payload bytes received from tunnel clients.
    pub bytes_in: u64,
    /// Data payload bytes sent to tunnel clients.
    pub bytes_out: u64,
    /// Data payload bytes charged to bandwidth token buckets of live
    /// sessions (both directions; only capped sessions have a bucket).
    pub bandwidth_charged_bytes: u64,
}

pub(crate) struct StatsInner {
    pub(crate) bytes_in: AtomicU64,
    pub(crate) bytes_out: AtomicU64,
    pub(crate) metrics: Arc<Metrics>,
}

impl StatsInner {
    /// Payload received from a tunnel client (aggregate metrics only:
    /// direction + protocol, never slug/token identity).
    pub(crate) fn record_bytes_in(&self, kind: TunnelKind, n: u64) {
        self.bytes_in.fetch_add(n, Ordering::Relaxed);
        self.metrics
            .add_bytes(tunnello_obs::Direction::In, protocol_of(kind), n);
    }

    /// Payload sent to a tunnel client.
    pub(crate) fn record_bytes_out(&self, kind: TunnelKind, n: u64) {
        self.bytes_out.fetch_add(n, Ordering::Relaxed);
        self.metrics
            .add_bytes(tunnello_obs::Direction::Out, protocol_of(kind), n);
    }
}

pub(crate) fn protocol_of(kind: TunnelKind) -> Protocol {
    match kind {
        TunnelKind::Http => Protocol::Http,
        TunnelKind::Tcp => Protocol::Tcp,
        TunnelKind::Udp => Protocol::Udp,
    }
}

/// One live tunnel session, as shown on the dashboard Tunnel screen.
/// No session id or token hash: slug + token id are enough to operate.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub slug: String,
    pub token_id: String,
    pub kinds: Vec<TunnelKind>,
    pub tcp_port: Option<u16>,
    /// Public UDP port, present only after the client registered
    /// its UDP target.
    pub udp_port: Option<u16>,
    pub streams: usize,
    pub expires_at: Option<i64>,
}

/// Validate an operator-chosen fixed slug: a single lowercase DNS label,
/// never a reserved name. Random slugs use the stricter 16-char Crockford
/// form from `tunnello-proto`; fixed slugs are operator vanity names, so a
/// label rule applies, but reserved names are still refused (SEC-09).
pub fn validate_fixed_slug(slug: &str) -> Result<(), BrokerError> {
    validate_fixed_slug_with(slug, &[])
}

/// As [`validate_fixed_slug`], plus the operator's private extra
/// blocklist and the generic impersonation rules in
/// [`abuse::is_blocked_slug`] (hyphenated/leet variants of
/// credential, money and authority words). The error never says
/// which list matched.
pub fn validate_fixed_slug_with(slug: &str, extra_blocked: &[String]) -> Result<(), BrokerError> {
    validate_fixed_slug_policy(slug, extra_blocked, &[])
}

/// As [`validate_fixed_slug_with`], plus the operator allowlist of
/// exact ordinary slugs (see [`abuse::is_blocked_slug_with_allowlist`]).
pub fn validate_fixed_slug_policy(
    slug: &str,
    extra_blocked: &[String],
    allowed: &[String],
) -> Result<(), BrokerError> {
    if is_blocked_slug_with_allowlist(slug, extra_blocked, allowed) {
        return Err(BrokerError::SlugUnavailable(format!(
            "slug {slug:?} is reserved"
        )));
    }
    let ok = (3..=63).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.starts_with('-')
        && !slug.ends_with('-');
    if !ok {
        return Err(BrokerError::SlugUnavailable(format!(
            "slug {slug:?} is not a valid lowercase DNS label"
        )));
    }
    Ok(())
}

/// A released slug in its freeze period (SEC-10): only the token that last
/// held it (identified by token hash, never the raw token) may reclaim it
/// before `frozen_until_unix`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenSlug {
    pub slug: String,
    pub token_hash: String,
    pub frozen_until_unix: i64,
}

struct SlugOwner {
    /// Session-owner id of the live session holding the slug.
    session_owner: u64,
    /// Hash of the token that owns the slug (freeze identity).
    token_hash: String,
}

/// Atomic slug registry: one owner per slug at a time, plus a freeze table
/// for released slugs. Random allocation retries on collision (including
/// collision with a frozen slug) with a bounded number of attempts. All
/// operations take the registry lock at the call site, so claim/release is
/// atomic with respect to other sessions.
pub struct SlugRegistry {
    owners: HashMap<String, SlugOwner>,
    frozen: HashMap<String, FrozenSlug>,
    /// Lab.31 lane F: set by the shutdown sweep under the
    /// same registry lock that freezes live claims, so a
    /// blocking admission queued behind a hung store can
    /// never land a claim after the sweep.
    claims_closed: bool,
    freeze: Duration,
    extra_blocked: Vec<String>,
    allowed_slugs: Vec<String>,
}

impl Default for SlugRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SlugRegistry {
    pub fn new() -> Self {
        Self::with_freeze(DEFAULT_SLUG_FREEZE)
    }

    pub fn set_extra_blocked(&mut self, extra: Vec<String>) {
        self.extra_blocked = extra;
    }

    pub fn set_allowed_slugs(&mut self, allowed: Vec<String>) {
        self.allowed_slugs = allowed;
    }

    pub fn with_freeze(freeze: Duration) -> Self {
        Self {
            owners: HashMap::new(),
            frozen: HashMap::new(),
            claims_closed: false,
            freeze,
            extra_blocked: Vec::new(),
            allowed_slugs: Vec::new(),
        }
    }

    pub fn freeze(&self) -> Duration {
        self.freeze
    }

    /// Number of slugs with a live owner.
    pub fn len(&self) -> usize {
        self.owners.len()
    }

    pub fn is_empty(&self) -> bool {
        self.owners.is_empty()
    }

    pub fn contains(&self, slug: &str) -> bool {
        self.owners.contains_key(slug)
    }

    fn prune_frozen(&mut self, now_unix: i64) {
        self.frozen.retain(|_, f| f.frozen_until_unix > now_unix);
    }

    /// If `slug` is frozen against `token_hash` at `now_unix`, the unix
    /// time the freeze ends. The token that last held the slug is never
    /// frozen against itself.
    pub fn frozen_until_for(&self, slug: &str, token_hash: &str, now_unix: i64) -> Option<i64> {
        self.frozen.get(slug).and_then(|f| {
            if f.frozen_until_unix > now_unix && f.token_hash != token_hash {
                Some(f.frozen_until_unix)
            } else {
                None
            }
        })
    }

    /// Snapshot of unexpired freeze entries, for persistence.
    pub fn frozen_entries(&mut self, now_unix: i64) -> Vec<FrozenSlug> {
        self.prune_frozen(now_unix);
        let mut entries: Vec<FrozenSlug> = self.frozen.values().cloned().collect();
        entries.sort_by(|a, b| a.slug.cmp(&b.slug));
        entries
    }

    /// Load persisted freeze entries (expired ones are dropped).
    pub fn load_frozen(&mut self, entries: Vec<FrozenSlug>, now_unix: i64) {
        for entry in entries {
            if entry.frozen_until_unix > now_unix {
                self.frozen.insert(entry.slug.clone(), entry);
            }
        }
    }

    pub fn claim_fixed(
        &mut self,
        slug: &str,
        session_owner: u64,
        token_hash: &str,
    ) -> Result<(), BrokerError> {
        self.claim_fixed_at(slug, session_owner, token_hash, now_unix_secs())
    }

    pub fn claim_fixed_at(
        &mut self,
        slug: &str,
        session_owner: u64,
        token_hash: &str,
        now_unix: i64,
    ) -> Result<(), BrokerError> {
        if self.claims_closed {
            return Err(BrokerError::SlugUnavailable(
                "broker is shutting down".to_string(),
            ));
        }
        validate_fixed_slug_policy(slug, &self.extra_blocked, &self.allowed_slugs)?;
        self.prune_frozen(now_unix);
        if self.owners.contains_key(slug) {
            return Err(BrokerError::SlugUnavailable(format!(
                "slug {slug:?} is already in use"
            )));
        }
        if let Some(until) = self.frozen_until_for(slug, token_hash, now_unix) {
            return Err(BrokerError::SlugUnavailable(format!(
                "slug {slug:?} is frozen until unix {until} after release (SEC-10)"
            )));
        }
        self.frozen.remove(slug);
        self.owners.insert(
            slug.to_string(),
            SlugOwner {
                session_owner,
                token_hash: token_hash.to_string(),
            },
        );
        Ok(())
    }

    /// Claim a random slug, drawing candidates from `gen` and retrying on
    /// collision / frozen / invalid / reserved candidates. Bounded at 32
    /// attempts.
    pub fn claim_random_with(
        &mut self,
        session_owner: u64,
        token_hash: &str,
        gen: impl FnMut() -> String,
    ) -> Result<String, BrokerError> {
        self.claim_random_with_at(session_owner, token_hash, now_unix_secs(), gen)
    }

    pub fn claim_random_with_at(
        &mut self,
        session_owner: u64,
        token_hash: &str,
        now_unix: i64,
        mut gen: impl FnMut() -> String,
    ) -> Result<String, BrokerError> {
        if self.claims_closed {
            return Err(BrokerError::SlugUnavailable(
                "broker is shutting down".to_string(),
            ));
        }
        self.prune_frozen(now_unix);
        for _ in 0..32 {
            let candidate = gen();
            if !is_valid_slug(&candidate) || is_reserved_slug(&candidate) {
                continue;
            }
            if self.owners.contains_key(&candidate) {
                continue;
            }
            if self
                .frozen_until_for(&candidate, token_hash, now_unix)
                .is_some()
            {
                continue;
            }
            self.frozen.remove(&candidate);
            self.owners.insert(
                candidate.clone(),
                SlugOwner {
                    session_owner,
                    token_hash: token_hash.to_string(),
                },
            );
            return Ok(candidate);
        }
        Err(BrokerError::SlugUnavailable(
            "could not allocate a unique slug after 32 attempts".to_string(),
        ))
    }

    pub fn claim_random(
        &mut self,
        session_owner: u64,
        token_hash: &str,
    ) -> Result<String, BrokerError> {
        self.claim_random_with(session_owner, token_hash, generate_slug)
    }

    /// Release a slug held by `session_owner`: it enters the freeze table
    /// (unless the freeze is disabled) so a different token cannot claim it
    /// until the freeze expires. Release by a non-owner does nothing.
    /// Remove a claim without entering the freeze table. Used to roll
    /// back a local claim when the shared-store lease (Wave 6 HA)
    /// refuses it: the slug was never served by this broker, so
    /// freezing it would punish the legitimate holder.
    pub fn release_no_freeze(&mut self, slug: &str, session_owner: u64) {
        let is_owner = self
            .owners
            .get(slug)
            .map(|o| o.session_owner == session_owner)
            .unwrap_or(false);
        if is_owner {
            self.owners.remove(slug);
        }
    }

    pub fn release(&mut self, slug: &str, session_owner: u64) {
        self.release_at(slug, session_owner, now_unix_secs());
    }

    /// Release every live claim into the freeze table (lab.30
    /// lane F shutdown sweep): a connection task cut at the
    /// drain deadline may never run its own cleanup release,
    /// so shutdown itself moves remaining owners to freeze
    /// before the final persist. Returns how many were swept.
    /// A late cleanup release for a swept slug is a no-op
    /// (owner already gone), so this cannot double-freeze.
    /// Lab.34 lane F: may the store lease for a claim landed
    /// before the shutdown sweep still land? Only while the
    /// claim is still the live owner and claims are open.
    /// After the sweep the claim is frozen and claims are
    /// closed, so a blocking admission that was queued behind
    /// a hung store must fail instead of landing a ghost lease
    /// for a client already refused.
    pub fn claim_still_live(&self, slug: &str, session_owner: u64) -> bool {
        !self.claims_closed
            && self
                .owners
                .get(slug)
                .is_some_and(|o| o.session_owner == session_owner)
    }

    pub fn release_all_to_freeze(&mut self) -> usize {
        // Close claims first, atomically with the sweep:
        // an admission still queued on a hung store fails
        // its claim instead of landing a live slug/lease
        // after shutdown returns (lab.31 lane F).
        self.claims_closed = true;
        let owners: Vec<(String, u64)> = self
            .owners
            .iter()
            .map(|(slug, owner)| (slug.clone(), owner.session_owner))
            .collect();
        let swept = owners.len();
        for (slug, session_owner) in owners {
            self.release(&slug, session_owner);
        }
        swept
    }

    pub fn release_at(&mut self, slug: &str, session_owner: u64, now_unix: i64) {
        let is_owner = self
            .owners
            .get(slug)
            .map(|o| o.session_owner == session_owner)
            .unwrap_or(false);
        if !is_owner {
            return;
        }
        if let Some(owner) = self.owners.remove(slug) {
            if !self.freeze.is_zero() {
                let until = now_unix.saturating_add(self.freeze.as_secs() as i64);
                self.frozen.insert(
                    slug.to_string(),
                    FrozenSlug {
                        slug: slug.to_string(),
                        token_hash: owner.token_hash,
                        frozen_until_unix: until,
                    },
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Token store (JSON file, hashes only, mode 600)
// ---------------------------------------------------------------------------

/// Cap on secret/key/password-hash files the CLI reads
/// (lab.17 lane A; see `capped_file` for the full table).
pub use capped_file::MAX_SECRET_FILE_BYTES;

/// Load a token store file, size-capped while reading
/// (lab.17 lane A). A missing file is an error here; callers
/// that create a fresh store use [`load_token_store_or_empty`].
/// Errors are fixed categories: no path, no file content (the
/// JSON error contributes only line/column).
pub fn load_token_store(path: &Path) -> Result<Vec<TokenRecord>, BrokerError> {
    let raw =
        capped_file::read_capped_string(path, capped_file::MAX_TOKEN_STORE_BYTES).map_err(|e| {
            BrokerError::Store(capped_file::capped_error_message(
                "token store",
                capped_file::MAX_TOKEN_STORE_BYTES,
                &e,
            ))
        })?;
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&raw).map_err(|e| {
        BrokerError::Store(format!(
            "invalid token store file (JSON error at line {} column {})",
            e.line(),
            e.column()
        ))
    })
}

/// Change fingerprint for the serve loop's token-store poll:
/// the capped raw file text, or empty when it cannot be read
/// within the cap. An oversized store therefore never replaces
/// the running set — `load_token_store` on the same poll
/// reports the fixed size-limit error and the previous set
/// keeps serving.
pub fn token_store_fingerprint(path: &Path) -> String {
    capped_file::read_capped_string(path, capped_file::MAX_TOKEN_STORE_BYTES).unwrap_or_default()
}

/// Load a blocked/allowed slug list file, size-capped while
/// reading (lab.17 lane A). `kind` is the fixed file-kind label
/// for the clean error (`blocked-slug` / `allowed-slug`).
pub fn load_slug_list_file(path: &Path, kind: &str) -> Result<Vec<String>, BrokerError> {
    let text =
        capped_file::read_capped_string(path, capped_file::MAX_SLUG_LIST_BYTES).map_err(|e| {
            BrokerError::Config(capped_file::capped_error_message(
                kind,
                capped_file::MAX_SLUG_LIST_BYTES,
                &e,
            ))
        })?;
    Ok(parse_blocklist_file(&text))
}

/// Read an operator secret file (admin password hash, OIDC
/// client secret), size-capped while reading (lab.17 lane A).
/// `kind` is the fixed file-kind label for the clean error;
/// the path and content never appear in it.
pub fn read_secret_file(path: &Path, kind: &str) -> Result<String, BrokerError> {
    capped_file::read_capped_string(path, capped_file::MAX_SECRET_FILE_BYTES).map_err(|e| {
        BrokerError::Config(capped_file::capped_error_message(
            kind,
            capped_file::MAX_SECRET_FILE_BYTES,
            &e,
        ))
    })
}

pub fn load_token_store_or_empty(path: &Path) -> Result<Vec<TokenRecord>, BrokerError> {
    if path.exists() {
        load_token_store(path)
    } else {
        Ok(Vec::new())
    }
}

/// Write `contents` to `path` atomically (temp file + rename), mode 600 on
/// Unix. The temp name is unique per call (pid + counter): concurrent saves
/// from several session tasks in one process must never share a temp path,
/// or one save truncates/renames another's temp file and the freeze (or
/// token store) is lost or left as corrupt JSON.
pub(crate) fn atomic_write_600(
    path: &Path,
    contents: &[u8],
    fallback_name: &str,
) -> Result<(), BrokerError> {
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp-{}-{}",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| fallback_name.to_string()),
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let write_tmp = || -> Result<(), BrokerError> {
        let mut file = fs::File::create(&tmp)
            .map_err(|e| BrokerError::Store(format!("cannot create {}: {e}", tmp.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        file.write_all(contents)
            .and_then(|_| file.write_all(b"\n"))
            .map_err(|e| BrokerError::Store(format!("cannot write {}: {e}", tmp.display())))
    };
    if let Err(e) = write_tmp() {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        BrokerError::Store(format!("cannot replace {}: {e}", path.display()))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Persist the store atomically (temp file + rename) with mode 600 on Unix.
/// The file contains hashes, scopes, slugs and limits — never a raw token.
pub fn save_token_store(path: &Path, records: &[TokenRecord]) -> Result<(), BrokerError> {
    let json = serde_json::to_string_pretty(records)
        .map_err(|e| BrokerError::Store(format!("cannot serialise token store: {e}")))?;
    atomic_write_600(path, json.as_bytes(), "tokens")
}

/// Freeze-file path the CLI uses next to a token store:
/// `<store>.slug-freeze.json`.
pub fn slug_freeze_path_for_store(store: &Path) -> PathBuf {
    let mut name = store
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "tokens".to_string());
    name.push_str(".slug-freeze.json");
    store.with_file_name(name)
}

/// Load persisted frozen slugs. A missing file means "no freezes yet"; a
/// corrupt file is an error (fail-closed: never silently drop freezes).
pub fn load_slug_freeze_file(path: &Path) -> Result<Vec<FrozenSlug>, BrokerError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw =
        capped_file::read_capped_string(path, capped_file::MAX_SLUG_FREEZE_BYTES).map_err(|e| {
            BrokerError::Store(capped_file::capped_error_message(
                "slug freeze",
                capped_file::MAX_SLUG_FREEZE_BYTES,
                &e,
            ))
        })?;
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str(&raw).map_err(|e| {
        BrokerError::Store(format!(
            "invalid slug freeze file (JSON error at line {} column {})",
            e.line(),
            e.column()
        ))
    })
}

/// Persist frozen slugs atomically (temp file + rename), mode 600 on Unix.
/// Entries are pruned of expired freezes by the caller / on load.
pub fn save_slug_freeze_file(path: &Path, entries: &[FrozenSlug]) -> Result<(), BrokerError> {
    let json = serde_json::to_string_pretty(entries)
        .map_err(|e| BrokerError::Store(format!("cannot serialise slug freeze file: {e}")))?;
    atomic_write_600(path, json.as_bytes(), "slug-freeze")
}

/// Freeze `slug` for `token_hash` in a freeze-entry list (CLI revoke path):
/// replaces any existing entry for the slug, prunes expired entries.
pub fn upsert_frozen_slug(
    entries: &mut Vec<FrozenSlug>,
    slug: &str,
    token_hash: &str,
    frozen_until_unix: i64,
    now_unix: i64,
) {
    entries.retain(|f| f.slug != slug && f.frozen_until_unix > now_unix);
    if frozen_until_unix > now_unix {
        entries.push(FrozenSlug {
            slug: slug.to_string(),
            token_hash: token_hash.to_string(),
            frozen_until_unix,
        });
    }
}

/// `expires_at` for a token created at `now_unix` with the given TTL.
/// Rejects a zero TTL and absurd TTLs instead of overflowing.
pub fn expires_at_from_ttl(now_unix: i64, ttl: Duration) -> Result<i64, BrokerError> {
    if ttl.is_zero() {
        return Err(BrokerError::Config(
            "token TTL must be > 0 (omit --ttl for a token without expiry)".to_string(),
        ));
    }
    if ttl > MAX_SLUG_FREEZE {
        return Err(BrokerError::Config(format!(
            "token TTL exceeds maximum {} days",
            MAX_SLUG_FREEZE.as_secs() / 86_400
        )));
    }
    now_unix
        .checked_add(ttl.as_secs() as i64)
        .ok_or_else(|| BrokerError::Config("token expiry overflow".to_string()))
}

/// Create a fresh token record plus the raw token. The raw token is shown to
/// the operator exactly once (by the CLI) and never stored.
pub fn create_token_record(
    slug: Option<String>,
    scopes: Vec<TunnelKind>,
) -> Result<(TokenRecord, Token), BrokerError> {
    create_token_record_with_expiry(slug, scopes, None)
}

/// Like [`create_token_record`], with an explicit `expires_at` (unix
/// seconds). An expiry in the past is accepted here and refused at
/// authentication time (fail-closed), so tests and operators see one
/// consistent enforcement point.
pub fn create_token_record_with_expiry(
    slug: Option<String>,
    scopes: Vec<TunnelKind>,
    expires_at: Option<i64>,
) -> Result<(TokenRecord, Token), BrokerError> {
    create_token_record_with_policy(slug, scopes, expires_at, &[], &[])
}

/// Like [`create_token_record_with_expiry`], with the operator slug
/// block/allow lists applied to a fixed slug.
pub fn create_token_record_with_policy(
    slug: Option<String>,
    scopes: Vec<TunnelKind>,
    expires_at: Option<i64>,
    extra_blocked: &[String],
    allowed: &[String],
) -> Result<(TokenRecord, Token), BrokerError> {
    if let Some(slug) = &slug {
        validate_fixed_slug_policy(slug, extra_blocked, allowed)?;
    }
    if scopes.is_empty() {
        return Err(BrokerError::Config(
            "token scope must include at least one of http,tcp".to_string(),
        ));
    }
    let token = generate_token();
    let record = TokenRecord {
        id: format!("tok-{}", generate_slug()),
        token_hash: hash_token(&token),
        slug,
        scopes,
        limits: Limits {
            max_streams: 1024,
            ..narrow_limits()
        },
        expires_at,
        tenant: None,
        max_sessions: Some(8),
        revoked_at: None,
        created_at: Some(now_unix_secs()),
        account_id: None,
        account_suspended: false,
        account_monthly_bytes: None,
        account_max_sessions: None,
    };
    Ok((record, token))
}

// ---------------------------------------------------------------------------
// Broker state / handle
// ---------------------------------------------------------------------------

/// Version marker of the external token store, cheap to read on an
/// authentication miss: SQLite `PRAGMA data_version` (bumps when
/// another connection commits, e.g. a CLI `token create`) or the
/// JSON store file's length + mtime (the CLI rewrites it atomically).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenStoreMarker {
    Db(i64),
    Json {
        len: u64,
        modified: Option<std::time::SystemTime>,
    },
}

/// Minimum interval between failed reload-on-auth-miss attempts
/// against an unchanged store version. A changed version always
/// reloads at once: the load is bounded by operator writes, which a
/// guessing attacker cannot manufacture, and delaying it would
/// re-open the just-created-token 401 this reload exists to close.
const AUTH_RELOAD_FAILURE_THROTTLE: Duration = Duration::from_millis(250);

#[derive(Default)]
struct AuthReloadState {
    /// Store version whose records were last loaded successfully.
    /// `None` at startup, so the first miss always syncs once.
    loaded_marker: Option<TokenStoreMarker>,
    /// Last failed attempt (version + when), throttled above so a
    /// corrupt store cannot be re-parsed on every guessed token.
    failed: Option<(Option<TokenStoreMarker>, std::time::Instant)>,
    /// Full store loads performed (operator/test observability).
    loads: u64,
}

pub(crate) struct BrokerState {
    pub(crate) base_domain: String,
    tcp_bind_ip: IpAddr,
    udp_bind_ip: IpAddr,
    udp_idle_timeout: Duration,
    udp_limits: UdpLimits,
    limits: Limits,
    ping_interval: Duration,
    pong_deadline: Duration,
    handshake_timeout: Duration,
    tokens: RwLock<Vec<TokenRecord>>,
    registry: Mutex<SlugRegistry>,
    slug_freeze_file: Option<PathBuf>,
    /// Serialises freeze snapshot + save so concurrent claim/release
    /// persists cannot land out of order and resurrect a stale table
    /// (e.g. a claim's empty snapshot overwriting a release's freeze).
    slug_freeze_persist_lock: Mutex<()>,
    sessions: Mutex<HashMap<String, Arc<SessionHandle>>>,
    /// Live WebSocket connection tasks, so shutdown can drain them: a
    /// session's slug is only released into the freeze table (and
    /// persisted) when its connection task runs cleanup, so shutdown
    /// returning before that loses the freeze across a restart (SEC-10).
    conn_tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Live public visitor relay tasks (lab.29 lane F), so
    /// shutdown drains/cuts them under the same deadline as
    /// connection tasks instead of leaving them detached.
    /// Finished handles are pruned on each spawn.
    relay_tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Cleanups whose fast teardown ran but whose blocking
    /// store half has not completed (lab.35 lane F), with the
    /// exactly-once quota-release flag. A cleanup cut while
    /// queued behind the gate is invisible in `sessions`
    /// (already removed), so shutdown rescues from this list
    /// instead of losing lease/quota/`session_close` forever.
    /// Bounded by the session pool; entries are removed when
    /// the blocking half completes or is rescued.
    pending_cleanups: Mutex<Vec<(Arc<SessionHandle>, bool)>>,
    /// Bounded coalescing queue for refusal-path audit
    /// (lab.29 lane F): quota_refused/auth_lockout no longer
    /// write synchronously while a handshake permit is held.
    refusal_audit: Arc<RefusalAuditCoalescer>,
    /// Second termination signal: cut the current drain
    /// phase immediately (counted/logged by the caller).
    force_drain: AtomicBool,
    /// Set when shutdown begins: no new slug claims after this point.
    shutting_down: AtomicBool,
    /// Broker shutdown signal, cloned per connection so a connection
    /// still in its handshake/Hello phase aborts promptly on shutdown
    /// instead of holding the drain until the handshake timeout.
    shutdown_rx: watch::Receiver<bool>,
    session_semaphore: Arc<Semaphore>,
    /// Bounds concurrent WS handshakes (lab.23 lane B): one permit
    /// per accepted tunnel connection, held until its Hello is
    /// acked, then released for the next handshake.
    handshake_semaphore: Arc<Semaphore>,
    /// Configured handshake-pool capacity (clamped), for
    /// metrics/doctor occupancy: in-use = capacity - available.
    handshake_pool_capacity: usize,
    /// Bounds blocking post-Hello admissions (lab.24 lane A);
    /// see [`MAX_CONCURRENT_ADMISSIONS`]. A gate permit is held
    /// until the blocking admission (or its late-claim rollback)
    /// actually finishes, so a hung store cannot accumulate
    /// unbounded blocking tasks behind released handshakes.
    admission_semaphore: Arc<Semaphore>,
    /// Bounds concurrent domain-verify/ACME-complete blocking
    /// tasks (lab.29 lane D): at most MAX_DOMAIN_TASKS run at
    /// once, excess is refused fast (503), and the await has a
    /// DOMAIN_TASK_DEADLINE; the permit lives inside the
    /// blocking task so a deadline never frees it early.
    domain_task_semaphore: Arc<Semaphore>,
    /// Bounds spawned public refusal error-writes (lab.29
    /// lane E): at most MAX_HTTP_ERROR_WRITES write tasks at
    /// once (each already has a 5 s write deadline); excess
    /// connections are closed at once and counted instead of
    /// spawning unbounded tasks under a refusal flood.
    error_write_semaphore: Arc<Semaphore>,
    /// Configured blocking-store gate capacity (clamped), for
    /// metrics/doctor occupancy: in-use = capacity - available.
    admission_gate_capacity: usize,
    /// Last quota usage read for metrics/doctor + when (lab.25):
    /// scrapes serve this cache and refresh only by try-read or
    /// gated background work, never by queueing on the store.
    quota_cache: Mutex<Option<(std::time::Instant, Vec<QuotaUsage>)>>,
    /// One background quota refresh at a time (lab.25).
    quota_refresh_running: AtomicBool,
    /// One deferred background auth reload at a time (lab.25).
    auth_reload_running: AtomicBool,
    /// Shared public HTTP/HTTPS/TCP relay pool (lab.27 lane B):
    /// one permit per accepted visitor connection, held until
    /// its relay ends.
    public_semaphore: Arc<Semaphore>,
    /// Configured public-pool capacity (clamped), for metrics
    /// occupancy: in-use = capacity - available permits.
    public_pool_capacity: usize,
    /// Concurrent public connections held per source IP
    /// (lab.27 lane B). Every entry holds at least one pool
    /// permit, so the map can never exceed the pool capacity
    /// (<= MAX_PUBLIC_CONNECTIONS entries) however many distinct
    /// sources churn; entries are removed at zero. The addresses
    /// live only in this map: metrics/audit/log surfaces count
    /// refusals in aggregate and never record a source IP.
    public_per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    /// Configured per-IP concurrent cap (clamped).
    public_max_concurrent_per_ip: usize,
    /// Public relay idle deadline (clamped; see
    /// [`DEFAULT_PUBLIC_IDLE_TIMEOUT`]).
    public_idle_timeout: Duration,
    stats: Arc<StatsInner>,
    next_owner: AtomicU64,
    auth_guard: Mutex<AuthGuard>,
    quota: Arc<QuotaRegistry>,
    store: Option<TokenStore>,
    token_store_file: Option<PathBuf>,
    /// Reload-on-auth-miss state (lab.20 lane C): single-flight lock
    /// plus the store version last loaded, so guessing floods cannot
    /// turn every miss into a store read.
    auth_reload: Mutex<AuthReloadState>,
    /// Wave 6 HA identity + timing (lease owner id in the store).
    broker_id: String,
    ha: HaConfig,
    started_at: i64,
    /// Aggregate-only observability (no tenant identity in labels).
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) health: Health,
    tls_configured: bool,
    /// Serving TLS certificates (hot-reload slots) for doctor,
    /// metrics, health and the dashboard. Empty when no TLS listener
    /// is configured.
    cert_watch: Arc<cert_watch::CertWatch>,
    /// Verified custom domains: normalised hostname -> owning token
    /// id. Refreshed from the store at startup, on dashboard domain
    /// actions, and by the CLI serve poll; routing reads only this
    /// cache, never SQLite on the request path.
    custom_domains: RwLock<HashMap<String, String>>,
    /// In-flight mock ACME HTTP-01 challenges:
    /// token -> (bound domain, key authorization, expires_at).
    acme_http01: RwLock<HashMap<String, (String, String, i64)>>,
    dns_resolver: Option<Arc<dyn DnsResolver>>,
    acme_http_fetcher: Option<Arc<dyn AcmeHttpFetcher>>,
    domain_reverify_enabled: bool,
    domain_reverify_tick: Duration,
    /// One background sweep at a time: a hanging resolver must not
    /// pile up blocking sweep tasks tick after tick (the store
    /// lease already stops double-checking a domain; this stops
    /// unbounded task accumulation).
    domain_reverify_running: AtomicBool,
    // -- Wave 5 anti-abuse: bounded limiters + anomaly counters --
    abuse_policy: AbusePolicy,
    extra_blocked_slugs: Vec<String>,
    allowed_slugs: Vec<String>,
    ws_ip_limiter: Mutex<BoundedRateLimiter<IpAddr>>,
    token_session_limiter: Mutex<BoundedRateLimiter<String>>,
    account_session_limiter: Mutex<BoundedRateLimiter<String>>,
    public_ip_limiter: Mutex<BoundedRateLimiter<IpAddr>>,
    public_token_limiter: Mutex<BoundedRateLimiter<String>>,
    pub(crate) anomaly: AnomalyCounters,
}

/// Concurrent domain-verify/ACME-complete blocking tasks cap
/// (lab.29 lane D). No queue: excess is refused fast with 503,
/// distinct from the portal verify guard 20/hour/customer (429).
pub(crate) const MAX_DOMAIN_TASKS: usize = 4;

/// Await deadline for one domain-verify/ACME-complete task
/// (lab.29 lane D), counted from gate admission. DNS is 5 s per
/// query with CNAME hops and SERVFAIL retry, so an ungated await
/// could hold a handler for tens of seconds; on deadline the
/// caller answers 503 and the blocking work keeps its gate
/// permit until it truly finishes, so later tasks are refused
/// instead of piling onto a hung resolver. A task that
/// completes after the deadline may still apply its result;
/// the domain state stays readable and a retry is idempotent.
pub(crate) const DOMAIN_TASK_DEADLINE: Duration = Duration::from_secs(10);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DomainTaskOutcome<T> {
    Completed(T),
    /// Gate full: refused fast, nothing queued.
    Busy,
    /// Deadline hit; blocking work keeps the permit.
    TimedOut,
    /// Blocking task panicked or was cancelled.
    Failed,
}

/// Run one synchronous domain task bounded: try-acquire gate
/// (permit moves into the blocking task), `spawn_blocking`,
/// deadline. Never queues, never blocks the async worker.
pub(crate) async fn run_domain_task_bounded<T, F>(
    gate: &Arc<Semaphore>,
    deadline: Duration,
    work: F,
) -> DomainTaskOutcome<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = match gate.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => return DomainTaskOutcome::Busy,
    };
    let join = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    });
    match timeout(deadline, join).await {
        Ok(Ok(value)) => DomainTaskOutcome::Completed(value),
        Ok(Err(_)) => DomainTaskOutcome::Failed,
        Err(_) => DomainTaskOutcome::TimedOut,
    }
}

/// Distinct refusal-audit keys held in the coalesce queue
/// (lab.29 lane F). Beyond this, new distinct keys are
/// dropped and counted; repeats of a queued key always
/// coalesce, so a flood of one refusal kind is one row.
pub(crate) const REFUSAL_AUDIT_QUEUE_CAP: usize = 1_024;

/// Shutdown drain budgets (lab.29 lane F), per phase, sum
/// <= 5 s: listener tasks aborted and awaited within
/// LISTENER_DRAIN_DEADLINE, connection + relay tasks get
/// CONN_DRAIN_GRACE to finish cleanup before the rest are
/// cut (aborted) and counted, cut cleanups queued behind
/// the gate get CLEANUP_RESCUE_DEADLINE for shutdown itself
/// to land their blocking half (lab.35 lane F), then the
/// refusal-audit queue gets AUDIT_FLUSH_DEADLINE before its
/// remainder is counted as dropped. The final slug-freeze persist after these
/// phases is a separate named step (small file write), not
/// hidden inside the sum. A second termination signal sets
/// the force flag and cuts the current phase immediately
/// (counted, logged); final cleanup still runs exactly once.
/// Cut tasks may lose their final cleanup persist; the
/// freeze table is still persisted by shutdown itself.
pub(crate) const LISTENER_DRAIN_DEADLINE: Duration = Duration::from_secs(1);
pub(crate) const CONN_DRAIN_GRACE: Duration = Duration::from_secs(3);
pub(crate) const AUDIT_FLUSH_DEADLINE: Duration = Duration::from_millis(500);
/// Lab.35 lane F: bounded window for shutdown to land the
/// blocking half (lease release, quota flush, `session_close`)
/// of cleanups cut while queued behind the admission gate.
/// Lab.36 lane F: cleanups cut while still waiting for the
/// `session_open` audit attempt get the same window — rescue
/// waits for the open attempt to settle inside it, then
/// claims. One deadline for all rescued cleanups together
/// (waiting + landing); a store still hung past it leaves the
/// rescue task detached (lands on recovery if the process
/// stays alive, lost on immediate exit — counted/logged,
/// never silent).
pub(crate) const CLEANUP_RESCUE_DEADLINE: Duration = Duration::from_millis(500);
/// Lab.30 lane F: the final freeze persist is bounded too.
/// The freeze file is written first (small, local); the store
/// merge behind it can block on a hung store for a whole busy
/// timeout, so shutdown awaits the persist only this long and
/// logs/counts a timeout instead of stretching the drain.
pub(crate) const FINAL_PERSIST_DEADLINE: Duration = Duration::from_millis(500);

#[derive(Clone)]
pub(crate) struct CoalescedAudit {
    pub event: String,
    pub token_id: Option<String>,
    pub detail: String,
    pub count: u64,
    pub first_unix: i64,
    pub last_unix: i64,
}

/// Bounded coalescing queue for refusal-path audit events
/// (lab.29 lane F). Accounting invariant, exact per unit at
/// quiescence and at shutdown return:
/// emitted = written + coalesced + dropped, where written
/// counts persisted rows (the first event of each row),
/// coalesced counts extra events merged into a row, and
/// dropped counts events never persisted. A failed or
/// shutdown-abandoned row transfers its coalesced extras to
/// dropped, so the invariant survives failures too. The at
/// most one row still inside its blocking write at shutdown
/// close is counted dropped provisionally (lab.32 lane F):
/// if the process exits it is truly lost and already inside
/// the dropped term; if it lands late, completion transfers
/// it to written + coalesced exactly once. While rows are
/// queued/in flight before close the missing term is exactly
/// those row carriers.
pub(crate) struct RefusalAuditCoalescer {
    inner: Mutex<RefusalAuditInner>,
    worker_running: AtomicBool,
    state: Mutex<Option<std::sync::Weak<BrokerState>>>,
    pub emitted: AtomicU64,
    pub coalesced: AtomicU64,
    pub dropped: AtomicU64,
    pub written: AtomicU64,
}

struct RefusalAuditInner {
    queue: HashMap<(String, Option<String>, String), CoalescedAudit>,
    inflight_rows: usize,
    inflight_events: u64,
    /// Events in the one entry already inside its blocking
    /// DB write (lab.31 lane F). At shutdown close it is
    /// counted dropped provisionally (lab.32 lane F) so the
    /// accounting is exact at shutdown return even if the
    /// process then exits and the row is lost; a late
    /// landing transfers it out of dropped exactly once.
    writing_events: Option<u64>,
    writing_counted_dropped: bool,
    closed: bool,
}

/// How a worker completion resolved against shutdown close
/// (lab.32 lane F), so the caller adjusts metrics once.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AuditResolution {
    /// Completed before close; account normally.
    Normal,
    /// The pending write counted dropped at close resolved:
    /// a landing transfers dropped -> written + coalesced,
    /// a failure stays dropped (already counted).
    LateAfterClose,
    /// Already counted dropped at close and never written;
    /// account nothing.
    AlreadyCounted,
}

impl RefusalAuditCoalescer {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(RefusalAuditInner {
                queue: HashMap::new(),
                inflight_rows: 0,
                inflight_events: 0,
                writing_events: None,
                writing_counted_dropped: false,
                closed: false,
            }),
            worker_running: AtomicBool::new(false),
            state: Mutex::new(None),
            emitted: AtomicU64::new(0),
            coalesced: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            written: AtomicU64::new(0),
        }
    }

    pub(crate) fn set_state(&self, state: std::sync::Weak<BrokerState>) {
        *self.state.lock().unwrap() = Some(state);
    }

    pub(crate) fn state(&self) -> Option<Arc<BrokerState>> {
        self.state
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|w| w.upgrade())
    }

    /// Non-blocking emit. Returns true when a worker must be
    /// started by the caller.
    pub(crate) fn emit(&self, event: &str, token_id: Option<&str>, detail: &str) -> bool {
        self.emitted.fetch_add(1, Ordering::SeqCst);
        let now = now_unix_secs();
        let key = (
            event.to_string(),
            token_id.map(|t| t.to_string()),
            detail.to_string(),
        );
        {
            let mut inner = self.inner.lock().unwrap();
            if inner.closed {
                self.dropped.fetch_add(1, Ordering::SeqCst);
                return false;
            }
            if let Some(entry) = inner.queue.get_mut(&key) {
                entry.count += 1;
                entry.last_unix = now;
                self.coalesced.fetch_add(1, Ordering::SeqCst);
            } else if inner.queue.len() >= REFUSAL_AUDIT_QUEUE_CAP {
                self.dropped.fetch_add(1, Ordering::SeqCst);
                return false;
            } else {
                inner.queue.insert(
                    key.clone(),
                    CoalescedAudit {
                        event: key.0.clone(),
                        token_id: key.1.clone(),
                        detail: key.2.clone(),
                        count: 1,
                        first_unix: now,
                        last_unix: now,
                    },
                );
            }
        }
        !self.worker_running.swap(true, Ordering::SeqCst)
    }

    pub(crate) fn take_all(&self) -> Vec<CoalescedAudit> {
        let mut inner = self.inner.lock().unwrap();
        let entries: Vec<CoalescedAudit> = inner.queue.drain().map(|(_, v)| v).collect();
        inner.inflight_rows += entries.len();
        inner.inflight_events += entries.iter().map(|e| e.count).sum::<u64>();
        entries
    }

    /// True once shutdown closed the queue and counted the
    /// remainder dropped. The worker checks this before
    /// writing each taken entry (lab.30 lane F): entries not
    /// yet started must not land after being counted dropped.
    /// At most the one entry already inside its blocking
    /// write can still land late; it is never double-counted.
    pub(crate) fn is_closed(&self) -> bool {
        self.inner.lock().unwrap().closed
    }

    /// Atomically begin the blocking write of one taken
    /// entry (lab.31 lane F). False when shutdown already
    /// closed and counted the entry dropped: the worker
    /// must not write it. True marks the entry writing, so
    /// a later close counts it dropped provisionally and
    /// its completion transfers it exactly once (lab.32).
    pub(crate) fn begin_write(&self, count: u64) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed {
            return false;
        }
        inner.writing_events = Some(count);
        true
    }

    pub(crate) fn queued_len(&self) -> usize {
        self.inner.lock().unwrap().queue.len()
    }

    pub(crate) fn is_idle(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        !self.worker_running.load(Ordering::SeqCst)
            && inner.queue.is_empty()
            && inner.inflight_rows == 0
    }

    /// Worker persisted one row of `count` events.
    pub(crate) fn mark_written(&self, count: u64) -> AuditResolution {
        let mut inner = self.inner.lock().unwrap();
        inner.inflight_rows = inner.inflight_rows.saturating_sub(1);
        inner.inflight_events = inner.inflight_events.saturating_sub(count);
        let resolution = if inner.writing_events == Some(count) {
            inner.writing_events = None;
            if inner.writing_counted_dropped {
                inner.writing_counted_dropped = false;
                // Provisional drop at close transfers to
                // written + coalesced extras, exactly once.
                self.dropped.fetch_sub(count, Ordering::SeqCst);
                self.coalesced.fetch_add(count - 1, Ordering::SeqCst);
                AuditResolution::LateAfterClose
            } else {
                AuditResolution::Normal
            }
        } else if inner.closed {
            return AuditResolution::AlreadyCounted;
        } else {
            AuditResolution::Normal
        };
        self.written.fetch_add(1, Ordering::SeqCst);
        resolution
    }

    /// Worker failed to persist one row of `count` events:
    /// its coalesced extras transfer to dropped. A pending
    /// write already counted dropped at close stays dropped;
    /// nothing transfers twice.
    pub(crate) fn mark_failed(&self, count: u64) -> AuditResolution {
        let mut inner = self.inner.lock().unwrap();
        inner.inflight_rows = inner.inflight_rows.saturating_sub(1);
        inner.inflight_events = inner.inflight_events.saturating_sub(count);
        if inner.writing_events == Some(count) {
            inner.writing_events = None;
            if inner.writing_counted_dropped {
                inner.writing_counted_dropped = false;
                return AuditResolution::LateAfterClose;
            }
        } else if inner.closed {
            return AuditResolution::AlreadyCounted;
        }
        self.coalesced.fetch_sub(count - 1, Ordering::SeqCst);
        self.dropped.fetch_add(count, Ordering::SeqCst);
        AuditResolution::Normal
    }

    /// Shutdown close: every queued/in-flight event that was
    /// not confirmed written is counted dropped (coalesced
    /// extras transfer). Returns events newly counted
    /// dropped. Idempotent; later emits drop counted.
    pub(crate) fn close_count_dropped(&self) -> u64 {
        let mut inner = self.inner.lock().unwrap();
        if inner.closed {
            return 0;
        }
        inner.closed = true;
        let mut added = 0u64;
        let mut extras = 0u64;
        for entry in inner.queue.drain().map(|(_, v)| v) {
            added += entry.count;
            extras += entry.count - 1;
        }
        // The one entry already inside its blocking write
        // is counted dropped provisionally (lab.32 lane F):
        // exact at shutdown return if the process exits and
        // loses it; a late landing transfers it to
        // written + coalesced exactly once, a late failure
        // leaves it dropped. Never double-counted.
        let writing = inner.writing_events.unwrap_or(0);
        if inner.writing_events.is_some() {
            inner.writing_counted_dropped = true;
        }
        added += inner.inflight_events;
        extras += inner
            .inflight_events
            .saturating_sub(inner.inflight_rows as u64);
        inner.inflight_rows = usize::from(inner.writing_events.is_some());
        inner.inflight_events = writing;
        self.coalesced.fetch_sub(extras, Ordering::SeqCst);
        self.dropped.fetch_add(added, Ordering::SeqCst);
        added
    }

    /// Worker exit handshake: clear running, then report
    /// whether new entries arrived meanwhile (caller loops).
    pub(crate) fn worker_idle(&self) -> bool {
        self.worker_running.store(false, Ordering::SeqCst);
        if self.queued_len() > 0 {
            !self.worker_running.swap(true, Ordering::SeqCst)
        } else {
            false
        }
    }

    pub(crate) fn worker_abandoned(&self) {
        self.worker_running.store(false, Ordering::SeqCst);
    }
}

/// Await tasks until `deadline` or the force flag (second
/// termination signal); abort and count the rest. Returns
/// how many were cut.
pub(crate) async fn drain_tasks_bounded(
    mut tasks: Vec<JoinHandle<()>>,
    deadline: Duration,
    force: &AtomicBool,
) -> usize {
    let start = std::time::Instant::now();
    loop {
        tasks.retain(|t| !t.is_finished());
        if tasks.is_empty() {
            return 0;
        }
        if start.elapsed() >= deadline || force.load(Ordering::SeqCst) {
            let cut = tasks.len();
            for task in tasks {
                task.abort();
            }
            return cut;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

impl BrokerState {
    /// Domain-verify/ACME-complete through the lab.29 lane D
    /// gate, with refusal/timeout counters (aggregate only).
    pub(crate) async fn run_domain_task<T, F>(&self, work: F) -> DomainTaskOutcome<T>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let outcome =
            run_domain_task_bounded(&self.domain_task_semaphore, DOMAIN_TASK_DEADLINE, work).await;
        match &outcome {
            DomainTaskOutcome::Busy => self.metrics.inc_domain_task_gate_rejected(),
            DomainTaskOutcome::TimedOut => self.metrics.inc_domain_task_timeout(),
            _ => {}
        }
        outcome
    }
    fn session_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    /// Record a failed upgrade authentication. Returns true when a
    /// lockout just triggered (audited once, not per failure).
    fn record_auth_failure(&self, ip: IpAddr, hash_prefix: &str) -> bool {
        self.auth_guard
            .lock()
            .unwrap()
            .record_failure(ip, hash_prefix)
    }

    fn auth_locked(&self, ip: IpAddr, hash_prefix: &str) -> bool {
        self.auth_guard.lock().unwrap().is_locked(ip, hash_prefix)
    }

    fn record_auth_success(&self, ip: IpAddr, hash_prefix: &str) {
        self.auth_guard
            .lock()
            .unwrap()
            .record_success(ip, hash_prefix);
    }

    /// True when the audit row was persisted. Callers that
    /// account rows against the DB (refusal-audit worker)
    /// must use it: a swallowed store error counted as
    /// written would break emitted = rows + coalesced +
    /// dropped (lab.31 lane F).
    pub(crate) fn audit(&self, event: &str, token_id: Option<&str>, detail: &str) -> bool {
        self.audit_actor(event, token_id, detail, None)
    }

    /// Refusal-path audit (lab.29 lane F): non-blocking emit
    /// into the bounded coalesce queue; a detached worker
    /// writes rows through the admission gate on a blocking
    /// thread, so a hung store never holds a handshake permit
    /// or delays the refusal response. Coalesced rows carry
    /// `count=N first=.. last=..` in the detail.
    pub(crate) fn audit_refusal(&self, event: &str, token_id: Option<&str>, detail: &str) {
        let before_dropped = self.refusal_audit.dropped.load(Ordering::SeqCst);
        let start_worker = self.refusal_audit.emit(event, token_id, detail);
        let dropped_now = self.refusal_audit.dropped.load(Ordering::SeqCst) - before_dropped;
        if dropped_now > 0 {
            self.metrics.inc_refusal_audit_dropped_by(dropped_now);
        }
        if !start_worker {
            return;
        }
        let Some(state) = self.refusal_audit.state() else {
            self.refusal_audit.worker_abandoned();
            return;
        };
        if tokio::runtime::Handle::try_current().is_err() {
            // No runtime here (sync caller): rows stay queued
            // for the next emit inside the runtime, or are
            // counted dropped at shutdown close.
            self.refusal_audit.worker_abandoned();
            return;
        }
        tokio::spawn(async move {
            loop {
                let entries = state.refusal_audit.take_all();
                if entries.is_empty() {
                    if state.refusal_audit.worker_idle() {
                        continue;
                    }
                    break;
                }
                for entry in entries {
                    if state.refusal_audit.is_closed() {
                        // Shutdown already counted this entry
                        // dropped; writing it now would land a
                        // row the accounting calls dropped.
                        break;
                    }
                    let detail = if entry.count > 1 {
                        format!(
                            "{} count={} first={} last={}",
                            entry.detail, entry.count, entry.first_unix, entry.last_unix
                        )
                    } else {
                        entry.detail.clone()
                    };
                    let count = entry.count;
                    let gate = state.admission_semaphore.clone();
                    let blocking = state.clone();
                    // Some(true) row landed, Some(false) write
                    // failed (counted dropped, never silent),
                    // None skipped: shutdown already counted
                    // the entry dropped at close.
                    let joined = async {
                        let _permit = gate.acquire_owned().await.ok()?;
                        tokio::task::spawn_blocking(move || {
                            if blocking.refusal_audit.begin_write(count) {
                                Some(blocking.audit(
                                    &entry.event,
                                    entry.token_id.as_deref(),
                                    &detail,
                                ))
                            } else {
                                None
                            }
                        })
                        .await
                        .ok()
                    }
                    .await;
                    if matches!(joined, Some(Some(true))) {
                        match state.refusal_audit.mark_written(count) {
                            AuditResolution::Normal => {
                                if count > 1 {
                                    state.metrics.inc_refusal_audit_coalesced_by(count - 1);
                                }
                            }
                            AuditResolution::LateAfterClose => {
                                // Transfer the provisional drop
                                // counted at shutdown close.
                                state.metrics.dec_refusal_audit_dropped_by(count);
                                if count > 1 {
                                    state.metrics.inc_refusal_audit_coalesced_by(count - 1);
                                }
                            }
                            AuditResolution::AlreadyCounted => {}
                        }
                    } else if matches!(joined, Some(None)) {
                        // Counted dropped at close; never write.
                    } else {
                        match state.refusal_audit.mark_failed(count) {
                            AuditResolution::Normal => {
                                state.metrics.inc_refusal_audit_dropped_by(count);
                                state.metrics.inc_store_task_failure();
                            }
                            AuditResolution::LateAfterClose => {
                                // Dropped already counted at
                                // close; record the failure once.
                                state.metrics.inc_store_task_failure();
                            }
                            AuditResolution::AlreadyCounted => {}
                        }
                    }
                }
            }
        });
    }

    /// Track a public visitor relay task for shutdown drain.
    pub(crate) fn track_relay_task(&self, task: JoinHandle<()>) {
        let mut tasks = self.relay_tasks.lock().unwrap();
        tasks.retain(|t| !t.is_finished());
        tasks.push(task);
    }

    /// Audit attributed to a dashboard user (RBAC actor + role).
    pub(crate) fn audit_actor(
        &self,
        event: &str,
        token_id: Option<&str>,
        detail: &str,
        actor: Option<&Actor>,
    ) -> bool {
        if let Some(store) = &self.store {
            let who = actor.map(|a| (a.username.as_str(), a.role.as_str()));
            if let Err(e) = store.audit_as(event, token_id, detail, who) {
                eprintln!("tunnello-broker: WARNING cannot write audit entry {event}: {e}");
                return false;
            }
            true
        } else {
            false
        }
    }

    pub(crate) fn store(&self) -> Option<&TokenStore> {
        self.store.as_ref()
    }

    /// Count an abuse-relevant event; at audit thresholds write one
    /// redacted audit row + log line (kind + total only, never an
    /// IP, slug, token or account identity).
    pub(crate) fn note_anomaly(&self, kind: AK) {
        if let Some(total) = self.anomaly.note(kind) {
            eprintln!(
                "tunnello-broker: WARNING anomaly {} reached {total} events in this process",
                kind.as_str()
            );
            // Detached gated/coalesce (lab.29 lane F): the
            // threshold row never blocks the caller on a
            // hung store or holds a permit while writing.
            self.audit_refusal(
                "anomaly",
                None,
                &format!("kind={} total={total}", kind.as_str()),
            );
        }
    }

    /// Limiter occupancy for the dashboard: (name, entries, cap).
    pub(crate) fn limiter_stats(&self) -> Vec<(&'static str, usize, usize)> {
        vec![
            (
                "ws_ip",
                self.ws_ip_limiter.lock().unwrap().len(),
                self.abuse_policy.max_entries,
            ),
            (
                "token_session",
                self.token_session_limiter.lock().unwrap().len(),
                self.abuse_policy.max_entries,
            ),
            (
                "account_session",
                self.account_session_limiter.lock().unwrap().len(),
                self.abuse_policy.max_entries,
            ),
            (
                "public_ip",
                self.public_ip_limiter.lock().unwrap().len(),
                self.abuse_policy.max_entries,
            ),
            (
                "public_token",
                self.public_token_limiter.lock().unwrap().len(),
                self.abuse_policy.max_entries,
            ),
        ]
    }

    /// Account key for session rate limiting: account id, else
    /// tenant label, else the token itself.
    fn account_key(record: &TokenRecord) -> String {
        record
            .account_id
            .clone()
            .or_else(|| record.tenant.clone())
            .unwrap_or_else(|| record.id.clone())
    }

    // -- Accounts / abuse reports / takedown (Wave 5) ----------------

    pub(crate) fn account_list(&self) -> Result<Vec<Account>, BrokerError> {
        self.require_store()?.list_accounts()
    }

    pub(crate) fn create_account(
        &self,
        label: &str,
        monthly_bytes: Option<u64>,
        max_sessions: Option<u32>,
    ) -> Result<Account, BrokerError> {
        self.require_store()?
            .create_account(label, monthly_bytes, max_sessions)
    }

    /// Suspend/reactivate from the dashboard: suspension closes the
    /// account's live sessions immediately, not at the next poll.
    pub(crate) fn set_account_status(
        &self,
        id_or_label: &str,
        status: AccountStatus,
        reason: Option<&str>,
    ) -> Result<Option<Account>, BrokerError> {
        let account = self
            .require_store()?
            .set_account_status(id_or_label, status, reason)?;
        if let Some(account) = &account {
            self.refresh_tokens_from_store();
            if status == AccountStatus::Suspended {
                let token_ids: Vec<String> = self
                    .token_records(true)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|r| r.account_id.as_deref() == Some(account.id.as_str()))
                    .map(|r| r.id)
                    .collect();
                self.close_sessions_for_tokens(&token_ids);
            }
        }
        Ok(account)
    }

    fn close_sessions_for_tokens(&self, token_ids: &[String]) -> usize {
        let sessions = self.sessions.lock().unwrap();
        let mut closed = 0;
        for session in sessions.values() {
            if token_ids.contains(&session.token_id) {
                session.request_close();
                closed += 1;
            }
        }
        closed
    }

    pub(crate) fn abuse_report_list(
        &self,
        status: Option<ReportStatus>,
        limit: usize,
    ) -> Result<Vec<AbuseReport>, BrokerError> {
        self.require_store()?.list_abuse_reports(status, limit)
    }

    pub(crate) fn open_abuse_reports(&self) -> i64 {
        self.store
            .as_ref()
            .and_then(|s| s.open_abuse_report_count().ok())
            .unwrap_or(0)
    }

    pub(crate) fn create_abuse_report(
        &self,
        kind: ReportTargetKind,
        target_ref: &str,
        category: &str,
        detail: &str,
    ) -> Result<AbuseReport, BrokerError> {
        let report = self
            .require_store()?
            .create_abuse_report(kind, target_ref, category, detail)?;
        self.note_anomaly(AK::AbuseReportOpened);
        Ok(report)
    }

    pub(crate) fn dismiss_abuse_report(&self, report_id: &str) -> Result<bool, BrokerError> {
        self.require_store()?.dismiss_abuse_report(report_id)
    }

    /// Takedown with immediate session closure. With a store, the
    /// revocation/suspension persists first, then live sessions of
    /// the affected tokens (or of the suspended account) are closed
    /// and routing caches refreshed. Without a store, a slug/token
    /// target revokes the in-memory record and closes its sessions.
    pub(crate) fn takedown(
        &self,
        kind: ReportTargetKind,
        target_ref: &str,
        reason: &str,
        report_id: Option<&str>,
    ) -> Result<TakedownOutcome, BrokerError> {
        let outcome = if let Some(store) = &self.store {
            store.takedown(kind, target_ref, reason, report_id)?
        } else {
            let mut outcome = TakedownOutcome {
                report_id: report_id.map(|s| s.to_string()),
                ..TakedownOutcome::default()
            };
            let token_ids: Vec<String> = {
                let tokens = self.tokens.read().unwrap();
                tokens
                    .iter()
                    .filter(|r| match kind {
                        ReportTargetKind::Slug => r.slug.as_deref() == Some(target_ref),
                        ReportTargetKind::Token => r.id == target_ref || r.token_hash == target_ref,
                        _ => false,
                    })
                    .map(|r| r.id.clone())
                    .collect()
            };
            for token_id in token_ids {
                if self.revoke_token_by_id(&token_id) {
                    outcome.revoked_token_ids.push(token_id);
                }
            }
            outcome
        };
        if let Some(account_id) = &outcome.suspended_account_id {
            let token_ids: Vec<String> = self
                .token_records(true)
                .unwrap_or_default()
                .into_iter()
                .filter(|r| r.account_id.as_deref() == Some(account_id.as_str()))
                .map(|r| r.id)
                .collect();
            self.close_sessions_for_tokens(&token_ids);
        }
        self.close_sessions_for_tokens(&outcome.revoked_token_ids);
        self.refresh_tokens_from_store();
        let _ = self.refresh_custom_domains();
        if outcome.did_anything() {
            self.note_anomaly(AK::Takedown);
        }
        Ok(outcome)
    }

    /// Constant-time lookup: every record is checked with
    /// `verify_token_hash`, without early exit on a match. An expired or
    /// revoked token matches nothing (fail-closed): the caller answers
    /// the same uniform 401 as for a wrong token, so neither expiry nor
    /// revocation leaks whether a token ever existed.
    fn authenticate(&self, presented: &Token) -> Option<TokenRecord> {
        let now = now_unix_secs();
        let tokens = self.tokens.read().unwrap();
        let mut matched: Option<TokenRecord> = None;
        for record in tokens.iter() {
            if verify_token_hash(presented, &record.token_hash)
                && !record.is_expired_at(now)
                && !record.is_revoked()
                && !record.account_suspended
            {
                matched = Some(record.clone());
            }
        }
        matched
    }

    /// Authenticate, reloading the external token store once on a
    /// miss when it changed (lab.20 lane C). A token created or
    /// rotated by the CLI against a running broker used to 401 until
    /// the serve poll (<=0.5s); the client treats 401 as fatal and
    /// the miss also counted toward the brute-force guard. Now the
    /// miss reloads first and only a still-missing token is a
    /// failure. Reloads are single-flight and version-gated (see
    /// [`AuthReloadState`]), so a guessing flood against an unchanged
    /// store performs no store reads beyond the first.
    fn authenticate_with_reload(self: &Arc<Self>, presented: &Token) -> Option<TokenRecord> {
        if let Some(record) = self.authenticate(presented) {
            return Some(record);
        }
        self.reload_tokens_on_auth_miss();
        self.authenticate(presented)
    }

    fn token_store_marker(&self) -> Option<TokenStoreMarker> {
        if let Some(store) = &self.store {
            return store.data_version().ok().map(TokenStoreMarker::Db);
        }
        let path = self.token_store_file.as_ref()?;
        let meta = std::fs::metadata(path).ok()?;
        Some(TokenStoreMarker::Json {
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }

    /// Non-queueing marker read (lab.25): outer `None` = the
    /// snapshot read is contended (lab.26: writer-mutex
    /// contention alone no longer contends it — the WAL snapshot
    /// reader stays readable; only snapshot-mutex contention or
    /// SQLite BUSY defers); inner value is the
    /// marker as in [`Self::token_store_marker`].
    fn token_store_marker_try(&self) -> Option<Option<TokenStoreMarker>> {
        if let Some(store) = &self.store {
            return store
                .try_data_version()
                .map(|r| r.ok().map(TokenStoreMarker::Db));
        }
        Some(self.token_store_marker())
    }

    /// Bounded reload-on-auth-miss (lab.25, snapshot reader
    /// lab.26). This runs inside the synchronous WS upgrade
    /// callback on an async task, where the overall handshake
    /// deadline cannot cancel it: queueing on the single-flight
    /// lock or the store writer mutex behind a hung
    /// admission/cleanup held the handshake permit and an async
    /// worker for whole busy-timeout rounds (measured 4.8 s).
    /// The inline reload only runs when both locks are
    /// immediately available (try-lock, no queueing); since
    /// lab.26 the store side is a read-only WAL snapshot, so a
    /// just-created token authenticates on the first attempt
    /// even while the writer is hung. Only when the snapshot
    /// itself cannot be read (SQLite BUSY, or no
    /// snapshot connection) is the miss refused uniformly (401,
    /// fail-closed), counted as deferred, and one gated
    /// background reload picks the change up for the next retry
    /// or the serve poll.
    fn reload_tokens_on_auth_miss(self: &Arc<Self>) {
        if self.store.is_none() && self.token_store_file.is_none() {
            return;
        }
        let Ok(mut state) = self.auth_reload.try_lock() else {
            self.defer_auth_reload();
            return;
        };
        let Some(marker) = self.token_store_marker_try() else {
            drop(state);
            self.defer_auth_reload();
            return;
        };
        if marker.is_some() && marker == state.loaded_marker {
            return;
        }
        if let Some((failed_marker, at)) = state.failed {
            if failed_marker == marker && at.elapsed() < AUTH_RELOAD_FAILURE_THROTTLE {
                return;
            }
        }
        let loaded = match (&self.store, &self.token_store_file) {
            (Some(store), _) => match store.try_list_tokens(false) {
                Some(loaded) => loaded,
                None => {
                    drop(state);
                    self.defer_auth_reload();
                    return;
                }
            },
            (None, Some(path)) => load_token_store(path),
            (None, None) => return,
        };
        state.loads += 1;
        self.apply_auth_reload(&mut state, marker, loaded);
    }

    /// Full blocking reload for the deferred background task
    /// (lab.25): same single-flight/version/throttle contract,
    /// but queueing is fine here — it runs on a blocking thread
    /// under the admission gate, holding no permit or worker.
    fn reload_tokens_on_auth_miss_blocking(&self) {
        if self.store.is_none() && self.token_store_file.is_none() {
            return;
        }
        let mut state = self.auth_reload.lock().unwrap();
        let marker = self.token_store_marker();
        if marker.is_some() && marker == state.loaded_marker {
            return;
        }
        if let Some((failed_marker, at)) = state.failed {
            if failed_marker == marker && at.elapsed() < AUTH_RELOAD_FAILURE_THROTTLE {
                return;
            }
        }
        state.loads += 1;
        let loaded = match (&self.store, &self.token_store_file) {
            (Some(store), _) => store.list_tokens(false),
            (None, Some(path)) => load_token_store(path),
            (None, None) => return,
        };
        self.apply_auth_reload(&mut state, marker, loaded);
    }

    fn apply_auth_reload(
        &self,
        state: &mut AuthReloadState,
        marker: Option<TokenStoreMarker>,
        loaded: Result<Vec<TokenRecord>, BrokerError>,
    ) {
        match loaded {
            Ok(records) => {
                // Authoritative sync, exactly like the serve poll:
                // revocations/rotations picked up here close live
                // sessions via replace_tokens_state.
                self.replace_tokens_state(records);
                state.loaded_marker = marker;
                state.failed = None;
            }
            Err(e) => {
                // Keep the previous set (fail-closed for unknown
                // tokens, existing sessions untouched), throttle
                // retries against this same store version.
                eprintln!(
                    "tunnello-broker: WARNING cannot reload tokens on auth miss, \
                     keeping previous set: {e}"
                );
                state.failed = Some((marker, std::time::Instant::now()));
            }
        }
    }

    /// Count one deferred auth reload and schedule the single
    /// gated background reload (lab.25). Extra deferrals while
    /// one is already queued/running only move the counter.
    fn defer_auth_reload(self: &Arc<Self>) {
        self.metrics.inc_auth_reload_deferred();
        if self.auth_reload_running.swap(true, Ordering::SeqCst) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.auth_reload_running.store(false, Ordering::SeqCst);
            return;
        };
        let state = self.clone();
        handle.spawn(async move {
            // Queue asynchronously for a gate permit: bounded
            // blocking threads even if the store never recovers.
            if let Ok(_gate_permit) = state.admission_semaphore.clone().acquire_owned().await {
                let blocking = state.clone();
                if tokio::task::spawn_blocking(move || {
                    blocking.reload_tokens_on_auth_miss_blocking();
                })
                .await
                .is_err()
                {
                    state.metrics.inc_store_task_failure();
                    eprintln!("tunnello-broker: WARNING deferred auth reload task failed");
                }
            }
            state.auth_reload_running.store(false, Ordering::SeqCst);
        });
    }

    /// Persist the freeze table if a freeze file is configured. Best
    /// effort with a loud log: the in-memory freeze still applies for this
    /// broker's lifetime if the write fails. Snapshot and save hold the
    /// persist lock together, so saves land in snapshot order.
    fn persist_slug_freeze(&self) {
        if self.slug_freeze_file.is_none() && self.store.is_none() {
            return;
        }
        let entries = {
            let _guard = self.slug_freeze_persist_lock.lock().unwrap();
            let entries = self
                .registry
                .lock()
                .unwrap()
                .frozen_entries(now_unix_secs());
            if let Some(path) = &self.slug_freeze_file {
                if let Err(e) = save_slug_freeze_file(path, &entries) {
                    eprintln!("tunnello-broker: WARNING cannot persist slug freeze file: {e}");
                }
            }
            entries
        };
        // Store merge outside the persist lock (lab.30 lane F):
        // merge is order-insensitive (max freeze wins), and a
        // hung store must not block a later persist's freeze
        // file write behind a whole busy timeout.
        if let Some(store) = &self.store {
            if let Err(e) = store.merge_frozen_slugs(&entries) {
                eprintln!("tunnello-broker: WARNING cannot persist slug freezes to store: {e}");
            }
        }
    }

    /// Internal auth classification for aggregate metrics. The client
    /// still receives one uniform 401; only the reason counter differs.
    fn auth_failure_reason(&self, presented: &Token) -> AuthFailureReason {
        let now = now_unix_secs();
        let tokens = self.tokens.read().unwrap();
        let mut reason = AuthFailureReason::Invalid;
        for record in tokens.iter() {
            if verify_token_hash(presented, &record.token_hash) {
                if record.is_revoked() || record.account_suspended {
                    reason = AuthFailureReason::Revoked;
                } else if record.is_expired_at(now) {
                    reason = AuthFailureReason::Expired;
                }
            }
        }
        reason
    }

    pub(crate) fn stats_snapshot(&self) -> BrokerStats {
        let (sessions, streams) = {
            let map = self.sessions.lock().unwrap();
            (
                map.len(),
                map.values().map(|s| s.stream_count()).sum::<usize>(),
            )
        };
        BrokerStats {
            sessions,
            streams,
            bandwidth_charged_bytes: self.quota.total_bandwidth_charged(),
            bytes_in: self.stats.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.stats.bytes_out.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn session_infos(&self) -> Vec<SessionInfo> {
        let mut infos: Vec<SessionInfo> = self
            .sessions
            .lock()
            .unwrap()
            .values()
            .map(|s| SessionInfo {
                slug: s.slug.clone(),
                token_id: s.token_id.clone(),
                kinds: s.kinds.clone(),
                tcp_port: *s.tcp_port.lock().unwrap(),
                udp_port: s.udp_port(),
                streams: s.stream_count(),
                expires_at: s.expires_at,
            })
            .collect();
        infos.sort_by(|a, b| a.slug.cmp(&b.slug));
        infos
    }

    pub(crate) fn token_records(
        &self,
        include_revoked: bool,
    ) -> Result<Vec<TokenRecord>, BrokerError> {
        match &self.store {
            Some(store) => store.list_tokens(include_revoked),
            None => Ok(self
                .tokens
                .read()
                .unwrap()
                .iter()
                .filter(|r| include_revoked || !r.is_revoked())
                .cloned()
                .collect()),
        }
    }

    pub(crate) fn usage_map(&self) -> std::collections::HashMap<String, Usage> {
        let period = utc_period(now_unix_secs());
        match &self.store {
            Some(store) => store
                .list_usage(&period)
                .map(|rows| rows.into_iter().collect())
                .unwrap_or_default(),
            None => std::collections::HashMap::new(),
        }
    }

    pub(crate) fn audit_entries(&self, limit: usize) -> Vec<AuditEntry> {
        match &self.store {
            Some(store) => store.list_audit(limit).unwrap_or_default(),
            None => Vec::new(),
        }
    }

    pub(crate) fn quota_snapshots(&self) -> Vec<TokenQuotaSnapshot> {
        self.quota.snapshots()
    }

    fn refresh_tokens_from_store(&self) {
        if let Some(store) = &self.store {
            match store.list_tokens(false) {
                Ok(records) => self.replace_tokens_state(records),
                Err(e) => {
                    eprintln!("tunnello-broker: WARNING cannot reload tokens from store: {e}")
                }
            }
        }
    }

    /// Create a token through the dashboard. Requires the SQLite
    /// store (the legacy JSON file is CLI-managed); the new token is
    /// usable immediately, without waiting for the CLI poll reload.
    pub(crate) fn create_token_dashboard(
        &self,
        new: NewToken,
    ) -> Result<(TokenRecord, Token), BrokerError> {
        let Some(store) = &self.store else {
            return Err(BrokerError::Store(
                "dashboard token creation needs the SQLite store (--db);                  with a legacy JSON store, create tokens with the CLI"
                    .to_string(),
            ));
        };
        if let Some(slug) = &new.slug {
            validate_fixed_slug_policy(slug, &self.extra_blocked_slugs, &self.allowed_slugs)?;
        }
        let created = store.create_token(new)?;
        self.refresh_tokens_from_store();
        Ok(created)
    }

    pub(crate) fn update_quota_dashboard(
        &self,
        token_id: &str,
        update: &QuotaUpdate,
    ) -> Result<bool, BrokerError> {
        let Some(store) = &self.store else {
            return Err(BrokerError::Store(
                "dashboard quota editing needs the SQLite store (--db);                  with a legacy JSON store, use `quota set` in the CLI"
                    .to_string(),
            ));
        };
        let updated = store.update_quota(token_id, update)?;
        if updated {
            self.refresh_tokens_from_store();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub(crate) fn revoke_token_by_id(&self, id_or_hash: &str) -> bool {
        // A token created via the CLI may not be in this broker's
        // in-memory set yet (0.5s store poll); the store result
        // counts, so the caller does not report 404 for a revoke
        // that actually happened (Wave 6 QC F-REVOKE-404).
        let mut store_revoked = false;
        if let Some(store) = &self.store {
            match store.revoke_token(id_or_hash) {
                Ok(revoked) => store_revoked = revoked,
                Err(e) => {
                    eprintln!("tunnello-broker: WARNING cannot revoke token in store: {e}");
                }
            }
        }
        let removed = {
            let mut tokens = self.tokens.write().unwrap();
            let before = tokens.len();
            tokens.retain(|r| r.id != id_or_hash && r.token_hash != id_or_hash);
            tokens.len() != before
        };
        let mut closed = false;
        {
            let sessions = self.sessions.lock().unwrap();
            for session in sessions.values() {
                if session.token_id == id_or_hash || session.token_hash == id_or_hash {
                    session.request_close();
                    closed = true;
                }
            }
        }
        removed || closed || store_revoked
    }

    pub(crate) fn rotate_token_by_id(
        &self,
        id_or_hash: &str,
    ) -> Result<Option<Token>, BrokerError> {
        let (token_id, new_token) = if let Some(store) = &self.store {
            let Some(record) = store.get_token(id_or_hash)? else {
                return Ok(None);
            };
            if record.is_revoked() {
                return Ok(None);
            }
            match store.rotate_token(&record.id)? {
                Some(token) => (record.id, token),
                None => return Ok(None),
            }
        } else {
            let tokens = self.tokens.read().unwrap();
            let Some(record) = tokens
                .iter()
                .find(|r| (r.id == id_or_hash || r.token_hash == id_or_hash) && !r.is_revoked())
            else {
                return Ok(None);
            };
            (record.id.clone(), tunnello_proto::generate_token())
        };
        {
            let mut tokens = self.tokens.write().unwrap();
            for record in tokens.iter_mut() {
                if record.id == token_id {
                    record.token_hash = hash_token(&new_token);
                }
            }
        }
        {
            let sessions = self.sessions.lock().unwrap();
            for session in sessions.values() {
                if session.token_id == token_id {
                    session.request_close();
                }
            }
        }
        Ok(Some(new_token))
    }

    pub(crate) fn replace_tokens_state(&self, records: Vec<TokenRecord>) {
        let now = now_unix_secs();
        let removed_ids: Vec<String> = {
            let mut tokens = self.tokens.write().unwrap();
            let removed: Vec<String> = tokens
                .iter()
                .filter(|old| {
                    !records.iter().any(|new| {
                        new.id == old.id
                            && new.token_hash == old.token_hash
                            && !new.is_expired_at(now)
                            && !new.is_revoked()
                            && !new.account_suspended
                    })
                })
                .map(|old| old.id.clone())
                .collect();
            *tokens = records;
            removed
        };
        {
            let tokens = self.tokens.read().unwrap();
            for record in tokens.iter() {
                let effective = effective_limits(&self.limits, &record.limits);
                self.quota.refresh(record, effective);
            }
        }
        if !removed_ids.is_empty() {
            let sessions = self.sessions.lock().unwrap();
            for session in sessions.values() {
                if removed_ids.contains(&session.token_id) {
                    session.request_close();
                }
            }
        }
    }

    /// Identity-free quota usage for doctor/metrics: used vs limit
    /// only, built from the store when present, else from runtimes.
    fn quota_usage_vec(&self) -> Vec<QuotaUsage> {
        let records = self.token_records(false).unwrap_or_default();
        let usage = self.usage_map();
        records
            .iter()
            .map(|r| QuotaUsage {
                used_bytes: usage.get(&r.id).map(|u| u.total()).unwrap_or(0),
                limit_bytes: r.limits.monthly_bytes,
            })
            .collect()
    }

    /// Non-queueing quota usage (lab.25): `None` when the store
    /// connection mutex is contended. Limits come from the
    /// in-memory token set (kept current by the serve poll and
    /// auth reload); usage rows are a try-read.
    fn quota_usage_vec_try(&self) -> Option<Vec<QuotaUsage>> {
        let usage = match &self.store {
            Some(store) => {
                let period = utc_period(now_unix_secs());
                match store.try_list_usage(&period)? {
                    Ok(rows) => rows.into_iter().collect::<HashMap<String, Usage>>(),
                    Err(_) => HashMap::new(),
                }
            }
            None => HashMap::new(),
        };
        let tokens = self.tokens.read().unwrap();
        Some(
            tokens
                .iter()
                .filter(|r| !r.is_revoked())
                .map(|r| QuotaUsage {
                    used_bytes: usage.get(&r.id).map(|u| u.total()).unwrap_or(0),
                    limit_bytes: r.limits.monthly_bytes,
                })
                .collect(),
        )
    }

    /// Quota usage for a metrics/doctor scrape (lab.25 bounded
    /// wait, snapshot reader lab.26): fresh cache (<1 s) as-is;
    /// older cache refreshes inline only by try-read — through
    /// the WAL snapshot, so committed usage (including a newly
    /// exhausted account) shows even while the writer is hung.
    /// Only when the snapshot cannot be read does the scrape
    /// serve the stale cache (counted, doctor names it) with one
    /// gated background refresh to catch up. A scrape therefore
    /// never queues behind a hung store (measured 9.6 s before).
    /// With no cache yet and an unreadable snapshot it returns
    /// an empty stale result rather than inventing numbers.
    fn quota_usage_cached(self: &Arc<Self>) -> (Vec<QuotaUsage>, bool) {
        const QUOTA_CACHE_TTL: Duration = Duration::from_secs(1);
        {
            let cache = self.quota_cache.lock().unwrap();
            if let Some((at, usage)) = &*cache {
                if at.elapsed() < QUOTA_CACHE_TTL {
                    return (usage.clone(), false);
                }
            }
        }
        if let Some(usage) = self.quota_usage_vec_try() {
            *self.quota_cache.lock().unwrap() = Some((std::time::Instant::now(), usage.clone()));
            return (usage, false);
        }
        self.metrics.inc_quota_stale();
        self.spawn_quota_refresh();
        let cache = self.quota_cache.lock().unwrap();
        match &*cache {
            Some((_, usage)) => (usage.clone(), true),
            None => (Vec::new(), true),
        }
    }

    /// One gated background quota refresh (lab.25): a plain
    /// thread (scrapes also arrive off-runtime, e.g. dashboard
    /// and handle calls) holding a gate permit obtained by
    /// try-acquire — if the gate is saturated the refresh is
    /// skipped and the next stale scrape retries, so blocking
    /// threads stay bounded by the gate either way.
    fn spawn_quota_refresh(self: &Arc<Self>) {
        if self.quota_refresh_running.swap(true, Ordering::SeqCst) {
            return;
        }
        let state = self.clone();
        let spawned = std::thread::Builder::new()
            .name("tunnello-quota-refresh".to_string())
            .spawn(move || {
                if let Ok(_gate_permit) = state.admission_semaphore.clone().try_acquire_owned() {
                    let usage = state.quota_usage_vec();
                    *state.quota_cache.lock().unwrap() = Some((std::time::Instant::now(), usage));
                }
                state.quota_refresh_running.store(false, Ordering::SeqCst);
            });
        if spawned.is_err() {
            self.quota_refresh_running.store(false, Ordering::SeqCst);
            self.metrics.inc_store_task_failure();
        }
    }

    /// Handshake-pool occupancy + storm counters for
    /// metrics/doctor (lab.24 lane A). Atomics/semaphore only —
    /// never touches the store, so it stays readable while the
    /// store is the thing that is hung.
    pub(crate) fn handshake_pool_status(&self) -> HandshakePoolStatus {
        let available = self.handshake_semaphore.available_permits();
        let gate_available = self.admission_semaphore.available_permits();
        HandshakePoolStatus {
            capacity: self.handshake_pool_capacity as u64,
            in_use: self.handshake_pool_capacity.saturating_sub(available) as u64,
            rejected_total: self.metrics.handshake_pool_rejected_total(),
            admission_timeouts_total: self.metrics.handshake_admission_timeouts_total(),
            admission_gate_capacity: self.admission_gate_capacity as u64,
            admission_gate_in_use: self.admission_gate_capacity.saturating_sub(gate_available)
                as u64,
            auth_reload_deferred_total: self.metrics.auth_reload_deferred_total(),
            quota_stale_total: self.metrics.quota_stale_total(),
        }
    }

    pub(crate) fn doctor_report(self: &Arc<Self>) -> DoctorReport {
        let (usage, quota_stale) = self.quota_usage_cached();
        run_doctor(&DoctorInputs {
            now_unix: now_unix_secs(),
            // Worst (soonest-expiring) serving certificate across all
            // TLS listeners; thresholds 45/14/3 days.
            cert: self.cert_watch.worst_window(),
            cert_expected: self.tls_configured,
            cert_reload_error: self.cert_watch.any_reload_error(),
            quota: &usage,
            quota_stale,
            store: if self.store.is_some() {
                StoreStatus::Ok
            } else {
                StoreStatus::Degraded
            },
            handshake_pool: Some(self.handshake_pool_status()),
            clock_offset_seconds: None,
            disk: None,
            thresholds: DoctorThresholds::default(),
        })
    }

    /// Refresh gauges from live state before a metrics/health render
    /// or dashboard page, so exposition can never drift from reality.
    pub(crate) fn refresh_obs(self: &Arc<Self>) {
        // Pool + gate gauges first: semaphore/atomics only, so a
        // scrape still records saturation while the store is the
        // thing that is hung (lab.24 lane A, lab.25 gate).
        let pool = self.handshake_pool_status();
        self.metrics.set_handshake_pool(pool.capacity, pool.in_use);
        self.metrics
            .set_admission_gate(pool.admission_gate_capacity, pool.admission_gate_in_use);
        // Guard-map + mock-mail outbox process counters
        // (lab.29 lane E integrator) live in their modules;
        // sync the totals in at scrape time.
        let (guard_evicted, guard_fail_closed) = crate::portal::guard_map_counters();
        self.metrics
            .set_guard_map_counters(guard_evicted, guard_fail_closed);
        let (_, _, mail_dropped, mail_rotation) = crate::mail::outbox_totals();
        self.metrics
            .set_mail_outbox_counters(mail_rotation, mail_dropped);
        let public_available = self.public_semaphore.available_permits();
        self.metrics.set_public_pool(
            self.public_pool_capacity as u64,
            self.public_pool_capacity.saturating_sub(public_available) as u64,
        );
        let stats = self.stats_snapshot();
        self.metrics.set_active_sessions(stats.sessions as u64);
        // Quota from the bounded-wait cache (lab.25): a scrape
        // never queues behind a hung store; stale counts are
        // served and counted until the background refresh lands.
        let (usage, _quota_stale) = self.quota_usage_cached();
        let counts = quota_counts(&usage, &DoctorThresholds::default());
        self.metrics
            .set_quota_accounts(counts.ok, counts.warning, counts.exhausted);
        // Certificate expiry gauge = worst serving cert; health is
        // Pass only with >=45 days and no rejected reload, Warn inside
        // 45 days or after a rejected reload, Fail once expired or
        // not yet valid (readiness must not go red at 14 days while
        // the cert still works — doctor/alerts carry that tier).
        match self.cert_watch.worst_window() {
            Some(window) => {
                let now = now_unix_secs();
                self.metrics
                    .set_cert_expiry_seconds(window.not_after_unix - now);
                self.metrics
                    .set_cert_generation(self.cert_watch.generation_total());
                // Per-slot ack gauge (lab.17 lane B): custom slots
                // by configuration-order index, never by domain;
                // the metrics module caps cardinality fail-closed.
                for (slot, generation) in self.cert_watch.slot_generations() {
                    self.metrics.set_cert_slot_generation(slot, generation);
                }
                let tier = cert_watch::expiry_tier(window, now);
                self.health.set_check(
                    CheckId::Cert,
                    match tier {
                        cert_watch::ExpiryTier::Expired | cert_watch::ExpiryTier::NotYetValid => {
                            HealthCheckStatus::Fail
                        }
                        cert_watch::ExpiryTier::Ok if !self.cert_watch.any_reload_error() => {
                            HealthCheckStatus::Pass
                        }
                        _ => HealthCheckStatus::Warn,
                    },
                );
            }
            None => {
                self.health
                    .set_check(CheckId::Cert, HealthCheckStatus::Warn);
            }
        }
        self.health.set_check(
            CheckId::Quota,
            if counts.exhausted > 0 {
                HealthCheckStatus::Warn
            } else {
                HealthCheckStatus::Pass
            },
        );
        self.metrics.set_ready(self.health.ready());
    }

    // -- Custom domains -------------------------------------------------

    /// Resolver for ownership/ACME checks: injected, or the system
    /// resolver built lazily from `/etc/resolv.conf`.
    pub(crate) fn resolver(&self) -> Result<Arc<dyn DnsResolver>, BrokerError> {
        match &self.dns_resolver {
            Some(resolver) => Ok(resolver.clone()),
            None => SystemDnsResolver::from_resolv_conf()
                .map(|r| Arc::new(r) as Arc<dyn DnsResolver>)
                .map_err(|e| BrokerError::Store(format!("custom domain: {e}"))),
        }
    }

    fn require_store(&self) -> Result<&TokenStore, BrokerError> {
        self.store.as_ref().ok_or_else(|| {
            BrokerError::Store(
                "custom domains need the SQLite store (--db); \
                 with a legacy JSON store there is nowhere to keep domain state"
                    .to_string(),
            )
        })
    }

    /// Reload the routing + HTTP-01 challenge caches from the store.
    /// Returns the number of verified domains now routing. A store
    /// error keeps the previous cache (loud log, never a silent
    /// widening or narrowing) except at startup, where the caller
    /// treats the error as fatal.
    pub(crate) fn refresh_custom_domains(&self) -> Result<usize, BrokerError> {
        let Some(store) = &self.store else {
            return Ok(0);
        };
        let verified = store.list_verified_domains()?;
        let challenges = store.list_http01_challenges()?;
        let now = now_unix_secs();
        let count = verified.len();
        *self.custom_domains.write().unwrap() = verified.into_iter().collect();
        *self.acme_http01.write().unwrap() = challenges
            .into_iter()
            .filter(|(_, _, _, expires_at)| *expires_at > now)
            .map(|(token, domain, key_auth, expires_at)| (token, (domain, key_auth, expires_at)))
            .collect();
        Ok(count)
    }

    pub(crate) fn custom_domain_list(
        &self,
        include_revoked: bool,
    ) -> Result<Vec<CustomDomain>, BrokerError> {
        self.require_store()?.list_domains(None, include_revoked)
    }

    pub(crate) fn register_domain(
        &self,
        token_id: &str,
        domain: &str,
        method: VerificationMethod,
    ) -> Result<CustomDomain, BrokerError> {
        let row =
            self.require_store()?
                .register_domain(token_id, domain, method, &self.base_domain)?;
        let _ = self.refresh_custom_domains();
        Ok(row)
    }

    pub(crate) fn verify_domain(
        &self,
        token_id: &str,
        domain: &str,
    ) -> Result<CustomDomain, BrokerError> {
        let resolver = self.resolver()?;
        let row = self.require_store()?.verify_domain(
            token_id,
            domain,
            &self.base_domain,
            resolver.as_ref(),
        )?;
        let _ = self.refresh_custom_domains();
        Ok(row)
    }

    /// One automatic re-verification sweep at `now`, then refresh
    /// the routing cache so a freeze/recovery takes effect
    /// immediately on this broker (peer brokers pick it up on
    /// their poll). Blocking resolver calls — keep off async
    /// workers. The lease worker id is this broker's HA identity,
    /// unique per process, so peer sweeps skip claimed domains.
    pub(crate) fn reverify_due_domains_at(&self, now: i64) -> Result<ReverifyReport, BrokerError> {
        let resolver = self.resolver()?;
        let report = self.require_store()?.reverify_due_domains_at(
            now,
            &self.base_domain,
            resolver.as_ref(),
            &self.broker_id,
            REVERIFY_BATCH,
        )?;
        let _ = self.refresh_custom_domains();
        Ok(report)
    }

    pub(crate) fn revoke_domain(&self, token_id: &str, domain: &str) -> Result<bool, BrokerError> {
        let done = self.require_store()?.revoke_domain(token_id, domain)?;
        if done {
            // Routing closes immediately, not at the next poll.
            let _ = self.refresh_custom_domains();
        }
        Ok(done)
    }

    pub(crate) fn begin_acme_mock(
        &self,
        token_id: &str,
        domain: &str,
        challenge_type: AcmeChallengeType,
    ) -> Result<AcmeChallenge, BrokerError> {
        let challenge = self
            .require_store()?
            .begin_acme_mock(token_id, domain, challenge_type)?;
        let _ = self.refresh_custom_domains();
        Ok(challenge)
    }

    pub(crate) fn complete_acme_mock(
        &self,
        token_id: &str,
        domain: &str,
    ) -> Result<CustomDomain, BrokerError> {
        let resolver = self.resolver()?;
        let result = self.require_store()?.complete_acme_mock(
            token_id,
            domain,
            resolver.as_ref(),
            self.acme_http_fetcher.as_deref(),
        );
        let _ = self.refresh_custom_domains();
        result
    }

    /// Owning token id for a verified custom domain host, if routing
    /// is open for it. Exact match only — no wildcard inheritance.
    fn custom_domain_owner(&self, host: &str) -> Option<String> {
        self.custom_domains.read().unwrap().get(host).cloned()
    }

    /// True when `host` is a verified, non-frozen custom domain
    /// whose owning token is still active with HTTP scope. This is
    /// the single gate shared by HTTP routing and by SNI
    /// certificate selection, so a domain that stops routing also
    /// stops being presented its certificate at the next handshake.
    fn custom_domain_routable(&self, host: &str) -> bool {
        let Some(token_id) = self.custom_domain_owner(host) else {
            return false;
        };
        let now = now_unix_secs();
        self.tokens.read().unwrap().iter().any(|record| {
            record.id == token_id
                && !record.is_revoked()
                && !record.account_suspended
                && !record.is_expired_at(now)
                && record.scopes.contains(&TunnelKind::Http)
        })
    }

    /// Key authorization for a mock HTTP-01 challenge token, only
    /// when the request host is exactly the bound domain and the
    /// challenge has not expired (host-spoofing guard).
    fn acme_http01_response(&self, token: &str, host: &str) -> Option<String> {
        let challenges = self.acme_http01.read().unwrap();
        let (domain, key_auth, expires_at) = challenges.get(token)?;
        if domain == host && now_unix_secs() < *expires_at {
            Some(key_auth.clone())
        } else {
            None
        }
    }

    fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }
}

pub struct BrokerHandle {
    ws_addr: SocketAddr,
    http_addr: SocketAddr,
    https_addr: Option<SocketAddr>,
    admin_addr: Option<SocketAddr>,
    state: Arc<BrokerState>,
    /// Dashboard auth state, when the dashboard is enabled. Held so
    /// a role/permission change can revoke every admin session.
    dashboard: Option<Arc<dashboard::DashboardState>>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    shut_down: AtomicBool,
}

impl BrokerHandle {
    pub fn ws_addr(&self) -> SocketAddr {
        self.ws_addr
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    /// Public HTTPS (SNI) listener address, when configured.
    pub fn https_addr(&self) -> Option<SocketAddr> {
        self.https_addr
    }

    /// Wave 6 HA identity of this broker in the shared store.
    pub fn broker_id(&self) -> &str {
        &self.state.broker_id
    }

    /// Dashboard/metrics listener address, when configured.
    pub fn admin_addr(&self) -> Option<SocketAddr> {
        self.admin_addr
    }

    /// Revoke every dashboard admin session at once (full and
    /// MFA-pending) and return how many were dropped. Call this
    /// whenever the operator's role/permissions change outside the
    /// dashboard's own user management, so a session minted under
    /// the old role cannot outlive it. No-op (0) without a dashboard.
    pub fn revoke_all_admin_sessions(&self) -> usize {
        self.dashboard
            .as_ref()
            .map(|dash| dash.revoke_all_sessions())
            .unwrap_or(0)
    }

    /// Live tunnel sessions (dashboard Tunnel screen data).
    pub fn sessions(&self) -> Vec<SessionInfo> {
        self.state.session_infos()
    }

    /// Aggregate metrics snapshot (no tenant identity).
    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        self.state.refresh_obs();
        self.state.metrics.snapshot()
    }

    /// Serving TLS certificates: validity windows and hot-reload
    /// outcomes per slot id (custom slots numbered by configuration
    /// order, no hostname). Empty without TLS.
    pub fn cert_status(&self) -> Vec<CertStatusInfo> {
        self.state.cert_watch.statuses()
    }

    /// Reload every TLS certificate slot from disk now (the SIGHUP
    /// path): no poll wait, same parse/key-match/validity/SAN
    /// validation, fail-closed — a rejected candidate keeps the
    /// previous certificate serving and open connections are never
    /// touched. Returns the per-slot ack (unchanged / reloaded /
    /// rejected + serving generation). Blocking file IO; async
    /// callers run it on a blocking thread.
    pub fn reload_certs_now(&self) -> CertReloadReport {
        let report = self.state.cert_watch.reload_now(now_unix_secs());
        for slot in &report.slots {
            match slot.outcome {
                CertReloadOutcome::Reloaded => self.state.metrics.inc_cert_reload(true),
                CertReloadOutcome::Rejected => self.state.metrics.inc_cert_reload(false),
                CertReloadOutcome::Unchanged => {}
            }
        }
        self.state.refresh_obs();
        report
    }

    /// Doctor report over live state (cert expiry tiers 45/14/3
    /// days, quota, store). Same report the dashboard renders.
    pub fn doctor_report(&self) -> DoctorReport {
        self.state.refresh_obs();
        self.state.doctor_report()
    }

    /// Leak-free health body (fixed check names + statuses only).
    pub fn health_body(&self) -> HealthBody {
        self.state.refresh_obs();
        self.state.health.body()
    }

    pub fn session_count(&self) -> usize {
        self.state.session_count()
    }

    pub fn stats(&self) -> BrokerStats {
        self.state.stats_snapshot()
    }

    /// Revoke a token by id or full hash: the record is removed (future
    /// upgrades fail with 401) and any live session using it is closed
    /// immediately. Returns true if a record or a live session matched.
    /// Per-token quota snapshot (sessions/streams/bandwidth/month meter),
    /// or `None` if the token has no runtime yet in this process.
    pub fn quota_snapshot(&self, token_id: &str) -> Option<TokenQuotaSnapshot> {
        self.state.quota.snapshot(token_id)
    }

    /// Snapshots for every token with a runtime in this process.
    pub fn quota_snapshots(&self) -> Vec<TokenQuotaSnapshot> {
        self.state.quota.snapshots()
    }

    pub fn revoke_token(&self, id_or_hash: &str) -> bool {
        let done = self.state.revoke_token_by_id(id_or_hash);
        if done {
            self.state.audit("token_revoke", None, "via=handle");
        }
        done
    }

    /// Rotate a token's secret and close its live sessions immediately.
    /// With a store attached the rotation persists there first (usage and
    /// quota history keep the same token id); otherwise it is in-memory
    /// only. Returns the new raw token exactly once, or `Ok(None)` when
    /// no active token matched. The old secret stops authenticating as
    /// soon as this returns.
    pub fn rotate_token(&self, id_or_hash: &str) -> Result<Option<Token>, BrokerError> {
        let rotated = self.state.rotate_token_by_id(id_or_hash)?;
        if rotated.is_some() {
            self.state.audit("token_rotate", None, "via=handle");
        }
        Ok(rotated)
    }

    /// Replace the token set (e.g. after the operator edited the store file
    /// with the CLI). Sessions whose token disappeared **or is now expired**
    /// are closed immediately, so `token revoke` against a running broker
    /// takes effect on the next reload, not at some cache expiry (SEC-04).
    pub fn replace_tokens(&self, records: Vec<TokenRecord>) {
        self.state.replace_tokens_state(records);
    }

    /// Full token-store loads triggered by authentication misses
    /// (lab.20 lane C). Version-gated and single-flight: guessing
    /// against an unchanged store does not grow this counter.
    pub fn auth_token_reload_loads(&self) -> u64 {
        self.state.auth_reload.lock().unwrap().loads
    }

    /// Reload verified custom-domain routing (and mock HTTP-01
    /// challenges) from the store. The CLI serve loop calls this on
    /// its poll tick so `domain add/verify/remove` against a running
    /// broker takes effect within one interval; dashboard actions
    /// refresh immediately. Returns verified domains now routing.
    pub fn refresh_custom_domains(&self) -> Result<usize, BrokerError> {
        self.state.refresh_custom_domains()
    }

    /// All custom domains (operator view), revoked included on ask.
    pub fn custom_domains(&self, include_revoked: bool) -> Result<Vec<CustomDomain>, BrokerError> {
        self.state.custom_domain_list(include_revoked)
    }

    /// Register a custom domain for a token (pending ownership
    /// proof). See `TokenStore::register_domain` for the
    /// anti-takeover rules.
    pub fn register_domain(
        &self,
        token_id: &str,
        domain: &str,
        method: VerificationMethod,
    ) -> Result<CustomDomain, BrokerError> {
        self.state.register_domain(token_id, domain, method)
    }

    /// Run the DNS ownership check for a domain (blocking resolver
    /// call — keep it off async workers).
    pub fn verify_domain(&self, token_id: &str, domain: &str) -> Result<CustomDomain, BrokerError> {
        self.state.verify_domain(token_id, domain)
    }

    /// Run one automatic re-verification sweep now (the background
    /// task does this on `domain_reverify_tick`; this is for
    /// operator/test triggering). Blocking — keep off async
    /// workers. Returns counts only, no customer identity.
    pub fn reverify_due_domains(&self) -> Result<ReverifyReport, BrokerError> {
        self.state.reverify_due_domains_at(now_unix_secs())
    }

    /// Same sweep with an explicit clock (tests, operator replay).
    pub fn reverify_due_domains_at(&self, now: i64) -> Result<ReverifyReport, BrokerError> {
        self.state.reverify_due_domains_at(now)
    }

    /// Revoke a custom domain: routing closes immediately.
    pub fn revoke_domain(&self, token_id: &str, domain: &str) -> Result<bool, BrokerError> {
        self.state.revoke_domain(token_id, domain)
    }

    /// Begin a mock ACME challenge (no CA, no real certificate).
    pub fn begin_acme_mock(
        &self,
        token_id: &str,
        domain: &str,
        challenge_type: AcmeChallengeType,
    ) -> Result<AcmeChallenge, BrokerError> {
        self.state.begin_acme_mock(token_id, domain, challenge_type)
    }

    /// Complete a mock ACME challenge; success stamps
    /// `issued_mock`, never a real certificate.
    pub fn complete_acme_mock(
        &self,
        token_id: &str,
        domain: &str,
    ) -> Result<CustomDomain, BrokerError> {
        self.state.complete_acme_mock(token_id, domain)
    }

    /// Aggregate anomaly counters (counts by kind only).
    pub fn anomaly_snapshot(&self) -> AnomalySnapshot {
        self.state.anomaly.snapshot()
    }

    /// Hosted accounts (requires the SQLite store).
    pub fn accounts(&self) -> Result<Vec<Account>, BrokerError> {
        self.state.account_list()
    }

    pub fn create_account(
        &self,
        label: &str,
        monthly_bytes: Option<u64>,
        max_sessions: Option<u32>,
    ) -> Result<Account, BrokerError> {
        self.state
            .create_account(label, monthly_bytes, max_sessions)
    }

    /// Suspend an account and close its live sessions immediately.
    pub fn suspend_account(
        &self,
        id_or_label: &str,
        reason: &str,
    ) -> Result<Option<Account>, BrokerError> {
        self.state
            .set_account_status(id_or_label, AccountStatus::Suspended, Some(reason))
    }

    pub fn reactivate_account(&self, id_or_label: &str) -> Result<Option<Account>, BrokerError> {
        self.state
            .set_account_status(id_or_label, AccountStatus::Active, None)
    }

    pub fn abuse_reports(
        &self,
        status: Option<ReportStatus>,
        limit: usize,
    ) -> Result<Vec<AbuseReport>, BrokerError> {
        self.state.abuse_report_list(status, limit)
    }

    pub fn create_abuse_report(
        &self,
        kind: ReportTargetKind,
        target_ref: &str,
        category: &str,
        detail: &str,
    ) -> Result<AbuseReport, BrokerError> {
        self.state
            .create_abuse_report(kind, target_ref, category, detail)
    }

    /// Takedown by slug/token/domain/account; live sessions of the
    /// affected tokens close before this returns.
    pub fn takedown(
        &self,
        kind: ReportTargetKind,
        target_ref: &str,
        reason: &str,
        report_id: Option<&str>,
    ) -> Result<TakedownOutcome, BrokerError> {
        self.state.takedown(kind, target_ref, reason, report_id)
    }

    /// Stop listeners, close all sessions and drain their connection
    /// tasks. Idempotent.
    ///
    /// Shutdown does not return until every connection task has run its
    /// cleanup — releasing its slug into the freeze table and persisting
    /// it — so a broker restarted immediately afterwards still refuses a
    /// different token for a just-released slug (SEC-10). Returning early
    /// raced that cleanup: the freeze file already existed (created empty
    /// at claim time) while the freeze entry itself was not yet on disk.
    /// Second termination signal during drain: cut the
    /// current phase now. Final cleanup in `shutdown` still
    /// runs exactly once (its swap guard); cut tasks are
    /// counted/logged by the drain phases.
    pub fn force_shutdown(&self) {
        self.state.force_drain.store(true, Ordering::SeqCst);
    }

    pub async fn shutdown(&self) {
        if self.shut_down.swap(true, Ordering::SeqCst) {
            return;
        }
        // No new slug claims from here on; connections still handshaking
        // abort, live sessions are closed below.
        self.state.shutting_down.store(true, Ordering::SeqCst);
        let _ = self.state.health.begin_drain();
        self.state.metrics.set_ready(false);
        let _ = self.shutdown_tx.send(true);
        let close_sessions = |state: &BrokerState| {
            let sessions = state.sessions.lock().unwrap();
            for session in sessions.values() {
                session.request_close();
            }
        };
        close_sessions(&self.state);
        let tasks: Vec<JoinHandle<()>> = {
            let mut guard = self.tasks.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        for task in &tasks {
            task.abort();
        }
        let cut =
            drain_tasks_bounded(tasks, LISTENER_DRAIN_DEADLINE, &self.state.force_drain).await;
        if cut > 0 {
            self.state.metrics.inc_shutdown_drain_cut(cut as u64);
            eprintln!(
                "tunnello-broker: WARNING shutdown cut {cut} listener task(s) at drain deadline"
            );
        }
        // Accept loops are dead, so no new connection tasks can spawn.
        // Close again for any session that registered while the loops
        // were stopping (a session registering after this sweep sees
        // `shutting_down` and closes itself), then drain every
        // connection task. Each is bounded: handshake/Hello abort on the
        // shutdown signal, the session loop breaks on request_close, and
        // the writer flush is time-boxed in the connection handler.
        close_sessions(&self.state);
        let mut drain_tasks: Vec<JoinHandle<()>> = {
            let mut guard = self.state.conn_tasks.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        {
            let mut guard = self.state.relay_tasks.lock().unwrap();
            drain_tasks.extend(std::mem::take(&mut *guard));
        }
        let cut = drain_tasks_bounded(drain_tasks, CONN_DRAIN_GRACE, &self.state.force_drain).await;
        if cut > 0 {
            self.state.metrics.inc_shutdown_drain_cut(cut as u64);
            eprintln!(
                "tunnello-broker: WARNING shutdown cut {cut} connection/relay task(s) after drain grace"
            );
        }
        // Cut-task sweep (lab.30 lane F): connection tasks cut
        // at the grace deadline may never run cleanup, so any
        // slug still claimed in the registry is moved to the
        // freeze table here and persisted by the final persist
        // below. Sessions still mapped are closed and unmapped.
        // A detached blocking cleanup that lands later finds
        // its slug already frozen (release is then a no-op).
        // Lab.37 lane F: a mapped session whose cleanup never
        // started (conn task cut before `cleanup_session`) is
        // handed to the rescue phase below instead of losing
        // its lease release, quota flush and `session_close`:
        // winning `claim_cleanup` here means the conn task's
        // own cleanup can no longer run, so the fast part and
        // the pending registration happen here and rescue
        // lands the blocking half exactly once (open<close via
        // the same settled wait). A session whose cleanup
        // already claimed is left to that cleanup + its own
        // pending registration (lab.35/36).
        {
            let remaining: Vec<Arc<SessionHandle>> = {
                let mut sessions = self.state.sessions.lock().unwrap();
                sessions.drain().map(|(_, session)| session).collect()
            };
            for session in &remaining {
                session.request_close();
                // Atomic claim + register, same invariant as
                // `cleanup_session` (lab.38 lane F): claimed
                // implies registered, so the rescue take below
                // can never pass a claimed cleanup by. A claim
                // lost here means the conn task's cleanup
                // claimed first — and registered atomically
                // with that claim, so rescue still sees it.
                let claimed = {
                    let mut pending = self.state.pending_cleanups.lock().unwrap();
                    if session.claim_cleanup() {
                        let release_quota = session.release_quota_once();
                        pending.push((session.clone(), release_quota));
                        Some(release_quota)
                    } else {
                        None
                    }
                };
                if let Some(release_quota) = claimed {
                    session.signal_shutdown();
                    session.close_all_streams();
                    if release_quota {
                        self.state.metrics.session_closed();
                    }
                }
            }
            let swept = self.state.registry.lock().unwrap().release_all_to_freeze();
            if swept > 0 {
                eprintln!(
                    "tunnello-broker: WARNING shutdown swept {swept} slug claim(s) into freeze after drain cut"
                );
            }
        }
        // Cleanup rescue phase (lab.35 lane F): a cleanup cut
        // while queued behind the admission gate never runs
        // its blocking half (lease release, quota flush,
        // `session_close`) — the aborted future is dropped
        // before spawn_blocking. Shutdown lands it here,
        // exactly once via the session's blocking-cleanup
        // claim (an in-flight blocking half keeps ownership
        // and lands late as before). Lab.36 lane F: a cleanup
        // cut while still waiting for the `session_open`
        // audit attempt is rescued too — rescue awaits the
        // same settled flag cleanup was waiting on, then
        // claims, so close still cannot overtake open and
        // the claim still lands the blocking half exactly
        // once against a cleanup that was never cut. Settled
        // cleanups go first so one hung open attempt cannot
        // delay rescues that are ready to land. One bounded
        // deadline for all rescues together (waiting +
        // landing); past it the rescue task stays detached
        // and lands on store recovery if the process stays
        // alive. Force (second signal) spawns without
        // awaiting.
        {
            let pending: Vec<(Arc<SessionHandle>, bool)> = {
                let mut guard = self.state.pending_cleanups.lock().unwrap();
                std::mem::take(&mut *guard)
            };
            if !pending.is_empty() {
                let total = pending.len();
                let state = self.state.clone();
                let rescue = tokio::spawn(async move {
                    let (settled, unsettled): (Vec<_>, Vec<_>) = pending
                        .into_iter()
                        .partition(|(session, _)| session.open_audit_settled());
                    let mut rescued = 0usize;
                    for (session, release_quota) in settled.into_iter().chain(unsettled) {
                        session.wait_open_audit_settled().await;
                        if !session.claim_blocking_cleanup() {
                            continue;
                        }
                        let blocking_state = state.clone();
                        let joined = tokio::task::spawn_blocking(move || {
                            cleanup_session_blocking(&blocking_state, &session, release_quota);
                        })
                        .await;
                        if joined.is_ok() {
                            rescued += 1;
                        } else {
                            state.metrics.inc_store_task_failure();
                            eprintln!(
                                "tunnello-broker: WARNING rescued cleanup task failed; lease expiry bounds any residue"
                            );
                        }
                    }
                    rescued
                });
                let deadline = if self.state.force_drain.load(Ordering::SeqCst) {
                    Duration::ZERO
                } else {
                    CLEANUP_RESCUE_DEADLINE
                };
                match tokio::time::timeout(deadline, rescue).await {
                    Ok(Ok(rescued)) if rescued > 0 => {
                        eprintln!(
                            "tunnello-broker: WARNING shutdown rescued {rescued} cut cleanup(s) (lease/quota/session_close landed by shutdown)"
                        );
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) => {
                        self.state.metrics.inc_store_task_failure();
                        eprintln!(
                            "tunnello-broker: WARNING cleanup rescue task failed; lease expiry bounds any residue"
                        );
                    }
                    Err(_) => {
                        self.state.metrics.inc_store_task_failure();
                        eprintln!(
                            "tunnello-broker: WARNING cleanup rescue of {total} pending cleanup(s) exceeded drain deadline; detached rescue may still land on store recovery"
                        );
                    }
                }
            }
        }
        // Refusal-audit flush phase: bounded wait for the
        // gated worker, then the remainder is counted
        // dropped so emitted = written + coalesced + dropped
        // holds at exit. Force (second signal) skips the wait.
        let audit_start = std::time::Instant::now();
        while !self.state.refusal_audit.is_idle()
            && audit_start.elapsed() < AUDIT_FLUSH_DEADLINE
            && !self.state.force_drain.load(Ordering::SeqCst)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let audit_dropped = self.state.refusal_audit.close_count_dropped();
        if audit_dropped > 0 {
            self.state
                .metrics
                .inc_refusal_audit_dropped_by(audit_dropped);
            eprintln!(
                "tunnello-broker: WARNING shutdown counted {audit_dropped} refusal-audit event(s) dropped at drain deadline"
            );
        }
        let _ = self.state.health.mark_stopped();
        self.state.metrics.set_up(false);
        self.state.metrics.set_ready(false);
        // Final persist: the freeze file now reflects the registry even
        // if a session's own cleanup persist was the one that failed
        // transiently. Bounded (lab.30 lane F): the file write lands
        // first; a hung store merge behind it must not stretch the
        // drain past the phase budget. A timeout is logged/counted,
        // never silent, and the detached persist may still land.
        {
            let state = self.state.clone();
            let persist = tokio::task::spawn_blocking(move || state.persist_slug_freeze());
            if tokio::time::timeout(FINAL_PERSIST_DEADLINE, persist)
                .await
                .is_err()
            {
                self.state.metrics.inc_store_task_failure();
                eprintln!(
                    "tunnello-broker: WARNING final slug-freeze persist exceeded drain deadline; freeze file write was attempted first"
                );
            }
        }
    }
}

fn effective_limits(config: &Limits, token: &Limits) -> Limits {
    fn min_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
        match (a, b) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        }
    }
    let bandwidth_bps = min_opt(config.bandwidth_bps, token.bandwidth_bps);
    let mut initial_window = config.initial_window.min(token.initial_window);
    if let Some(bps) = bandwidth_bps {
        // Bound the un-metered initial burst: with a cap set, the credit
        // window shrinks to the bucket burst (advertised in HelloAck, so
        // the client enforces the same window on its side).
        initial_window = initial_window.min(bandwidth::burst_bytes(bps) as u32);
    }
    Limits {
        max_streams: config.max_streams.min(token.max_streams),
        max_tunnels: config.max_tunnels.min(token.max_tunnels),
        bandwidth_bps,
        monthly_bytes: min_opt(config.monthly_bytes, token.monthly_bytes),
        initial_window,
    }
}

fn validate_config(config: &BrokerConfig) -> Result<String, BrokerError> {
    config
        .limits
        .validate()
        .map_err(|e| BrokerError::Config(e.to_string()))?;
    if config.max_sessions == 0 || config.max_sessions > MAX_BROKER_SESSIONS {
        return Err(BrokerError::Config(format!(
            "max_sessions must be within 1..={MAX_BROKER_SESSIONS} \
             (fail-closed, 0 is not unlimited)"
        )));
    }
    if config.max_concurrent_handshakes == 0
        || config.max_concurrent_handshakes > MAX_CONCURRENT_HANDSHAKES
    {
        return Err(BrokerError::Config(format!(
            "max_concurrent_handshakes must be within \
             1..={MAX_CONCURRENT_HANDSHAKES} \
             (fail-closed, 0 is not unlimited)"
        )));
    }
    if config.max_concurrent_admissions == 0
        || config.max_concurrent_admissions > MAX_CONCURRENT_ADMISSIONS
    {
        return Err(BrokerError::Config(format!(
            "max_concurrent_admissions must be within \
             1..={MAX_CONCURRENT_ADMISSIONS} \
             (fail-closed, 0 is not unlimited)"
        )));
    }
    if config.max_public_connections == 0 || config.max_public_connections > MAX_PUBLIC_CONNECTIONS
    {
        return Err(BrokerError::Config(format!(
            "max_public_connections must be within \
             1..={MAX_PUBLIC_CONNECTIONS} \
             (fail-closed, 0 is not unlimited)"
        )));
    }
    if config.public_max_concurrent_per_ip == 0
        || config.public_max_concurrent_per_ip > MAX_PUBLIC_MAX_CONCURRENT_PER_IP
    {
        return Err(BrokerError::Config(format!(
            "public_max_concurrent_per_ip must be within \
             1..={MAX_PUBLIC_MAX_CONCURRENT_PER_IP} \
             (fail-closed, 0 is not unlimited)"
        )));
    }
    if config.public_idle_timeout < MIN_PUBLIC_IDLE_TIMEOUT
        || config.public_idle_timeout > MAX_PUBLIC_IDLE_TIMEOUT
    {
        return Err(BrokerError::Config(
            "public_idle_timeout must be within 10ms..=86400s \
             (fail-closed, 0 does not disable it)"
                .to_string(),
        ));
    }
    if config.slug_freeze > MAX_SLUG_FREEZE {
        return Err(BrokerError::Config(format!(
            "slug_freeze exceeds maximum {} days",
            MAX_SLUG_FREEZE.as_secs() / 86_400
        )));
    }
    if config.udp_idle_timeout < Duration::from_millis(1)
        || config.udp_idle_timeout > Duration::from_secs(300)
    {
        return Err(BrokerError::Config(
            "udp_idle_timeout must be within 1ms..=300s".to_string(),
        ));
    }
    config.udp_limits.validate().map_err(BrokerError::Config)?;
    if config.ping_interval.is_zero()
        || config.pong_deadline.is_zero()
        || config.handshake_timeout.is_zero()
    {
        return Err(BrokerError::Config(
            "ping_interval, pong_deadline and handshake_timeout must be > 0".to_string(),
        ));
    }
    if let Some(dashboard) = &config.dashboard {
        dashboard.validate()?;
    }
    // Expected-name SAN checks (lab.17 lane B) must never be
    // silently inert: names without the slot's TLS pair refuse
    // startup, and malformed names refuse here rather than
    // rejecting every renewal later.
    if !config.ws_tls_expected_names.is_empty() && config.tls.is_none() {
        return Err(BrokerError::Config(
            "ws_tls_expected_names needs the ws TLS pair (tls)".to_string(),
        ));
    }
    cert_watch::normalize_expected_names("ws", &config.ws_tls_expected_names)?;
    match &config.dashboard {
        Some(dashboard) if !dashboard.tls_expected_names.is_empty() && dashboard.tls.is_none() => {
            return Err(BrokerError::Config(
                "dashboard tls_expected_names needs the admin TLS pair (dashboard.tls)".to_string(),
            ));
        }
        Some(dashboard) => {
            cert_watch::normalize_expected_names("admin", &dashboard.tls_expected_names)?;
        }
        None => {}
    }
    config
        .abuse_policy
        .validate()
        .map_err(BrokerError::Config)?;
    if config.extra_blocked_slugs.len() > 10_000 {
        return Err(BrokerError::Config(
            "extra_blocked_slugs exceeds 10000 entries".to_string(),
        ));
    }
    if config.allowed_slugs.len() > 10_000 {
        return Err(BrokerError::Config(
            "allowed_slugs exceeds 10000 entries".to_string(),
        ));
    }
    config.ha.validate()?;
    if let Some(id) = &config.broker_id {
        let ok = (1..=64).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
        if !ok {
            return Err(BrokerError::Config(format!(
                "invalid broker_id {id:?} (1-64 chars of [A-Za-z0-9._-])"
            )));
        }
    }
    if config.domain_reverify_enabled && config.domain_reverify_tick < Duration::from_secs(1) {
        return Err(BrokerError::Config(
            "domain_reverify_tick must be at least 1s when re-verification is enabled".to_string(),
        ));
    }
    if !(1..=MAX_AUDIT_RETENTION_DAYS).contains(&config.audit_retention_days) {
        return Err(BrokerError::Config(format!(
            "audit_retention_days must be within 1..={MAX_AUDIT_RETENTION_DAYS}, got {}",
            config.audit_retention_days
        )));
    }
    let base_domain = config
        .base_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if base_domain.is_empty()
        || !base_domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        || base_domain.starts_with(['-', '.'])
        || base_domain.ends_with(['-', '.'])
        || base_domain.contains("..")
    {
        return Err(BrokerError::Config(format!(
            "invalid base_domain {:?}",
            config.base_domain
        )));
    }
    if config.tls.is_none() && !config.ws_bind.ip().is_loopback() && !config.allow_plain_dev {
        return Err(BrokerError::Config(
            "refusing plain WebSocket on a non-loopback bind without TLS; \
             configure TLS or set allow_plain_dev explicitly for development"
                .to_string(),
        ));
    }
    match (&config.https_bind, &config.https_tls) {
        (Some(_), Some(public)) => {
            if public.custom_certs.len() > MAX_CUSTOM_DOMAIN_CERTS {
                return Err(BrokerError::Config(format!(
                    "https custom_certs exceeds {MAX_CUSTOM_DOMAIN_CERTS} entries"
                )));
            }
            let mut seen = std::collections::HashSet::new();
            for entry in &public.custom_certs {
                // Same rules as domain registration: reserved names
                // and anything overlapping the base-domain space can
                // never hold a custom certificate here.
                let domain = validate_custom_domain(&entry.domain, &base_domain)?;
                if !seen.insert(domain) {
                    return Err(BrokerError::Config(format!(
                        "duplicate https custom cert for {:?}",
                        entry.domain
                    )));
                }
            }
        }
        (None, None) => {}
        _ => {
            return Err(BrokerError::Config(
                "https_bind and https_tls must be configured together".to_string(),
            ));
        }
    }
    let mut ids = std::collections::HashSet::new();
    let mut hashes = std::collections::HashSet::new();
    for record in &config.tokens {
        if record.id.is_empty() || !ids.insert(record.id.clone()) {
            return Err(BrokerError::Config(format!(
                "duplicate or empty token id {:?}",
                record.id
            )));
        }
        let hash_ok = record.token_hash.len() == 64
            && record
                .token_hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !hash_ok || !hashes.insert(record.token_hash.clone()) {
            return Err(BrokerError::Config(
                "token_hash must be a unique 64-char lowercase SHA-256 hex string".to_string(),
            ));
        }
        record
            .limits
            .validate()
            .map_err(|e| BrokerError::Config(e.to_string()))?;
        if record.max_sessions == Some(0) {
            return Err(BrokerError::Config(
                "max_sessions must be > 0 when set (0 is not unlimited)".to_string(),
            ));
        }
        if let Some(slug) = &record.slug {
            // Reserved/invalid fixed slugs are refused at Hello time with a
            // clear slug_unavailable error, so a single bad record does not
            // prevent the broker (and other tenants) from starting.
            let _ = slug;
        }
    }
    Ok(base_domain)
}

fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // One explicit crypto provider: ring, as pinned in the workspace
    // dependencies (SEC-23). Upstream deprecates ring for lacking
    // post-quantum groups; switching providers is a workspace decision.
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Acceptor for a single-certificate listener, resolving through the
/// hot-reload slot so a renewed pair applies to the next handshake.
fn build_tls_acceptor(slot: Arc<cert_watch::CertSlot>) -> Result<TlsAcceptor, BrokerError> {
    let server_config = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| BrokerError::Tls(format!("tls protocol versions: {e}")))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(cert_watch::ReloadableCertResolver::new(slot)));
    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

/// SNI certificate selection for the public HTTPS listener
/// (lab.12). Fail-closed by construction: only the apex and
/// single-label slug names under the base domain get the default
/// (wildcard) certificate, only a currently verified + routable
/// custom domain gets its own certificate, and everything else —
/// no SNI, a foreign name, a multi-label name the wildcard does
/// not cover, an unverified/revoked/frozen custom domain — returns
/// `None`, which aborts the handshake. There is no fallback
/// certificate to leak across tenants. Certificates come from
/// hot-reload slots (lab.13): a renewed pair applies to the next
/// handshake, a rejected candidate keeps the previous pair serving.
struct SniCertResolver {
    base_domain: String,
    default_slot: Arc<cert_watch::CertSlot>,
    custom_slots: HashMap<String, Arc<cert_watch::CertSlot>>,
    state: Arc<BrokerState>,
}

impl std::fmt::Debug for SniCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniCertResolver")
            .field("base_domain", &self.base_domain)
            .field("custom_certs", &self.custom_slots.len())
            .finish_non_exhaustive()
    }
}

impl rustls::server::ResolvesServerCert for SniCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let sni = normalize_hostname(client_hello.server_name()?)?;
        if sni == self.base_domain {
            return Some(self.default_slot.certified_key());
        }
        if let Some(slug) = sni
            .strip_suffix(&format!(".{}", self.base_domain))
            .filter(|slug| !slug.is_empty() && !slug.contains('.'))
        {
            let _ = slug;
            return Some(self.default_slot.certified_key());
        }
        let slot = self.custom_slots.get(&sni)?;
        if self.state.custom_domain_routable(&sni) {
            Some(slot.certified_key())
        } else {
            None
        }
    }
}

fn build_https_acceptor(
    base_domain: &str,
    default_slot: Arc<cert_watch::CertSlot>,
    custom_slots: HashMap<String, Arc<cert_watch::CertSlot>>,
    state: Arc<BrokerState>,
) -> Result<TlsAcceptor, BrokerError> {
    let resolver = Arc::new(SniCertResolver {
        base_domain: base_domain.to_string(),
        default_slot,
        custom_slots,
        state,
    });
    let server_config = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| BrokerError::Tls(format!("tls protocol versions: {e}")))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

/// Start the broker: WebSocket listener (tunnel clients) + HTTP reverse-proxy
/// listener (public visitors). Per-session TCP listeners are created when a
/// session is granted a TCP tunnel.
pub async fn start_broker(config: BrokerConfig) -> Result<BrokerHandle, BrokerError> {
    let base_domain = validate_config(&config)?;
    if config.tls.is_none() && !config.ws_bind.ip().is_loopback() && config.allow_plain_dev {
        eprintln!(
            "tunnello-broker: WARNING plain WebSocket on non-loopback bind {} (allow_plain_dev); \
             tokens and tunnel traffic are NOT encrypted",
            config.ws_bind
        );
    }
    // Load every TLS pair into a hot-reload slot before binding
    // anything: a pair that does not parse or whose key does not
    // match refuses startup, never half-starts (lab.13).
    let mut cert_slots: Vec<Arc<cert_watch::CertSlot>> = Vec::new();
    let tls_acceptor = match &config.tls {
        Some(tls) => {
            let slot = cert_watch::CertSlot::load(
                tunnello_obs::CertSlotLabel::Ws,
                tls,
                cert_watch::normalize_expected_names("ws", &config.ws_tls_expected_names)?,
                cert_watch::SanPolicy::ExactOrWildcard,
            )?;
            cert_slots.push(slot.clone());
            Some(build_tls_acceptor(slot)?)
        }
        None => None,
    };
    let https_cert_slots = match &config.https_tls {
        Some(public) => {
            let default_slot = cert_watch::CertSlot::load(
                tunnello_obs::CertSlotLabel::HttpsDefault,
                &public.default_cert,
                vec![base_domain.clone(), format!("*.{base_domain}")],
                cert_watch::SanPolicy::Exact,
            )?;
            cert_slots.push(default_slot.clone());
            let mut custom_slots = HashMap::new();
            // Custom slots are numbered by configuration order
            // (lab.17 lane B): the index distinguishes the slot in
            // cert_status/ack log/metrics without exposing the
            // customer domain, and the configuration cap above
            // (MAX_CUSTOM_DOMAIN_CERTS) bounds the series count.
            for (index, entry) in public.custom_certs.iter().enumerate() {
                let domain = validate_custom_domain(&entry.domain, &base_domain)?;
                let slot = cert_watch::CertSlot::load(
                    tunnello_obs::CertSlotLabel::HttpsCustom(index as u16),
                    &entry.tls,
                    vec![domain.clone()],
                    cert_watch::SanPolicy::Exact,
                )?;
                cert_slots.push(slot.clone());
                custom_slots.insert(domain, slot);
            }
            Some((default_slot, custom_slots))
        }
        None => None,
    };
    let admin_cert_slot = match &config.dashboard {
        Some(dashboard) => match &dashboard.tls {
            Some(tls) => {
                let slot = cert_watch::CertSlot::load(
                    tunnello_obs::CertSlotLabel::Admin,
                    tls,
                    cert_watch::normalize_expected_names("admin", &dashboard.tls_expected_names)?,
                    cert_watch::SanPolicy::ExactOrWildcard,
                )?;
                cert_slots.push(slot.clone());
                Some(slot)
            }
            None => None,
        },
        None => None,
    };
    let tls_configured = !cert_slots.is_empty();
    let cert_watch = Arc::new(cert_watch::CertWatch::new(cert_slots));
    let ws_listener = TcpListener::bind(config.ws_bind).await?;
    let http_listener = TcpListener::bind(config.http_bind).await?;
    let ws_addr = ws_listener.local_addr()?;
    let http_addr = http_listener.local_addr()?;
    // Public HTTPS listener binds up front too (a bind failure must
    // refuse startup, not half-start); its SNI acceptor is built
    // after the state exists because certificate selection reads
    // live custom-domain routing state.
    let (https_listener, https_addr) = match config.https_bind {
        Some(bind) => {
            let listener = TcpListener::bind(bind).await?;
            let addr = listener.local_addr()?;
            (Some(listener), Some(addr))
        }
        None => (None, None),
    };
    // Admin listener binds before anything spawns, so a dashboard
    // misconfiguration fails startup instead of half-starting.
    let (admin_listener, admin_tls_acceptor, admin_addr) = match &config.dashboard {
        Some(dashboard) => {
            let listener = TcpListener::bind(dashboard.bind).await?;
            let addr = listener.local_addr()?;
            let acceptor = match admin_cert_slot {
                Some(slot) => Some(build_tls_acceptor(slot)?),
                None => None,
            };
            (Some(listener), acceptor, Some(addr))
        }
        None => (None, None, None),
    };
    let metrics = Arc::new(Metrics::new(Component::Broker, env!("CARGO_PKG_VERSION")));
    let health = Health::new();
    health.set_check(CheckId::Listener, HealthCheckStatus::Pass);
    health.set_check(
        CheckId::Store,
        if config.store.is_some() {
            HealthCheckStatus::Pass
        } else {
            HealthCheckStatus::Warn
        },
    );
    // Cert health is set from the serving windows in refresh_obs
    // (lab.13); clock/disk probes are still unwired, so Warn (ready
    // but degraded) is the honest state there, never a fake Pass.
    health.set_check(CheckId::Cert, HealthCheckStatus::Warn);
    health.set_check(CheckId::Disk, HealthCheckStatus::Warn);
    health.set_check(CheckId::Clock, HealthCheckStatus::Warn);
    health.set_check(CheckId::Quota, HealthCheckStatus::Pass);

    // Load persisted slug freezes before accepting sessions; a corrupt
    // freeze file refuses startup rather than silently dropping freezes.
    let mut registry = SlugRegistry::with_freeze(config.slug_freeze);
    registry.set_extra_blocked(config.extra_blocked_slugs.clone());
    registry.set_allowed_slugs(config.allowed_slugs.clone());
    if let Some(store) = &config.store {
        store.set_allowed_slugs(config.allowed_slugs.clone());
    }
    if let Some(path) = &config.slug_freeze_file {
        let entries = load_slug_freeze_file(path)?;
        registry.load_frozen(entries, now_unix_secs());
    }
    if let Some(store) = &config.store {
        // Corrupt/unreadable store freezes refuse startup (fail-closed),
        // same as a corrupt freeze file.
        let entries = store.list_frozen_slugs()?;
        registry.load_frozen(entries, now_unix_secs());
        // Audit retention (SL-W3-2): prune rows older than the
        // configured retention at startup; a daily task below keeps
        // pruning while running. Failure is loud but does not block
        // tunnels — the rows stay until the next successful prune,
        // never silently claimed as deleted.
        match store.prune_audit(config.audit_retention_days, now_unix_secs()) {
            Ok(removed) if removed > 0 => {
                eprintln!(
                    "tunnello-broker: pruned {removed} audit entr(ies) older than {} day(s)",
                    config.audit_retention_days
                );
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!("tunnello-broker: WARNING cannot prune audit log: {e}");
            }
        }
    }
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let state = Arc::new(BrokerState {
        base_domain,
        tcp_bind_ip: config.tcp_bind_ip,
        udp_bind_ip: config.udp_bind_ip,
        udp_idle_timeout: config.udp_idle_timeout,
        udp_limits: config.udp_limits,
        limits: config.limits,
        ping_interval: config.ping_interval,
        pong_deadline: config.pong_deadline,
        handshake_timeout: config.handshake_timeout,
        tokens: RwLock::new(config.tokens),
        registry: Mutex::new(registry),
        slug_freeze_file: config.slug_freeze_file.clone(),
        slug_freeze_persist_lock: Mutex::new(()),
        sessions: Mutex::new(HashMap::new()),
        conn_tasks: Mutex::new(Vec::new()),
        relay_tasks: Mutex::new(Vec::new()),
        pending_cleanups: Mutex::new(Vec::new()),
        refusal_audit: Arc::new(RefusalAuditCoalescer::new()),
        force_drain: AtomicBool::new(false),
        shutting_down: AtomicBool::new(false),
        shutdown_rx: shutdown_rx.clone(),
        session_semaphore: Arc::new(Semaphore::new(config.max_sessions)),
        // `validate_config` refuses out-of-range values at startup;
        // clamp here too so no construction path can widen past
        // the hard cap or wedge at zero permits.
        handshake_semaphore: Arc::new(Semaphore::new(
            config
                .max_concurrent_handshakes
                .clamp(1, MAX_CONCURRENT_HANDSHAKES),
        )),
        handshake_pool_capacity: config
            .max_concurrent_handshakes
            .clamp(1, MAX_CONCURRENT_HANDSHAKES),
        admission_semaphore: Arc::new(Semaphore::new(
            config
                .max_concurrent_admissions
                .clamp(1, MAX_CONCURRENT_ADMISSIONS),
        )),
        domain_task_semaphore: Arc::new(Semaphore::new(MAX_DOMAIN_TASKS)),
        error_write_semaphore: Arc::new(Semaphore::new(MAX_HTTP_ERROR_WRITES)),
        admission_gate_capacity: config
            .max_concurrent_admissions
            .clamp(1, MAX_CONCURRENT_ADMISSIONS),
        quota_cache: Mutex::new(None),
        quota_refresh_running: AtomicBool::new(false),
        auth_reload_running: AtomicBool::new(false),
        public_semaphore: Arc::new(Semaphore::new(
            config
                .max_public_connections
                .clamp(1, MAX_PUBLIC_CONNECTIONS),
        )),
        public_pool_capacity: config
            .max_public_connections
            .clamp(1, MAX_PUBLIC_CONNECTIONS),
        public_per_ip: Arc::new(Mutex::new(HashMap::new())),
        public_max_concurrent_per_ip: config
            .public_max_concurrent_per_ip
            .clamp(1, MAX_PUBLIC_MAX_CONCURRENT_PER_IP),
        public_idle_timeout: config
            .public_idle_timeout
            .clamp(MIN_PUBLIC_IDLE_TIMEOUT, MAX_PUBLIC_IDLE_TIMEOUT),
        stats: Arc::new(StatsInner {
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            metrics: metrics.clone(),
        }),
        next_owner: AtomicU64::new(1),
        auth_guard: Mutex::new(AuthGuard::new(config.auth_policy)),
        quota: Arc::new(QuotaRegistry::new(config.store.clone())),
        tls_configured,
        cert_watch,
        store: config.store.clone(),
        token_store_file: config.token_store_file.clone(),
        auth_reload: Mutex::new(AuthReloadState::default()),
        broker_id: config
            .broker_id
            .clone()
            .unwrap_or_else(|| format!("broker-{}-{}", generate_slug(), std::process::id())),
        ha: config.ha,
        started_at: now_unix_secs(),
        metrics,
        health,
        custom_domains: RwLock::new(HashMap::new()),
        acme_http01: RwLock::new(HashMap::new()),
        dns_resolver: config.dns_resolver.clone(),
        acme_http_fetcher: config.acme_http_fetcher.clone(),
        domain_reverify_enabled: config.domain_reverify_enabled,
        domain_reverify_tick: config.domain_reverify_tick,
        domain_reverify_running: AtomicBool::new(false),
        abuse_policy: config.abuse_policy,
        extra_blocked_slugs: config.extra_blocked_slugs.clone(),
        allowed_slugs: config.allowed_slugs.clone(),
        ws_ip_limiter: Mutex::new(BoundedRateLimiter::new(
            config.abuse_policy.ws_attempts_per_ip,
            config.abuse_policy.window,
            config.abuse_policy.max_entries,
        )),
        token_session_limiter: Mutex::new(BoundedRateLimiter::new(
            config.abuse_policy.sessions_per_token,
            config.abuse_policy.window,
            config.abuse_policy.max_entries,
        )),
        account_session_limiter: Mutex::new(BoundedRateLimiter::new(
            config.abuse_policy.sessions_per_account,
            config.abuse_policy.window,
            config.abuse_policy.max_entries,
        )),
        public_ip_limiter: Mutex::new(BoundedRateLimiter::new(
            config.abuse_policy.public_per_ip,
            config.abuse_policy.window,
            config.abuse_policy.max_entries,
        )),
        public_token_limiter: Mutex::new(BoundedRateLimiter::new(
            config.abuse_policy.public_per_token,
            config.abuse_policy.window,
            config.abuse_policy.max_entries,
        )),
        anomaly: AnomalyCounters::new(),
    });
    state.refusal_audit.set_state(Arc::downgrade(&state));
    // Verified custom domains route from the first request; a store
    // that cannot be read refuses startup instead of silently
    // dropping (or inventing) domain routing.
    state.refresh_custom_domains()?;
    let https_acceptor = match https_cert_slots {
        Some((default_slot, custom_slots)) => Some(build_https_acceptor(
            &state.base_domain.clone(),
            default_slot,
            custom_slots,
            state.clone(),
        )?),
        None => None,
    };
    let ws_task = tokio::spawn(ws_accept_loop(
        ws_listener,
        state.clone(),
        tls_acceptor,
        shutdown_rx.clone(),
    ));
    let http_task = tokio::spawn(http_accept_loop(
        http_listener,
        state.clone(),
        shutdown_rx.clone(),
    ));
    let mut tasks = vec![ws_task, http_task];
    if let (Some(listener), Some(acceptor)) = (https_listener, https_acceptor) {
        tasks.push(tokio::spawn(https_accept_loop(
            listener,
            state.clone(),
            acceptor,
            shutdown_rx.clone(),
        )));
    }
    if !state.cert_watch.is_empty() && !config.cert_reload_interval.is_zero() {
        // Lab.13 cert hot reload + expiry watch: poll the PEM files,
        // swap in a validated renewal for new handshakes, keep the
        // previous pair on any rejection, and log 45/14/3-day expiry
        // tier crossings. File reads run on a blocking thread; the
        // listener and open connections are never touched.
        let watch = state.cert_watch.clone();
        let metrics = state.metrics.clone();
        let interval = config.cert_reload_interval.max(Duration::from_millis(10));
        let mut shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = tokio::time::sleep(interval) => {}
                }
                if *shutdown.borrow() {
                    break;
                }
                let watch_tick = watch.clone();
                let metrics_tick = metrics.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let now = now_unix_secs();
                    for slot in watch_tick.slots() {
                        if let Some(ok) = slot.poll(now) {
                            metrics_tick.inc_cert_reload(ok);
                        }
                    }
                })
                .await;
            }
        }));
    }
    if let Some(store) = &config.store {
        // Daily audit-retention prune for long-running brokers.
        let store = store.clone();
        let retention_days = config.audit_retention_days;
        let mut shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(24 * 60 * 60)) => {}
                }
                if *shutdown.borrow() {
                    break;
                }
                // Lab.28: the prune itself (batched in the store)
                // runs on a blocking thread, single-flight because
                // this loop awaits each run — at most one prune
                // thread exists, and a hung store cannot occupy an
                // async worker. Shutdown aborts this task and drops
                // the join; a detached prune only ever deletes
                // retention-expired rows.
                let prune_store = store.clone();
                let joined = tokio::task::spawn_blocking(move || {
                    prune_store.prune_audit(retention_days, now_unix_secs())
                })
                .await;
                match joined {
                    Ok(Ok(removed)) if removed > 0 => {
                        eprintln!(
                            "tunnello-broker: pruned {removed} audit entr(ies) older than {retention_days} day(s)"
                        );
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        eprintln!("tunnello-broker: WARNING cannot prune audit log: {e}");
                    }
                    Err(e) => {
                        eprintln!("tunnello-broker: WARNING audit prune task failed: {e}");
                    }
                }
            }
        }));
    }
    if config.store.is_some() && state.domain_reverify_enabled {
        // Lab.5 automatic custom-domain re-verification: wake on
        // the tick, sweep due domains on a blocking thread (sync
        // DNS), refresh routing so grace/freeze/recovery applies
        // here at once. Alerts are counts only in the log; the
        // audit log carries the per-domain transitions without
        // domain/challenge identity. A failed sweep keeps the
        // previous routing set and retries next tick — it never
        // freezes or un-freezes anything on error.
        let state_rv = state.clone();
        let mut shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = tokio::time::sleep(state_rv.domain_reverify_tick) => {}
                }
                if *shutdown.borrow() {
                    break;
                }
                if state_rv
                    .domain_reverify_running
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    continue;
                }
                let state_sweep = state_rv.clone();
                let sweep = tokio::task::spawn_blocking(move || {
                    state_sweep.reverify_due_domains_at(now_unix_secs())
                })
                .await;
                state_rv
                    .domain_reverify_running
                    .store(false, Ordering::SeqCst);
                match sweep {
                    Ok(Ok(report)) if report.alerts() > 0 => {
                        eprintln!(
                            "tunnello-broker: WARNING custom-domain re-verification \
                             alerts: {} grace started, {} routing frozen, {} bogus \
                             (checked {}, ok {}, transient {})",
                            report.grace_started,
                            report.frozen,
                            report.bogus,
                            report.checked,
                            report.ok,
                            report.transient
                        );
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        eprintln!(
                            "tunnello-broker: WARNING custom-domain re-verification \
                             sweep failed, keeping previous routing: {e}"
                        );
                    }
                    Err(e) => {
                        eprintln!(
                            "tunnello-broker: WARNING custom-domain re-verification \
                             task failed: {e}"
                        );
                    }
                }
            }
        }));
    }
    if let Some(store) = &config.store {
        // Wave 6 HA heartbeat + fencing loop: renew this broker's
        // row and every live session's slug lease. A lease that is
        // no longer ours means a peer took the slug over after our
        // heartbeat went stale — fence by closing that session so
        // two brokers never serve one slug. Store errors only warn:
        // if the store is unreachable our leases go stale and a peer
        // may take over; the first successful renewal afterwards
        // fences us. Initial heartbeat failure refuses startup
        // (fail-closed: never serve slugs we cannot lease).
        store.broker_heartbeat(&state.broker_id, state.started_at, now_unix_secs())?;
        let store = store.clone();
        let state_hb = state.clone();
        let mut shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = tokio::time::sleep(state_hb.ha.heartbeat) => {}
                }
                if *shutdown.borrow() {
                    break;
                }
                // Lab.28: heartbeat + lease renewal are
                // synchronous store work (one 5 s busy-timeout
                // round per statement when the store is locked,
                // queued on the connection mutex) and must not
                // occupy an async worker — least of all when the
                // store is sick and fencing matters. The tick
                // runs on a blocking thread, single-flight because
                // this loop awaits it: at most one heartbeat
                // thread exists. It deliberately does not queue
                // behind the admission gate — fencing must not
                // wait behind admissions. Shutdown aborts this
                // task and drops the join; a detached tick still
                // only renews/fences, and sessions are already
                // closing then.
                let tick_state = state_hb.clone();
                let tick_store = store.clone();
                if tokio::task::spawn_blocking(move || {
                    ha_heartbeat_tick(&tick_state, &tick_store);
                })
                .await
                .is_err()
                {
                    state_hb.metrics.inc_store_task_failure();
                    eprintln!("tunnello-broker: WARNING ha heartbeat task failed");
                }
            }
        }));
    }
    let mut dashboard_state = None;
    if let (Some(listener), Some(dashboard)) = (admin_listener, &config.dashboard) {
        let dash = Arc::new(dashboard::DashboardState::from_config(dashboard)?);
        dashboard_state = Some(dash.clone());
        tasks.push(tokio::spawn(dashboard::run_admin_listener(
            listener,
            state.clone(),
            dash,
            admin_tls_acceptor,
            shutdown_rx,
        )));
    }
    let _ = state.health.mark_running();
    state.metrics.set_up(true);
    state.refresh_obs();

    Ok(BrokerHandle {
        ws_addr,
        http_addr,
        https_addr,
        admin_addr,
        state,
        dashboard: dashboard_state,
        shutdown_tx,
        tasks: Mutex::new(tasks),
        shut_down: AtomicBool::new(false),
    })
}

// ---------------------------------------------------------------------------
// WebSocket listener (tunnel clients)
// ---------------------------------------------------------------------------

async fn ws_accept_loop(
    listener: TcpListener,
    state: Arc<BrokerState>,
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
        // Per-IP upgrade-attempt rate limit, before TLS/auth work:
        // a flood from one source gets a uniform 429 and cannot
        // consume handshake resources or other tenants' allowance.
        if !state
            .ws_ip_limiter
            .lock()
            .unwrap()
            .check(peer.ip())
            .is_allowed()
        {
            state.note_anomaly(AK::WsRateLimited);
            state.metrics.inc_session(SessionResult::RateLimited);
            tokio::spawn(async move {
                let mut stream = stream;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
                let _ = stream.shutdown().await;
            });
            continue;
        }
        // Fail-closed handshake pool (lab.23 lane B): at most
        // `max_concurrent_handshakes` peers may be between accept
        // and an acked Hello at once, so a distributed slowloris /
        // unauthenticated flood is bounded by the pool — not by
        // `max_sessions` — and cannot consume every session permit
        // or connection task. Excess peers get the same uniform
        // 503 as the session cap, before any TLS/auth work, and
        // retry with backoff. The permit is released once the
        // session is established (see `handle_ws_conn`).
        let handshake_permit = match state.handshake_semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                state.note_anomaly(AK::WsRateLimited);
                state.metrics.inc_session(SessionResult::RateLimited);
                // Distinct pool-storm counter (lab.24 lane A): the
                // session/anomaly counters above also count per-IP
                // limiting, so doctor/alerts need this exact one.
                state.metrics.inc_handshake_pool_rejected();
                tokio::spawn(async move {
                    let mut stream = stream;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await;
                    let _ = stream.shutdown().await;
                });
                continue;
            }
        };
        // One overall handshake deadline from accept (lab.23 lane
        // B): TLS + WS upgrade + Hello share it, so trickling in
        // one phase cannot buy a fresh timeout in the next.
        let handshake_deadline = tokio::time::Instant::now() + state.handshake_timeout;
        // Fail-closed session cap: no permit, no upgrade (SEC-19).
        let permit = match state.session_semaphore.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                tokio::spawn(async move {
                    let mut stream = stream;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await;
                    let _ = stream.shutdown().await;
                });
                continue;
            }
        };
        let conn_state = state.clone();
        let tls_acceptor = tls_acceptor.clone();
        let task = tokio::spawn(async move {
            match tls_acceptor {
                Some(acceptor) => {
                    // Abort a stalled TLS handshake on shutdown so the
                    // shutdown drain is not held for the full timeout.
                    let mut shutdown_rx = conn_state.shutdown_rx.clone();
                    if *shutdown_rx.borrow() {
                        return;
                    }
                    let tls_stream = tokio::select! {
                        _ = shutdown_rx.changed() => return,
                        r = tokio::time::timeout_at(handshake_deadline, acceptor.accept(stream)) => r,
                    };
                    if let Ok(Ok(s)) = tls_stream {
                        handle_ws_conn(
                            s,
                            peer,
                            permit,
                            handshake_permit,
                            handshake_deadline,
                            conn_state,
                        )
                        .await;
                    }
                }
                None => {
                    handle_ws_conn(
                        stream,
                        peer,
                        permit,
                        handshake_permit,
                        handshake_deadline,
                        conn_state,
                    )
                    .await
                }
            }
        });
        // Track the connection task so shutdown can drain it (slug
        // release + freeze persist happen in its cleanup). Finished
        // handles are pruned here so the list stays bounded by live
        // connections plus those finished since the last accept.
        let mut conn_tasks = state.conn_tasks.lock().unwrap();
        conn_tasks.retain(|t| !t.is_finished());
        conn_tasks.push(task);
    }
}

fn http_error_response(status: StatusCode, body: &str) -> ErrorResponse {
    Response::builder()
        .status(status)
        .header("Connection", "close")
        .body(Some(body.to_string()))
        .expect("static error response builds")
}

async fn handle_ws_conn<S>(
    stream: S,
    peer: SocketAddr,
    session_permit: OwnedSemaphorePermit,
    handshake_permit: OwnedSemaphorePermit,
    handshake_deadline: tokio::time::Instant,
    state: Arc<BrokerState>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if state.is_shutting_down() {
        return;
    }
    let handshake_started = std::time::Instant::now();
    // --- Auth at upgrade: Authorization: Bearer <token> ---------------------
    let auth_slot: Arc<Mutex<Option<TokenRecord>>> = Arc::new(Mutex::new(None));
    let callback_state = state.clone();
    let callback_slot = auth_slot.clone();
    let peer_ip = peer.ip();
    let callback = move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        // Brute-force guard keyed by (source, presented-hash prefix) plus
        // a per-source aggregate. Every refusal below is uniform: 429 for
        // locked keys, 401 for anything unauthenticated — neither reveals
        // whether a token exists, expired, or was revoked.
        let presented_raw = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|raw| raw.trim().to_string());
        let hash_prefix = presented_hash_prefix(presented_raw.as_deref().unwrap_or(""));
        if callback_state.auth_locked(peer_ip, &hash_prefix) {
            callback_state
                .metrics
                .inc_auth_failure(AuthFailureReason::RateLimited);
            callback_state
                .metrics
                .inc_session(SessionResult::RateLimited);
            return Err(http_error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "too many authentication failures",
            ));
        }
        let fail = |state: &BrokerState| {
            if state.record_auth_failure(peer_ip, &hash_prefix) {
                state.audit_refusal("auth_lockout", None, "reason=brute_force_guard");
            }
        };
        let presented = presented_raw
            .as_deref()
            .and_then(|raw| parse_token(raw).ok());
        let Some(presented) = presented else {
            callback_state
                .metrics
                .inc_auth_failure(AuthFailureReason::Invalid);
            callback_state
                .metrics
                .inc_session(SessionResult::AuthFailed);
            fail(&callback_state);
            return Err(http_error_response(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
            ));
        };
        match callback_state.authenticate_with_reload(&presented) {
            None => {
                // Reason is for aggregate metrics only; the client
                // still gets the uniform 401 below.
                let reason = callback_state.auth_failure_reason(&presented);
                callback_state.metrics.inc_auth_failure(reason);
                callback_state
                    .metrics
                    .inc_session(SessionResult::AuthFailed);
                fail(&callback_state);
                Err(http_error_response(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                ))
            }
            Some(record) if record.scopes.is_empty() => {
                callback_state
                    .metrics
                    .inc_auth_failure(AuthFailureReason::Invalid);
                callback_state
                    .metrics
                    .inc_session(SessionResult::AuthFailed);
                fail(&callback_state);
                Err(http_error_response(
                    StatusCode::FORBIDDEN,
                    "token has no tunnel scope",
                ))
            }
            Some(record) => {
                // Per-token + per-account session-admission rate:
                // reconnect churn by one tenant is bounded without
                // touching any other tenant's allowance. Uniform
                // 429, same as the brute-force lockout.
                let token_ok = callback_state
                    .token_session_limiter
                    .lock()
                    .unwrap()
                    .check(record.id.clone())
                    .is_allowed();
                let account_ok = token_ok
                    && callback_state
                        .account_session_limiter
                        .lock()
                        .unwrap()
                        .check(BrokerState::account_key(&record))
                        .is_allowed();
                if !account_ok {
                    callback_state.note_anomaly(AK::SessionRateLimited);
                    callback_state
                        .metrics
                        .inc_session(SessionResult::RateLimited);
                    return Err(http_error_response(
                        StatusCode::TOO_MANY_REQUESTS,
                        "too many sessions",
                    ));
                }
                callback_state.record_auth_success(peer_ip, &hash_prefix);
                *callback_slot.lock().unwrap() = Some(record);
                Ok(resp)
            }
        }
    };

    let mut ws_config = WebSocketConfig::default();
    ws_config.max_message_size = Some(HEADER_LEN + MAX_FRAME_PAYLOAD);
    ws_config.max_frame_size = Some(HEADER_LEN + MAX_FRAME_PAYLOAD);
    let mut broker_shutdown_rx = state.shutdown_rx.clone();
    if *broker_shutdown_rx.borrow() {
        return;
    }
    let ws = tokio::select! {
        // Shutdown drain must not wait out the handshake timeout for a
        // connection that has not claimed anything yet.
        _ = broker_shutdown_rx.changed() => return,
        r = tokio::time::timeout_at(
            handshake_deadline,
            tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config)),
        ) => r,
    };
    let ws = match ws {
        Ok(Ok(ws)) => ws,
        _ => return,
    };
    let Some(record) = auth_slot.lock().unwrap().take() else {
        return;
    };

    let (mut ws_write, mut ws_read) = ws.split();
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Outbound>(OUTBOUND_QUEUE);
    let (shutdown_tx, _shutdown_rx) = watch::channel(false);
    let (force_close_tx, mut force_close_rx) = watch::channel(false);

    // Writer task: drains the bounded outbound queue in order. A forced
    // close (revoke/shutdown) preempts queued frames so revocation lands
    // within the 1s contract even if the client stopped reading.
    let writer = tokio::spawn(async move {
        loop {
            if *force_close_rx.borrow() {
                let _ = timeout(
                    Duration::from_millis(500),
                    ws_write.send(Message::Close(None)),
                )
                .await;
                break;
            }
            let item = tokio::select! {
                biased;
                _ = force_close_rx.changed() => {
                    let _ = timeout(Duration::from_millis(500), ws_write.send(Message::Close(None))).await;
                    break;
                }
                item = outbound_rx.recv() => item,
            };
            let Some(item) = item else { break };
            let message = match item {
                Outbound::Frame(frame) => match frame.encode() {
                    Ok(bytes) => Message::Binary(bytes.into()),
                    Err(_) => continue,
                },
                Outbound::WsPong(payload) => Message::Pong(payload.into()),
                Outbound::CloseAfterFlush => {
                    let _ =
                        timeout(Duration::from_secs(2), ws_write.send(Message::Close(None))).await;
                    break;
                }
            };
            let sent = tokio::select! {
                biased;
                _ = force_close_rx.changed() => {
                    let _ = timeout(Duration::from_millis(500), ws_write.send(Message::Close(None))).await;
                    break;
                }
                r = ws_write.send(message) => r,
            };
            if sent.is_err() {
                break;
            }
        }
        let _ = ws_write.close().await;
    });

    // --- Hello handshake -----------------------------------------------------
    // The Hello shares the overall handshake deadline measured
    // from accept: whatever TLS + upgrade already spent is gone.
    let hello_budget = handshake_deadline.saturating_duration_since(tokio::time::Instant::now());
    let hello = tokio::select! {
        _ = broker_shutdown_rx.changed() => None,
        h = read_hello(&mut ws_read, &outbound_tx, hello_budget) => h,
    };
    let hello = match hello {
        Some(h) => h,
        None => {
            let _ = outbound_tx.try_send(Outbound::CloseAfterFlush);
            let _ = timeout(Duration::from_secs(2), writer).await;
            return;
        }
    };

    let limits = effective_limits(&state.limits, &record.limits);
    let reject = |code: &str, message: &str| {
        if let Ok(frame) = Frame::json(
            Opcode::Error,
            0,
            &tunnello_proto::ErrorPayload {
                code: code.to_string(),
                message: message.to_string(),
            },
        ) {
            let _ = outbound_tx.try_send(Outbound::Frame(frame));
        }
        let _ = outbound_tx.try_send(Outbound::CloseAfterFlush);
    };

    if !hello.versions.contains(&PROTOCOL_VERSION) {
        state.metrics.inc_session(SessionResult::InternalError);
        reject("version_unsupported", "protocol version 2 required");
        let _ = timeout(Duration::from_secs(2), writer).await;
        return;
    }
    if hello.tunnels.is_empty() || hello.tunnels.len() as u32 > limits.max_tunnels {
        state.metrics.inc_session(SessionResult::QuotaExceeded);
        reject("quota_exceeded", "tunnel count outside token limits");
        let _ = timeout(Duration::from_secs(2), writer).await;
        return;
    }
    let mut kinds: Vec<TunnelKind> = Vec::new();
    for tunnel in &hello.tunnels {
        if kinds.contains(&tunnel.kind) {
            state.metrics.inc_session(SessionResult::InternalError);
            reject("protocol_error", "duplicate tunnel kind in Hello");
            let _ = timeout(Duration::from_secs(2), writer).await;
            return;
        }
        if !record.scopes.contains(&tunnel.kind) {
            state.metrics.inc_session(SessionResult::QuotaExceeded);
            reject("quota_exceeded", "tunnel kind not in token scope");
            let _ = timeout(Duration::from_secs(2), writer).await;
            return;
        }
        kinds.push(tunnel.kind);
    }
    // Unknown capabilities are ignored by design (protocol docs section 5).

    // No new claims once shutdown has begun: a slug claimed after the
    // shutdown sweep would never be released into the freeze table
    // before shutdown returns.
    if state.is_shutting_down() {
        reject("shutting_down", "broker is shutting down");
        let _ = timeout(Duration::from_secs(2), writer).await;
        return;
    }

    // --- Post-Hello admission (lab.24 lane A) ------------------------------
    // Quota + slug claim + store lease/freeze persistence is
    // synchronous store work. It used to run here on the async
    // task, past the overall handshake deadline: a hung store
    // (external writer lock vs the 5 s SQLite busy timeout, or a
    // stalled disk under synchronous=FULL) held the handshake
    // permit for ~5 s per statement plus unbounded store-mutex
    // queueing, and could block async workers. Admission now runs
    // on a blocking thread under the bounded admission gate and
    // shares the SAME overall deadline measured from accept.
    // On timeout the client is refused fail-closed with the
    // transient `internal` code (retry with backoff), the
    // handshake permit is released immediately, and a reaper
    // rolls back a late-completing claim (lease + registry +
    // quota) so nothing leaks as a ghost session or stolen slug.
    // The gate permit travels with the reaper until rollback
    // finishes, bounding blocking threads even if the store
    // never recovers. The client sees one generic code per
    // refusal class; reasons go to audit/metrics only.
    let owner = state.next_owner.fetch_add(1, Ordering::SeqCst);
    let gate_permit = match tokio::time::timeout_at(
        handshake_deadline,
        state.admission_semaphore.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        _ => {
            // Gate queue outlived the deadline (or the semaphore
            // closed, which never happens in practice): same
            // fail-closed admission timeout, no blocking task
            // was ever spawned for this peer.
            state.metrics.inc_handshake_admission_timeout();
            state.metrics.inc_session(SessionResult::InternalError);
            reject("internal", "admission timed out; retry with backoff");
            drop(handshake_permit);
            let _ = timeout(Duration::from_secs(2), writer).await;
            return;
        }
    };
    let admission_state = state.clone();
    let admission_record = record.clone();
    let mut admission_join = tokio::task::spawn_blocking(move || {
        admit_session(&admission_state, &admission_record, limits, owner)
    });
    let admission_outcome = tokio::select! {
        _ = broker_shutdown_rx.changed() => None,
        r = tokio::time::timeout_at(handshake_deadline, &mut admission_join) => Some(r),
    };
    let admission = match admission_outcome {
        Some(Ok(Ok(outcome))) => {
            drop(gate_permit);
            outcome
        }
        Some(Ok(Err(_join_error))) => {
            // Blocking admission panicked: fail closed, never ack
            // a session whose quota/slug state is unknown.
            drop(gate_permit);
            state.metrics.inc_session(SessionResult::InternalError);
            state.metrics.inc_store_task_failure();
            eprintln!("tunnello-broker: WARNING admission task failed; refusing session");
            reject("internal", "admission failed; retry with backoff");
            drop(handshake_permit);
            let _ = timeout(Duration::from_secs(2), writer).await;
            return;
        }
        other => {
            // Deadline (or shutdown) while admission is still
            // running on the blocking thread. It cannot be
            // cancelled, so hand it to a reaper that rolls back
            // a late success; the gate permit stays held until
            // rollback completes. Detached on purpose: shutdown
            // must not hang on a hung store (the slug lease TTL
            // bounds any residue if the process exits first).
            let timed_out = matches!(other, Some(Err(_)));
            if timed_out {
                state.metrics.inc_handshake_admission_timeout();
            }
            state.metrics.inc_session(SessionResult::InternalError);
            let reaper_state = state.clone();
            tokio::spawn(async move {
                let _gate_permit = gate_permit;
                match admission_join.await {
                    Ok(AdmissionOutcome::Admitted {
                        slug,
                        quota_runtime,
                    }) => {
                        let rollback_state = reaper_state.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            rollback_late_admission(&rollback_state, &slug, owner, &quota_runtime);
                        })
                        .await;
                    }
                    Ok(_) => {}
                    Err(_) => {
                        reaper_state.metrics.inc_store_task_failure();
                        eprintln!(
                            "tunnello-broker: WARNING late admission task failed; lease expiry bounds any residue"
                        );
                    }
                }
            });
            reject(
                "internal",
                if timed_out {
                    "admission timed out; retry with backoff"
                } else {
                    "broker is shutting down"
                },
            );
            drop(handshake_permit);
            let _ = timeout(Duration::from_secs(2), writer).await;
            return;
        }
    };
    let (slug, quota_runtime) = match admission {
        AdmissionOutcome::Admitted {
            slug,
            quota_runtime,
        } => (slug, quota_runtime),
        AdmissionOutcome::QuotaRefused(refusal) => {
            state.note_anomaly(AK::QuotaRefused);
            state.metrics.inc_session(SessionResult::QuotaExceeded);
            // Permit released before the refusal audit emit
            // (lab.29 lane F); the emit itself never blocks.
            drop(handshake_permit);
            state.audit_refusal(
                "quota_refused",
                Some(&record.id),
                &format!("reason={refusal}"),
            );
            reject("quota_exceeded", "quota exceeded");
            let _ = timeout(Duration::from_secs(2), writer).await;
            return;
        }
        AdmissionOutcome::SlugUnavailable(e) => {
            if let Some(fixed) = &record.slug {
                if is_blocked_slug_with_allowlist(
                    fixed,
                    &state.extra_blocked_slugs,
                    &state.allowed_slugs,
                ) {
                    state.note_anomaly(AK::BlockedSlug);
                }
            }
            state.metrics.inc_session(SessionResult::SlugUnavailable);
            reject("slug_unavailable", &e.to_string());
            drop(handshake_permit);
            let _ = timeout(Duration::from_secs(2), writer).await;
            return;
        }
    };
    // From here every exit path must release the quota session
    // slot through cleanup_session (exactly once via the handle).

    let session = Arc::new(SessionHandle::new(
        slug.clone(),
        format!("sess-{}", generate_slug()),
        owner,
        record.id.clone(),
        record.token_hash.clone(),
        kinds.clone(),
        limits,
        record.expires_at,
        quota_runtime,
        state.udp_bind_ip,
        state.udp_idle_timeout,
        state.udp_limits,
        outbound_tx.clone(),
        shutdown_tx,
        force_close_tx,
        state.stats.clone(),
    ));
    {
        let mut sessions = state.sessions.lock().unwrap();
        sessions.insert(slug.clone(), session.clone());
    }
    state.metrics.session_opened();
    // Claimed just before shutdown began but registered after its close
    // sweep: close ourselves so the session loop exits and cleanup
    // releases + persists the freeze before shutdown returns. Either the
    // sweep saw this session in the map, or this check sees the flag the
    // sweep set before sweeping — there is no window between them.
    if state.is_shutting_down() {
        session.request_close();
    }

    // --- Per-session TCP listener -------------------------------------------
    let mut tcp_port: Option<u16> = None;
    if kinds.contains(&TunnelKind::Tcp) {
        match tokio::time::timeout_at(
            handshake_deadline,
            TcpListener::bind((state.tcp_bind_ip, 0)),
        )
        .await
        {
            Ok(Ok(listener)) => {
                tcp_port = listener.local_addr().ok().map(|a| a.port());
                *session.tcp_port.lock().unwrap() = tcp_port;
                tokio::spawn(tcp_accept_loop(listener, session.clone(), state.clone()));
            }
            _ => {
                // Lab.25: permits return before cleanup; its
                // store work runs gated off the async task.
                reject("internal", "could not allocate a TCP port");
                drop(handshake_permit);
                drop(session_permit);
                cleanup_session(&state, &session).await;
                let _ = timeout(Duration::from_secs(2), writer).await;
                return;
            }
        }
    }

    let hostname = format!("{slug}.{}", state.base_domain);
    let ack = HelloAck {
        version: PROTOCOL_VERSION,
        session_id: session.session_id.clone(),
        slug: slug.clone(),
        hostname,
        tcp_port,
        limits,
    };
    let ack_frame = match Frame::json(Opcode::HelloAck, 0, &ack) {
        Ok(f) => f,
        Err(_) => {
            let _ = outbound_tx.try_send(Outbound::CloseAfterFlush);
            drop(handshake_permit);
            drop(session_permit);
            cleanup_session(&state, &session).await;
            let _ = timeout(Duration::from_secs(2), writer).await;
            return;
        }
    };
    // The ack queue send shares the overall handshake deadline
    // (lab.24 lane A): no fresh 10 s budget past it while the
    // handshake permit is held. The outbound queue is empty at
    // this point, so a healthy admission acks immediately.
    if tokio::time::timeout_at(handshake_deadline, session.send_frame_await(ack_frame))
        .await
        .map(|r| r.is_err())
        .unwrap_or(true)
    {
        session.request_close();
        drop(handshake_permit);
        drop(session_permit);
        cleanup_session(&state, &session).await;
        let _ = timeout(Duration::from_secs(2), writer).await;
        return;
    }

    // No identity in logs/audit (metadata minimisation, SL-W3-1):
    // no slug, session id, token id or source IP — tunnel kinds only.
    eprintln!("{}", session_accepted_log(&kinds));
    state.metrics.inc_session(SessionResult::Accepted);
    state
        .metrics
        .observe_handshake_duration(handshake_started.elapsed().as_secs_f64());
    // Handshake complete: release the pool permit before the
    // audit write so a slow store cannot hold pool capacity
    // hostage to bookkeeping (lab.24 lane A). The audit itself
    // runs gated on a blocking thread (lab.25), detached so a
    // hung store delays neither the session nor its teardown;
    // a panic there is counted, never silent. The session
    // permit alone bounds the established session from here.
    // Lab.28: cleanup awaits this task's completion signal
    // before queueing for the gate, so it does not write
    // `session_close` until this audit attempt has completed —
    // not even when a pipelined close reaches cleanup before
    // this task is
    // first polled and would otherwise take the gate first.
    drop(handshake_permit);
    {
        let audit_state = state.clone();
        let audit_session = session.clone();
        let token_id = record.id.clone();
        let detail = format!("tunnels={kinds:?}");
        session.begin_open_audit();
        tokio::spawn(async move {
            // Settle on every exit, panic included (lab.36
            // lane F): cleanup and shutdown rescue both wait
            // on this flag before writing `session_close`.
            struct SettleOnDrop(Arc<SessionHandle>);
            impl Drop for SettleOnDrop {
                fn drop(&mut self) {
                    self.0.mark_open_audit_settled();
                }
            }
            let _settle = SettleOnDrop(audit_session);
            match audit_state
                .admission_semaphore
                .clone()
                .acquire_owned()
                .await
            {
                Ok(_gate_permit) => {
                    let blocking = audit_state.clone();
                    if tokio::task::spawn_blocking(move || {
                        blocking.audit("session_open", Some(&token_id), &detail);
                    })
                    .await
                    .is_err()
                    {
                        audit_state.metrics.inc_store_task_failure();
                        eprintln!("tunnello-broker: WARNING session_open audit task failed");
                    }
                }
                Err(_) => {
                    // Semaphore closed (never in practice): count
                    // it rather than silently losing the audit row.
                    audit_state.metrics.inc_store_task_failure();
                    eprintln!("tunnello-broker: WARNING session_open audit gate closed");
                }
            }
            // The drop guard settles the ordering wait here,
            // on the panic path, and if this task is aborted
            // with the runtime.
        });
    }
    run_session(
        session.clone(),
        ws_read,
        state.ping_interval,
        state.pong_deadline,
    )
    .await;

    // Session over: its permit returns before cleanup (lab.25)
    // so a hung store cannot hold session capacity hostage;
    // the quota slot is still released exactly once inside
    // cleanup, and shutdown drain still awaits this task, so
    // the freeze persist lands before shutdown returns.
    drop(session_permit);
    cleanup_session(&state, &session).await;
    // Let a queued Error/Close flush, but never hang on a dead client.
    if timeout(Duration::from_secs(2), writer).await.is_err() {
        session.request_close();
    }
}

/// Outcome of one post-Hello admission (lab.24 lane A). Runs on
/// a blocking thread; see `handle_ws_conn` for the deadline,
/// gate and late-claim rollback contract.
enum AdmissionOutcome {
    Admitted {
        slug: String,
        quota_runtime: Arc<TokenRuntime>,
    },
    QuotaRefused(QuotaRefusal),
    SlugUnavailable(BrokerError),
}

/// Synchronous admission: per-token quota (monthly meter +
/// concurrent-session cap, aggregate across sessions), then slug
/// allocation. Local registry claim first, then (with a store)
/// the shared HA lease: the lease is what stops the *peer*
/// broker serving the same slug, and its transaction also
/// enforces the per-token session cap across both brokers. A
/// lease refusal rolls the local claim back without freezing the
/// slug. Store errors are fail-closed: a broker that cannot
/// lease must not serve. On slug failure the quota slot is
/// released here; on success the caller owns it exactly once.
fn admit_session(
    state: &BrokerState,
    record: &TokenRecord,
    limits: Limits,
    owner: u64,
) -> AdmissionOutcome {
    let quota_runtime = match state.quota.acquire_session(record, limits) {
        Ok(runtime) => runtime,
        Err(refusal) => return AdmissionOutcome::QuotaRefused(refusal),
    };
    let slug: Result<String, BrokerError> = (|| {
        // Store-side freeze check (SEC-10 across brokers): the peer
        // may have frozen this fixed slug after we started.
        if let (Some(store), Some(fixed)) = (&state.store, &record.slug) {
            if let Some(until) =
                store.frozen_until_for(fixed, &record.token_hash, now_unix_secs())?
            {
                return Err(BrokerError::SlugUnavailable(format!(
                    "slug {fixed:?} is frozen until unix {until} after release (SEC-10)"
                )));
            }
        }
        let attempts = if record.slug.is_some() { 1 } else { 8 };
        let mut last_err: Option<BrokerError> = None;
        for _ in 0..attempts {
            let candidate = {
                let mut registry = state.registry.lock().unwrap();
                match &record.slug {
                    Some(fixed) => registry
                        .claim_fixed(fixed, owner, &record.token_hash)
                        .map(|_| fixed.clone()),
                    None => registry.claim_random(owner, &record.token_hash),
                }
            }?;
            let Some(store) = &state.store else {
                return Ok(candidate);
            };
            // Random candidates must also respect peer freezes.
            match store.frozen_until_for(&candidate, &record.token_hash, now_unix_secs()) {
                Ok(Some(_)) => {
                    state
                        .registry
                        .lock()
                        .unwrap()
                        .release_no_freeze(&candidate, owner);
                    last_err = Some(BrokerError::SlugUnavailable(
                        "slug is frozen after release (SEC-10)".to_string(),
                    ));
                    continue;
                }
                Ok(None) => {}
                Err(e) => {
                    state
                        .registry
                        .lock()
                        .unwrap()
                        .release_no_freeze(&candidate, owner);
                    return Err(e);
                }
            }
            // Lab.34 lane F: the local claim may have landed
            // before the shutdown sweep while this admission
            // was queued behind a hung store. If the sweep
            // already froze the claim, the lease must never
            // land after it.
            if !state
                .registry
                .lock()
                .unwrap()
                .claim_still_live(&candidate, owner)
            {
                state
                    .registry
                    .lock()
                    .unwrap()
                    .release_no_freeze(&candidate, owner);
                return Err(BrokerError::SlugUnavailable(
                    "broker is shutting down".to_string(),
                ));
            }
            match store.claim_slug_lease(
                &candidate,
                &record.token_hash,
                &state.broker_id,
                owner,
                record.max_sessions,
                &state.ha,
                now_unix_secs(),
            ) {
                Ok(Ok(_lease)) => {
                    // Narrow race: the sweep ran between the
                    // pre-lease check and the lease landing.
                    // Roll the lease back here, in the admission
                    // thread, instead of leaving a ghost row
                    // for the reaper/TTL.
                    if !state
                        .registry
                        .lock()
                        .unwrap()
                        .claim_still_live(&candidate, owner)
                    {
                        if let Err(e) =
                            store.release_slug_lease(&candidate, &state.broker_id, owner)
                        {
                            eprintln!(
                                "tunnello-broker: WARNING cannot release lease landed after shutdown sweep: {e}"
                            );
                        }
                        state
                            .registry
                            .lock()
                            .unwrap()
                            .release_no_freeze(&candidate, owner);
                        return Err(BrokerError::SlugUnavailable(
                            "broker is shutting down".to_string(),
                        ));
                    }
                    return Ok(candidate);
                }
                Ok(Err(refusal)) => {
                    state
                        .registry
                        .lock()
                        .unwrap()
                        .release_no_freeze(&candidate, owner);
                    last_err = Some(BrokerError::SlugUnavailable(format!(
                        "slug {candidate:?} unavailable: {refusal}"
                    )));
                    // Fixed slug: no other candidate to try.
                    if record.slug.is_some() {
                        break;
                    }
                }
                Err(e) => {
                    state
                        .registry
                        .lock()
                        .unwrap()
                        .release_no_freeze(&candidate, owner);
                    return Err(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            BrokerError::SlugUnavailable("could not allocate a slug".to_string())
        }))
    })();
    match slug {
        Ok(slug) => {
            // A claim may have consumed a freeze entry; keep the
            // persisted freeze table in sync.
            state.persist_slug_freeze();
            AdmissionOutcome::Admitted {
                slug,
                quota_runtime,
            }
        }
        Err(e) => {
            state.quota.release_session(&quota_runtime);
            AdmissionOutcome::SlugUnavailable(e)
        }
    }
}

/// Roll back an admission that completed after its handshake
/// deadline (lab.24 lane A): the client was already refused, so
/// the late claim must not leak. Lease first (only if still
/// ours), then the local registry release *with* freeze — the
/// owning token may reclaim immediately, other tokens stay
/// frozen out (SEC-10) — persist, and release the quota slot.
/// Blocking store work; callers run it on a blocking thread.
fn rollback_late_admission(
    state: &BrokerState,
    slug: &str,
    owner: u64,
    quota_runtime: &Arc<TokenRuntime>,
) {
    if let Some(store) = &state.store {
        if let Err(e) = store.release_slug_lease(slug, &state.broker_id, owner) {
            eprintln!("tunnello-broker: WARNING cannot release late-admission slug lease: {e}");
        }
    }
    state.registry.lock().unwrap().release(slug, owner);
    state.persist_slug_freeze();
    state.quota.release_session(quota_runtime);
}

/// Session teardown (lab.25): the fast in-memory part runs
/// immediately on the connection task — session map removal,
/// shutdown signal, stream close, active-session gauge — while
/// every store touch (lease release, registry freeze, freeze
/// persist, quota flush, audit) runs on a blocking thread under
/// the admission gate. Callers release the handshake and
/// session permits before awaiting this, so a hung store holds
/// neither permit nor an async worker; the connection task
/// itself still awaits completion, so shutdown drain keeps its
/// SEC-10 guarantee (freeze persisted before shutdown returns).
/// Exactly once via the session claim flag.
async fn cleanup_session(state: &Arc<BrokerState>, session: &Arc<SessionHandle>) {
    // Register atomically with the claim (lab.38 lane F):
    // claim, quota-slot claim and the pending registration
    // happen under the pending lock, so a cleanup preempted
    // anywhere in the sync fast part below is already
    // visible to shutdown rescue — claimed implies
    // registered, and the rescue take (same lock) can never
    // pass a claimed cleanup by. Registration used to come
    // after unmap/signal/stream-close (lab.35), so a
    // preemption in that segment left the sweep (claim lost,
    // session already unmapped) and rescue (nothing
    // registered yet) both skipping it, and the late
    // registration was orphaned when the abort cut cleanup
    // at its next await — lease/quota/`session_close` lost.
    let release_quota = {
        let mut pending = state.pending_cleanups.lock().unwrap();
        if !session.claim_cleanup() {
            return;
        }
        let release_quota = session.release_quota_once();
        pending.push((session.clone(), release_quota));
        release_quota
    };
    if release_quota {
        state.metrics.session_closed();
    }
    {
        let mut sessions = state.sessions.lock().unwrap();
        if sessions
            .get(&session.slug)
            .map(|s| Arc::ptr_eq(s, session))
            .unwrap_or(false)
        {
            sessions.remove(&session.slug);
        }
    }
    session.signal_shutdown();
    session.close_all_streams();
    // Audit order (lab.28): if the ack path spawned the gated
    // `session_open` audit, wait for the attempt to complete
    // before queueing for the gate, so the `session_close` row
    // written below is not written before that attempt
    // completes. No gate permit is held while waiting, so this
    // cannot deadlock against the audit task's own gate queue;
    // a panicked/aborted audit task settles via its drop guard
    // (already counted there). Early cleanup paths never began
    // an open audit and do not wait. Lab.36 lane F: if this
    // future is cut while waiting, shutdown rescue awaits the
    // same settled flag before claiming the blocking half, so
    // the cleanup is rescued instead of skipped.
    session.wait_open_audit_settled().await;
    // Queue asynchronously for a gate permit: a saturated gate
    // (hung store) queues connection tasks, never blocking
    // threads, and each queued cleanup is one already-ended
    // session bounded by the session pool.
    let gate_permit = match state.admission_semaphore.clone().acquire_owned().await {
        Ok(permit) => permit,
        Err(_) => {
            // Semaphore closed (never in practice): count it
            // rather than silently losing the store cleanup.
            // The pending entry stays registered, so shutdown
            // rescue still lands the blocking half (lab.35).
            state.metrics.inc_store_task_failure();
            eprintln!("tunnello-broker: WARNING cleanup gate closed; store cleanup deferred to shutdown rescue");
            return;
        }
    };
    let blocking_state = state.clone();
    let blocking_session = session.clone();
    let joined = tokio::task::spawn_blocking(move || {
        let _gate_permit = gate_permit;
        // Exactly once against the shutdown rescue (lab.35
        // lane F): if rescue already claimed the blocking
        // half after this task was cut, skip — lease, quota
        // flush and `session_close` must not double-land.
        if blocking_session.claim_blocking_cleanup() {
            cleanup_session_blocking(&blocking_state, &blocking_session, release_quota);
        }
        blocking_state
            .pending_cleanups
            .lock()
            .unwrap()
            .retain(|(pending, _)| !Arc::ptr_eq(pending, &blocking_session));
    })
    .await;
    if joined.is_err() {
        state.metrics.inc_store_task_failure();
        eprintln!("tunnello-broker: WARNING cleanup task failed; lease expiry bounds any residue");
    }
}

/// Blocking store half of [`cleanup_session`] (lab.25), in the
/// original order: drop our slug lease first (only if still
/// ours — a fenced session must not delete the new owner's
/// row), then the local release freezes the slug for other
/// tokens (SEC-10), persist the freeze, release the quota slot
/// (usage flush) and audit the close.
fn cleanup_session_blocking(
    state: &Arc<BrokerState>,
    session: &Arc<SessionHandle>,
    release_quota: bool,
) {
    if let Some(store) = &state.store {
        if let Err(e) = store.release_slug_lease(&session.slug, &state.broker_id, session.owner) {
            eprintln!("tunnello-broker: WARNING cannot release ha slug lease: {e}");
        }
    }
    state
        .registry
        .lock()
        .unwrap()
        .release(&session.slug, session.owner);
    // The released slug just entered the freeze table; persist it so the
    // freeze survives a broker restart (SEC-10).
    state.persist_slug_freeze();
    if release_quota {
        state.quota.release_session(&session.quota);
        state.audit("session_close", Some(&session.token_id), "");
    }
}

/// One HA heartbeat + lease-renewal tick (lab.28), synchronous
/// store work that callers run on a blocking thread: renew this
/// broker's heartbeat row, then every live session's slug lease.
/// A lease that is no longer ours means a peer took the slug
/// over after our heartbeat went stale — fence by closing that
/// session so two brokers never serve one slug. Store errors
/// only warn: if the store is unreachable our leases go stale
/// and a peer may take over; the first successful renewal
/// afterwards fences us.
fn ha_heartbeat_tick(state: &BrokerState, store: &TokenStore) {
    let now = now_unix_secs();
    if let Err(e) = store.broker_heartbeat(&state.broker_id, state.started_at, now) {
        eprintln!("tunnello-broker: WARNING ha heartbeat failed: {e}");
        return;
    }
    let live: Vec<Arc<SessionHandle>> = state.sessions.lock().unwrap().values().cloned().collect();
    for session in live {
        match store.renew_slug_lease(
            &session.slug,
            &state.broker_id,
            session.owner,
            &state.ha,
            now,
        ) {
            Ok(true) => {}
            Ok(false) => {
                // No slug/session identity in logs
                // (metadata minimisation).
                eprintln!("tunnello-broker: ha lease lost to peer broker; fencing session");
                session.request_close();
            }
            Err(e) => {
                eprintln!("tunnello-broker: WARNING ha lease renewal failed: {e}");
            }
        }
    }
}

/// Read frames until the first `Hello`, with a deadline. WebSocket-level
/// Ping is answered; anything else before Hello is a protocol error.
async fn read_hello<S>(
    ws_read: &mut S,
    outbound_tx: &mpsc::Sender<Outbound>,
    deadline: Duration,
) -> Option<Hello>
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let read = async {
        loop {
            match ws_read.next().await {
                Some(Ok(Message::Binary(data))) => {
                    let frame = Frame::decode_exact(&data).ok()?;
                    if frame.opcode != Opcode::Hello {
                        return None;
                    }
                    return frame.parse_json::<Hello>().ok();
                }
                Some(Ok(Message::Ping(payload))) => {
                    let _ = outbound_tx.try_send(Outbound::WsPong(payload.to_vec()));
                }
                _ => return None,
            }
        }
    };
    timeout(deadline, read).await.ok().flatten()
}

// ---------------------------------------------------------------------------
// Public HTTP reverse proxy + TCP proxy
// ---------------------------------------------------------------------------

const MAX_HTTP_HEAD: usize = 64 * 1024;
const HTTP_HEAD_TIMEOUT: Duration = Duration::from_secs(10);

/// Why a public visitor was refused at accept time (lab.27).
enum PublicRefusal {
    /// Source IP already holds the per-IP concurrent cap.
    PerIp,
    /// Shared relay pool exhausted.
    Pool,
}

/// One admitted public connection (lab.27 lane B): holds a
/// shared-pool permit and one slot of the source IP's concurrent
/// allowance until the connection task ends, on every exit path
/// (normal close, error, idle reap, panic unwind). Dropping
/// releases both; the per-IP entry is removed at zero so the map
/// only ever holds sources with live connections.
struct PublicPermit {
    _pool: OwnedSemaphorePermit,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for PublicPermit {
    fn drop(&mut self) {
        release_public_ip(&self.per_ip, self.ip);
    }
}

/// Per-IP allowance key: IPv4-mapped IPv6 sources share the
/// allowance of their IPv4 form, so one source cannot double
/// its cap by arriving over both address families.
fn public_ip_key(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

fn release_public_ip(per_ip: &Mutex<HashMap<IpAddr, usize>>, ip: IpAddr) {
    let mut map = per_ip.lock().unwrap();
    if let Some(count) = map.get_mut(&ip) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            map.remove(&ip);
        }
    }
}

impl BrokerState {
    /// Admit one public connection from `ip` under the per-IP
    /// concurrent cap and the shared relay pool (lab.27 lane B),
    /// in that order so a saturated source never consumes a pool
    /// permit. Refusals are counted in aggregate metrics only;
    /// the source address is never logged or audited. The per-IP
    /// rate limiter (new connections per minute) still runs
    /// before this in every accept loop: neither bound loosens
    /// the other.
    fn try_acquire_public(&self, ip: IpAddr) -> Result<PublicPermit, PublicRefusal> {
        let ip = public_ip_key(ip);
        {
            let mut map = self.public_per_ip.lock().unwrap();
            let held = map.entry(ip).or_insert(0);
            if *held >= self.public_max_concurrent_per_ip {
                if *held == 0 {
                    map.remove(&ip);
                }
                drop(map);
                self.metrics.inc_public_per_ip_rejected();
                self.note_anomaly(AK::PublicRateLimited);
                return Err(PublicRefusal::PerIp);
            }
            *held += 1;
        }
        match self.public_semaphore.clone().try_acquire_owned() {
            Ok(pool) => Ok(PublicPermit {
                _pool: pool,
                per_ip: self.public_per_ip.clone(),
                ip,
            }),
            Err(_) => {
                release_public_ip(&self.public_per_ip, ip);
                self.metrics.inc_public_pool_rejected();
                Err(PublicRefusal::Pool)
            }
        }
    }
}

async fn http_accept_loop(
    listener: TcpListener,
    state: Arc<BrokerState>,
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
        // Per-IP public request rate, before head parsing: one
        // flooding visitor source cannot starve other tenants.
        if !state
            .public_ip_limiter
            .lock()
            .unwrap()
            .check(peer.ip())
            .is_allowed()
        {
            state.note_anomaly(AK::PublicRateLimited);
            spawn_http_error(
                &state,
                stream,
                429,
                "Too Many Requests",
                "too many requests",
            );
            continue;
        }
        let permit = match state.try_acquire_public(peer.ip()) {
            Ok(p) => p,
            Err(refusal) => {
                let (status, reason, body) = match refusal {
                    PublicRefusal::PerIp => (429, "Too Many Requests", "too many requests"),
                    PublicRefusal::Pool => (503, "Service Unavailable", "broker busy"),
                };
                spawn_http_error(&state, stream, status, reason, body);
                continue;
            }
        };
        let state = state.clone();
        let relay_state = state.clone();
        let task = tokio::spawn(async move {
            let _permit = permit;
            handle_http_conn(stream, peer, state, None, "http").await;
        });
        relay_state.track_relay_task(task);
    }
}

/// Public HTTPS visitor listener: TLS termination with SNI
/// certificate selection, then the same HTTP routing as the plain
/// listener — except the request `Host` must equal the SNI name the
/// certificate was selected for, so a visitor cannot pair one
/// tenant's SNI/certificate with another tenant's Host routing.
async fn https_accept_loop(
    listener: TcpListener,
    state: Arc<BrokerState>,
    tls_acceptor: TlsAcceptor,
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
        if !state
            .public_ip_limiter
            .lock()
            .unwrap()
            .check(peer.ip())
            .is_allowed()
        {
            state.note_anomaly(AK::PublicRateLimited);
            continue;
        }
        let permit = match state.try_acquire_public(peer.ip()) {
            Ok(p) => p,
            // Per-IP cap or pool exhausted: drop at accept, no
            // TLS work and no error oracle (as before).
            Err(_) => continue,
        };
        let state = state.clone();
        let tls_acceptor = tls_acceptor.clone();
        let relay_state = state.clone();
        let task = tokio::spawn(async move {
            let _permit = permit;
            let deadline = state.handshake_timeout;
            let accepted = timeout(deadline, tls_acceptor.accept(stream)).await;
            let Ok(Ok(tls_stream)) = accepted else {
                // Unknown/missing/unverified SNI, a stalled or
                // malformed handshake: drop the connection. No
                // certificate fallback, no HTTP error oracle.
                return;
            };
            let Some(sni) = tls_stream
                .get_ref()
                .1
                .server_name()
                .and_then(normalize_hostname)
            else {
                return;
            };
            handle_http_conn(tls_stream, peer, state, Some(sni), "https").await;
        });
        relay_state.track_relay_task(task);
    }
}

async fn tcp_accept_loop(
    listener: TcpListener,
    session: Arc<SessionHandle>,
    state: Arc<BrokerState>,
) {
    let mut shutdown = session.shutdown_rx();
    loop {
        let accepted = tokio::select! {
            _ = shutdown.changed() => break,
            a = listener.accept() => a,
        };
        let (stream, peer) = match accepted {
            Ok(v) => v,
            Err(_) => break,
        };
        if session.is_shutdown() {
            break;
        }
        let _ = stream.set_nodelay(true);
        if !state
            .public_ip_limiter
            .lock()
            .unwrap()
            .check(peer.ip())
            .is_allowed()
            || !state
                .public_token_limiter
                .lock()
                .unwrap()
                .check(session.token_id.clone())
                .is_allowed()
        {
            state.note_anomaly(AK::PublicRateLimited);
            let mut stream = stream;
            tokio::spawn(async move {
                let _ = stream.shutdown().await;
            });
            continue;
        }
        let permit = match state.try_acquire_public(peer.ip()) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let session = session.clone();
        let conn_state = state.clone();
        let relay_state = state.clone();
        let task = tokio::spawn(async move {
            let _permit = permit;
            match session.open_stream(TunnelKind::Tcp).await {
                Ok(conn) => {
                    relay(
                        session,
                        conn,
                        stream,
                        Vec::new(),
                        conn_state.public_idle_timeout,
                        conn_state.metrics.clone(),
                    )
                    .await
                }
                Err(_) => {
                    conn_state
                        .metrics
                        .inc_stream(Protocol::Tcp, StreamResult::UpstreamError);
                    let mut stream = stream;
                    let _ = stream.shutdown().await;
                }
            }
        });
        relay_state.track_relay_task(task);
    }
    // Listener dropped here: the public TCP port closes with the session.
}

/// Concurrent spawned public refusal error-writes cap
/// (lab.29 lane E).
pub(crate) const MAX_HTTP_ERROR_WRITES: usize = 256;

/// Deadline for one refusal error-write (lab.29 lane E
/// integrator, naming the lab.27 bound): a refused visitor
/// that never reads is cut at this deadline and counted
/// (`tunnello_http_error_write_timeout_total` on the spawned
/// gate path), never holding its write task indefinitely.
pub(crate) const HTTP_ERROR_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Spawn one refusal error-write under the lane E gate; when
/// the gate is full the stream is dropped (closed) at once
/// and counted, never queued.
fn spawn_http_error(
    state: &Arc<BrokerState>,
    mut stream: tokio::net::TcpStream,
    status: u16,
    reason: &'static str,
    body: &'static str,
) {
    let permit = match state.error_write_semaphore.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            state.metrics.inc_http_error_write_rejected();
            drop(stream);
            return;
        }
    };
    let metrics = state.metrics.clone();
    tokio::spawn(async move {
        let _permit = permit;
        if let Err(e) = write_http_error(&mut stream, status, reason, body).await {
            if e.kind() == std::io::ErrorKind::TimedOut {
                metrics.inc_http_error_write_timeout();
            }
        }
    });
}

async fn write_http_error<S>(
    stream: &mut S,
    status: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}\n",
        body.len() + 1
    );
    // Bounded (lab.27): a refused visitor that never reads must
    // not hold its error-write task forever; the refusal paths
    // spawn these without a pool permit.
    match timeout(HTTP_ERROR_WRITE_TIMEOUT, async {
        stream.write_all(response.as_bytes()).await?;
        stream.shutdown().await
    })
    .await
    {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "http error write timed out",
        )),
    }
}

/// Extract the slug from a Host header value for `base_domain`.
/// Returns None for the bare domain, foreign hosts, multi-label prefixes and
/// malformed values — the caller answers 404 and never routes elsewhere.
fn slug_from_host(host: &str, base_domain: &str) -> Option<String> {
    let host = normalize_host_header(host)?;
    let suffix = format!(".{base_domain}");
    let slug = host.strip_suffix(&suffix)?;
    if slug.is_empty() || slug.contains('.') {
        return None;
    }
    Some(slug.to_string())
}

struct ParsedHead {
    method: String,
    target: String,
    host: String,
    /// Head bytes with spoofed X-Forwarded-* removed and broker-set
    /// X-Forwarded-For/Proto/Host inserted, ending with the blank line.
    forwarded_head: Vec<u8>,
    /// Body bytes that arrived together with the head.
    rest: Vec<u8>,
}

fn parse_http_head(
    buf: &[u8],
    head_len: usize,
    peer: SocketAddr,
    proto: &str,
) -> Result<ParsedHead, u16> {
    // Lane A fuzz hardening: this head is forwarded verbatim to the
    // origin, so anything an origin might parse differently than we
    // do is a smuggling/injection shape and is refused here — bare
    // CR/LF, control bytes, obs-fold, space-before-colon, duplicate
    // or non-numeric Content-Length, extra request-line tokens.
    let head = buf.get(..head_len).ok_or(400u16)?;
    for (i, &b) in head.iter().enumerate() {
        match b {
            b'\n' if i == 0 || head[i - 1] != b'\r' => return Err(400),
            b'\r' if head.get(i + 1) != Some(&b'\n') => return Err(400),
            0x00..=0x08 | 0x0b | 0x0c | 0x0e..=0x1f | 0x7f => return Err(400),
            _ => {}
        }
    }
    let head_text = std::str::from_utf8(head).map_err(|_| 400u16)?;
    let mut lines = head_text.split("\r\n");
    let request_line = lines.next().ok_or(400u16)?;
    // Exactly `METHOD SP TARGET SP HTTP/1.x`; tabs/multiple spaces/
    // extra tokens are refused rather than normalised.
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(400u16)?;
    let target = parts.next().ok_or(400u16)?;
    let version = parts.next().ok_or(400u16)?;
    if parts.next().is_some()
        || method.is_empty()
        || !method.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
        || target.is_empty()
        || target.bytes().any(|b| b == b'\t' || b == 0x7f)
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    {
        return Err(400);
    }
    let method = method.to_string();
    let target = target.to_string();
    let mut host: Option<String> = None;
    let mut content_lengths: Vec<String> = Vec::new();
    let mut has_transfer_encoding = false;
    let mut kept_lines: Vec<&str> = vec![request_line];
    for line in lines {
        if line.is_empty() {
            continue;
        }
        // Obs-fold / leading whitespace: refused, never unfolded.
        if line.starts_with([' ', '\t']) {
            return Err(400);
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(400);
        };
        // Header names are RFC 9110 tokens; this also refuses the
        // `Name : value` shape some origins ignore while we route
        // on it (Host/Content-Length disagreement).
        if name.is_empty()
            || !name.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            })
        {
            return Err(400);
        }
        let name_lc = name.to_ascii_lowercase();
        let value = value.trim();
        match name_lc.as_str() {
            "host" => {
                if host.is_some() {
                    return Err(400);
                }
                host = Some(value.to_string());
                kept_lines.push(line);
            }
            "content-length" => {
                // Digits only, must fit u64; duplicates (even
                // identical) are refused — origins disagree on them.
                if value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                    || value.parse::<u64>().is_err()
                {
                    return Err(400);
                }
                content_lengths.push(value.to_string());
                kept_lines.push(line);
            }
            "transfer-encoding" => {
                has_transfer_encoding = true;
                kept_lines.push(line);
            }
            // Visitor-supplied forwarding headers are never trusted: drop
            // them and set our own below (SEC-21).
            "x-forwarded-for" | "x-forwarded-proto" | "x-forwarded-host" | "x-real-ip"
            | "forwarded" => {}
            _ => kept_lines.push(line),
        }
    }
    // Request-smuggling guards: any duplicate Content-Length, or
    // Content-Length together with Transfer-Encoding, are refused.
    if content_lengths.len() > 1 {
        return Err(400);
    }
    if has_transfer_encoding && !content_lengths.is_empty() {
        return Err(400);
    }
    let host = host.ok_or(400u16)?;
    // Absolute-form request target (`GET http://authority/path`): the
    // authority must agree with Host, otherwise a visitor could make
    // the origin see a different vhost than the one we routed on
    // (host-spoofing / cache-poisoning shape). Mismatch = 400.
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        let authority = rest.split('/').next().unwrap_or("");
        match (
            normalize_host_header(authority),
            normalize_host_header(&host),
        ) {
            (Some(a), Some(h)) if a == h => {}
            _ => return Err(400),
        }
    }
    let mut forwarded = String::new();
    for line in kept_lines {
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    forwarded.push_str(&format!("X-Forwarded-For: {}\r\n", peer.ip()));
    forwarded.push_str(&format!("X-Forwarded-Proto: {proto}\r\n"));
    // Normalised host only: raw visitor bytes (case, port, trailing
    // dot) never reach the origin as a forwarding header.
    let forwarded_host = normalize_host_header(&host).unwrap_or_else(|| host.clone());
    forwarded.push_str(&format!("X-Forwarded-Host: {forwarded_host}\r\n"));
    forwarded.push_str("\r\n");
    Ok(ParsedHead {
        method,
        target,
        host,
        forwarded_head: forwarded.into_bytes(),
        rest: buf[head_len..].to_vec(),
    })
}
async fn handle_http_conn<S>(
    mut stream: S,
    peer: SocketAddr,
    state: Arc<BrokerState>,
    expected_host: Option<String>,
    proto: &'static str,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Read the head with a hard size cap and deadline (slowloris guard).
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    let head_len = {
        let read_head = async {
            let mut chunk = [0u8; 8192];
            loop {
                if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                    return Ok::<usize, u16>(pos + 4);
                }
                if buf.len() > MAX_HTTP_HEAD {
                    return Err(431);
                }
                match stream.read(&mut chunk).await {
                    Ok(0) => return Err(400),
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(_) => return Err(400),
                }
            }
        };
        match timeout(HTTP_HEAD_TIMEOUT, read_head).await {
            Ok(Ok(len)) if len <= MAX_HTTP_HEAD => len,
            Ok(Ok(_)) => {
                let _ = write_http_error(
                    &mut stream,
                    431,
                    "Request Header Fields Too Large",
                    "request head too large",
                )
                .await;
                return;
            }
            Ok(Err(431)) => {
                let _ = write_http_error(
                    &mut stream,
                    431,
                    "Request Header Fields Too Large",
                    "request head too large",
                )
                .await;
                return;
            }
            _ => {
                let _ = write_http_error(&mut stream, 400, "Bad Request", "bad request head").await;
                return;
            }
        }
    };

    let parsed = match parse_http_head(&buf, head_len, peer, proto) {
        Ok(p) => p,
        Err(status) => {
            let _ = write_http_error(&mut stream, status, "Bad Request", "bad request head").await;
            return;
        }
    };

    // Routing. One generic 404 for every "no tunnel here" outcome —
    // unknown slug, pending/failed/revoked custom domain, verified
    // domain whose owner has no live HTTP session, malformed host —
    // so probing cannot distinguish them.
    let Some(host) = normalize_host_header(&parsed.host) else {
        let _ = write_http_error(
            &mut stream,
            404,
            "Not Found",
            "tunnello: no tunnel for this host",
        )
        .await;
        return;
    };
    // HTTPS only: the Host must be the exact name the SNI
    // certificate was selected for (both normalised, so case and a
    // trailing dot agree). A mismatch gets the same generic 404 as
    // an unknown host — never another tenant's tunnel.
    if let Some(expected) = &expected_host {
        if &host != expected {
            let _ = write_http_error(
                &mut stream,
                404,
                "Not Found",
                "tunnello: no tunnel for this host",
            )
            .await;
            return;
        }
    }

    // Mock ACME HTTP-01 responder: exact bound host + unguessable
    // token only. Checked before tunnel routing so a challenge can
    // be answered while the domain's tunnel is offline; a token
    // presented under any other host is a plain 404.
    if parsed.method == "GET" {
        if let Some(token) = parsed
            .target
            .strip_prefix("/.well-known/acme-challenge/")
            .filter(|t| {
                !t.is_empty()
                    && t.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        {
            match state.acme_http01_response(token, &host) {
                Some(key_authorization) => {
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                        key_authorization.len(),
                        key_authorization
                    );
                    // Bounded like write_http_error (lab.27): a
                    // non-reading visitor must not hold the
                    // public permit on this write.
                    let _ = timeout(Duration::from_secs(5), async {
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    })
                    .await;
                    return;
                }
                None => {
                    let _ = write_http_error(
                        &mut stream,
                        404,
                        "Not Found",
                        "tunnello: no tunnel for this host",
                    )
                    .await;
                    return;
                }
            }
        }
    }

    let session = if host == state.base_domain || host.ends_with(&format!(".{}", state.base_domain))
    {
        // Broker base domain space: slug routing only. A custom
        // domain can never claim this space, even if a row was
        // inserted into the DB by hand (defence in depth behind the
        // registration check).
        let Some(slug) = slug_from_host(&parsed.host, &state.base_domain) else {
            let _ = write_http_error(
                &mut stream,
                404,
                "Not Found",
                "tunnello: no tunnel for this host",
            )
            .await;
            return;
        };
        let sessions = state.sessions.lock().unwrap();
        sessions.get(&slug).cloned()
    } else if let Some(token_id) = state.custom_domain_owner(&host) {
        // Verified custom domain: route only to a live HTTP session
        // of the owning token, and only while that token is still
        // active with HTTP scope (revoke/rotate/expiry close
        // sessions, this check closes the gap before they die).
        if !state.custom_domain_routable(&host) {
            let _ = write_http_error(
                &mut stream,
                404,
                "Not Found",
                "tunnello: no tunnel for this host",
            )
            .await;
            return;
        }
        let sessions = state.sessions.lock().unwrap();
        sessions
            .values()
            .filter(|s| s.token_id == token_id && s.kinds.contains(&TunnelKind::Http))
            .min_by(|a, b| a.slug.cmp(&b.slug))
            .cloned()
    } else {
        None
    };
    let Some(session) = session else {
        let _ = write_http_error(
            &mut stream,
            404,
            "Not Found",
            "tunnello: no tunnel for this host",
        )
        .await;
        return;
    };
    if !session.kinds.contains(&TunnelKind::Http) {
        let _ = write_http_error(
            &mut stream,
            404,
            "Not Found",
            "tunnello: no http tunnel for this host",
        )
        .await;
        return;
    }

    // Per-token public rate: visitor flood aimed at one tenant is
    // shed here; other tenants' tunnels are unaffected.
    if !state
        .public_token_limiter
        .lock()
        .unwrap()
        .check(session.token_id.clone())
        .is_allowed()
    {
        state.note_anomaly(AK::PublicRateLimited);
        let _ = write_http_error(&mut stream, 429, "Too Many Requests", "too many requests").await;
        return;
    }
    let request_started = std::time::Instant::now();
    let conn = match session.open_stream(TunnelKind::Http).await {
        Ok(c) => c,
        Err(_) => {
            state
                .metrics
                .inc_stream(Protocol::Http, StreamResult::UpstreamError);
            let _ = write_http_error(
                &mut stream,
                502,
                "Bad Gateway",
                "tunnello: tunnel client did not accept the stream",
            )
            .await;
            return;
        }
    };

    // Forward the (header-augmented) head plus any body bytes already read,
    // then relay raw bytes both ways. WebSocket upgrade and SSE work because
    // the relay is byte-transparent after the head.
    let mut initial = parsed.forwarded_head;
    initial.extend_from_slice(&parsed.rest);
    relay(
        session,
        conn,
        stream,
        initial,
        state.public_idle_timeout,
        state.metrics.clone(),
    )
    .await;
    state
        .metrics
        .observe_request_duration(Protocol::Http, request_started.elapsed().as_secs_f64());
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Bidirectional raw relay between a public socket and one tunnel stream.
/// Credit gates public->client reads (no read while credit is 0, so a slow
/// client backpressures the visitor instead of broker memory); inbound
/// bytes are written to the visitor and credit is re-granted after each
/// drained chunk. Half-close is propagated in both directions.
///
/// Idle deadline (lab.27 lane B): `idle_timeout` after the last
/// byte moved in either direction the relay closes the stream
/// (fail-closed) and the caller releases the pool/per-IP
/// permits. Every await that can block inside the relay — the
/// initial head send, the visitor write + credit grant, and the
/// credit/bandwidth wait inside `send_data_chunked` — is bounded
/// by the same deadline, so a blocked write cannot outlive it
/// either. Credit grants alone do not reset the deadline: only
/// bytes (or a half-close) count as activity. Reaps are counted
/// in aggregate metrics; no source identity is recorded.
async fn relay<S>(
    session: Arc<SessionHandle>,
    conn: StreamConn,
    stream: S,
    initial: Vec<u8>,
    idle_timeout: Duration,
    metrics: Arc<Metrics>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let StreamConn {
        state: stream_state,
        mut inbound_rx,
    } = conn;
    let stream_id = stream_state.id;
    let (mut read_half, mut write_half) = tokio::io::split(stream);

    let mut idle_deadline = TokioInstant::now() + idle_timeout;
    if !initial.is_empty() {
        match timeout_at(
            idle_deadline,
            session.send_data_chunked(&stream_state, &initial),
        )
        .await
        {
            Ok(Ok(())) => {
                idle_deadline = TokioInstant::now() + idle_timeout;
            }
            Ok(Err(_)) => {
                session.cleanup_stream(stream_id, true);
                let _ = write_half.shutdown().await;
                return;
            }
            Err(_) => {
                metrics.inc_public_idle_timeout();
                session.cleanup_stream(stream_id, true);
                let _ = write_half.shutdown().await;
                return;
            }
        }
    }

    let mut public_eof = false;
    let mut client_eof = false;
    let mut credit_rx = stream_state.credit_rx();
    let mut abort_rx = stream_state.abort_rx();
    let mut shutdown_rx = session.shutdown_rx();

    loop {
        if public_eof && client_eof {
            break;
        }
        if stream_state.is_aborted() || session.is_shutdown() {
            break;
        }
        let credit = stream_state.credit_available();
        let can_read = !public_eof && credit > 0;
        let read_size = (credit as usize).min(tunnello_proto::RECOMMENDED_CHUNK);
        let mut read_buf = vec![0u8; read_size.max(1)];

        tokio::select! {
            _ = shutdown_rx.changed() => {
                session.cleanup_stream(stream_id, false);
                break;
            }
            _ = abort_rx.changed() => {
                // Stream aborted elsewhere (client Close, slow-stream close,
                // revoke). Discard and close the public socket.
                break;
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                // No bytes in either direction for the whole idle
                // window: reap fail-closed, releasing the stream
                // slot and (via the caller) the pool/per-IP permits.
                metrics.inc_public_idle_timeout();
                session.cleanup_stream(stream_id, true);
                break;
            }
            event = inbound_rx.recv(), if !client_eof => {
                match event {
                    Some(InboundEvent::Data(data)) => {
                        let len = data.len() as u32;
                        idle_deadline = TokioInstant::now() + idle_timeout;
                        // The visitor write and the credit grant
                        // (bandwidth debt wait) are bounded by the
                        // idle deadline: a visitor that stops
                        // reading cannot hold the relay past it.
                        let drained = async {
                            if write_half.write_all(&data).await.is_err() {
                                return false;
                            }
                            session.grant_credit(&stream_state, len).await;
                            true
                        };
                        match timeout_at(idle_deadline, drained).await {
                            Ok(true) => {}
                            Ok(false) => {
                                session.cleanup_stream(stream_id, true);
                                break;
                            }
                            Err(_) => {
                                metrics.inc_public_idle_timeout();
                                session.cleanup_stream(stream_id, true);
                                break;
                            }
                        }
                    }
                    Some(InboundEvent::HalfClose) => {
                        client_eof = true;
                        idle_deadline = TokioInstant::now() + idle_timeout;
                        let _ = timeout_at(idle_deadline, write_half.shutdown()).await;
                    }
                    None => {
                        // Inbound channel dropped: stream was cleaned up.
                        break;
                    }
                }
            }
            read = read_half.read(&mut read_buf), if can_read => {
                match read {
                    Ok(0) => {
                        public_eof = true;
                        idle_deadline = TokioInstant::now() + idle_timeout;
                        if let Ok(frame) = Frame::new(Opcode::HalfClose, stream_id, Vec::new()) {
                            let _ = timeout_at(
                                idle_deadline.min(
                                    TokioInstant::now() + Duration::from_secs(5),
                                ),
                                session.send_frame_await(frame),
                            )
                            .await;
                        }
                    }
                    Ok(n) => {
                        idle_deadline = TokioInstant::now() + idle_timeout;
                        // Credit/bandwidth waits inside the send
                        // are bounded by the idle deadline.
                        match timeout_at(
                            idle_deadline,
                            session.send_data_chunked(&stream_state, &read_buf[..n]),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) => {
                                session.cleanup_stream(stream_id, true);
                                break;
                            }
                            Err(_) => {
                                metrics.inc_public_idle_timeout();
                                session.cleanup_stream(stream_id, true);
                                break;
                            }
                        }
                    }
                    Err(_) => {
                        session.cleanup_stream(stream_id, true);
                        break;
                    }
                }
            }
            _ = credit_rx.changed(), if !public_eof && credit == 0 => {
                // Credit arrived (or stream aborted); loop re-evaluates.
                if stream_state.is_aborted() {
                    break;
                }
            }
        }
    }

    session.cleanup_stream(stream_id, false);
    let _ = timeout(Duration::from_secs(5), write_half.shutdown()).await;
}

/// The one broker log line emitted when a tunnel session is accepted.
/// Identity-free by construction (SL-W3-1): it takes only the tunnel
/// kinds, so slug/session-id/token identity cannot reach the log
/// through this line. Operator correlation lives in the dashboard
/// (authenticated) and the audit token-id column, not in plain logs.
fn session_accepted_log(kinds: &[TunnelKind]) -> String {
    format!("tunnello-broker: session accepted tunnels {kinds:?}")
}

#[cfg(test)]
mod public_permit_tests {
    use super::*;

    #[test]
    fn ipv4_mapped_source_shares_ipv4_allowance_key() {
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(public_ip_key(mapped), v4);
        assert_eq!(public_ip_key(v4), v4);
        let v6: IpAddr = "2001:db8::7".parse().unwrap();
        assert_eq!(public_ip_key(v6), v6);
    }

    #[test]
    fn release_removes_entry_at_zero() {
        let map = Mutex::new(HashMap::from([("192.0.2.7".parse::<IpAddr>().unwrap(), 1)]));
        release_public_ip(&map, "192.0.2.7".parse().unwrap());
        assert!(map.lock().unwrap().is_empty());
        // Releasing an absent source is a no-op, never a panic
        // or a negative count.
        release_public_ip(&map, "192.0.2.7".parse().unwrap());
        assert!(map.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod log_privacy_tests {
    use super::*;

    #[test]
    fn session_log_contains_no_slug_or_session_identity() {
        // Planted identity values a regression might re-add to the
        // format string; the line must contain none of them, nor the
        // words that would label them.
        let line = session_accepted_log(&[TunnelKind::Http, TunnelKind::Tcp]);
        for planted in [
            "demo-secret-shop",
            "sess-0123456789abcdef",
            "tok-0123456789abcdef",
            "slug",
            "session_id",
            "token",
        ] {
            assert!(
                !line.contains(planted),
                "log line leaks {planted:?}: {line}"
            );
        }
        assert_eq!(
            line,
            "tunnello-broker: session accepted tunnels [Http, Tcp]"
        );
    }

    #[test]
    fn audit_retention_config_is_validated() {
        for bad in [0, -1, MAX_AUDIT_RETENTION_DAYS + 1] {
            let config = BrokerConfig {
                audit_retention_days: bad,
                ..BrokerConfig::default()
            };
            assert!(validate_config(&config).is_err(), "retention {bad} refused");
        }
        let config = BrokerConfig::default();
        assert_eq!(
            config.audit_retention_days, DEFAULT_AUDIT_RETENTION_DAYS,
            "default retention is the documented 90 days"
        );
        assert!(validate_config(&config).is_ok());
    }
}

#[cfg(test)]
mod http_head_fuzz_tests {
    //! Deterministic seeded fuzzing of parse_http_head (release-lab
    //! Lane A). Invariants for any accepted head: the forwarded head
    //! contains no bare CR/LF or control bytes (header injection /
    //! request smuggling shape), at most one Content-Length, never
    //! Content-Length + Transfer-Encoding together, and exactly one
    //! broker-set X-Forwarded-For. Rejection is always Ok; a panic
    //! never is. Iterations: TUNNELLO_FUZZ_ITERS (default 100_000).
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    const SEEDS: &[&[u8]] = &[
        b"GET / HTTP/1.1\r\nHost: abc.tunnello.top\r\n\r\n",
        b"POST /x HTTP/1.1\r\nHost: a.b\r\nContent-Length: 5\r\nX-A: 1\r\n\r\nhello",
        b"GET http://abc.tunnello.top/p HTTP/1.0\r\nHost: abc.tunnello.top\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.b\r\nX-Forwarded-For: 1.2.3.4\r\nCookie: a=b\r\n\r\n",
    ];

    fn check(buf: &[u8]) {
        let peer: SocketAddr = "203.0.113.7:12345".parse().unwrap();
        let head_len = find_subslice(buf, b"\r\n\r\n")
            .map(|p| p + 4)
            .unwrap_or(buf.len());
        if let Ok(parsed) = parse_http_head(buf, head_len, peer, "http") {
            let fwd = &parsed.forwarded_head;
            for (i, &b) in fwd.iter().enumerate() {
                assert!(
                    b == b'\t'
                        || (0x20..0x7f).contains(&b)
                        || b >= 0x80
                        || b == b'\r'
                        || b == b'\n',
                    "control byte {b:#x} in forwarded head: {:?}",
                    String::from_utf8_lossy(fwd)
                );
                if b == b'\n' {
                    assert!(
                        i > 0 && fwd[i - 1] == b'\r',
                        "bare LF forwarded: {:?}",
                        String::from_utf8_lossy(fwd)
                    );
                }
                if b == b'\r' {
                    assert!(fwd.get(i + 1) == Some(&b'\n'), "bare CR forwarded");
                }
            }
            let text = String::from_utf8_lossy(fwd).to_ascii_lowercase();
            let count = |name: &str| text.lines().filter(|l| l.starts_with(name)).count();
            assert_eq!(count("x-forwarded-for:"), 1, "spoofed XFF survived: {text}");
            assert!(
                count("content-length:") <= 1,
                "duplicate CL forwarded: {text}"
            );
            assert!(
                !(count("content-length:") > 0 && count("transfer-encoding:") > 0),
                "CL+TE forwarded: {text}"
            );
        }
    }

    #[test]
    fn fuzz_parse_http_head_invariants() {
        let iters: usize = std::env::var("TUNNELLO_FUZZ_ITERS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(100_000);
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        // Byte pool biased to HTTP structure so mutations stay near-valid.
        const POOL: &[u8] = b"GETPOST/ HTTP1.1\r\n:HostContent-LengthTransfer-EncodingchunkedX-Forwarded-For\x00\x0b\x0c\t\x7f0123456789.,;=";
        for i in 0..iters {
            let buf: Vec<u8> = match i % 3 {
                0 => (0..rng.below(200))
                    .map(|_| POOL[rng.below(POOL.len())])
                    .collect(),
                _ => {
                    let mut b = SEEDS[rng.below(SEEDS.len())].to_vec();
                    for _ in 0..=rng.below(8) {
                        match rng.below(3) {
                            0 if !b.is_empty() => {
                                let p = rng.below(b.len());
                                b[p] = POOL[rng.below(POOL.len())];
                            }
                            1 => {
                                let p = rng.below(b.len() + 1);
                                b.insert(p, POOL[rng.below(POOL.len())]);
                            }
                            _ if b.len() > 1 => {
                                b.remove(rng.below(b.len()));
                            }
                            _ => {}
                        }
                    }
                    b
                }
            };
            check(&buf);
        }
    }

    #[test]
    fn regression_smuggling_shapes_rejected() {
        let peer: SocketAddr = "203.0.113.7:12345".parse().unwrap();
        let bad: &[&[u8]] = &[
            // Bare LF header injection inside a value.
            b"GET / HTTP/1.1\r\nHost: a.b\r\nX-A: 1\nInjected: 2\r\n\r\n",
            // Bare LF in request line.
            b"GET / HTTP/1.1\nInjected: 2\r\nHost: a.b\r\n\r\n",
            // Space before colon (origin may not see this as Host/CL).
            b"GET / HTTP/1.1\r\nHost : a.b\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.b\r\nContent-Length : 5\r\n\r\n",
            // Obs-fold continuation.
            b"GET / HTTP/1.1\r\nHost: a.b\r\n folded\r\n\r\n",
            // Non-numeric / signed / duplicate Content-Length.
            b"POST / HTTP/1.1\r\nHost: a.b\r\nContent-Length: 5x\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.b\r\nContent-Length: +5\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.b\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.b\r\nContent-Length: 99999999999999999999\r\n\r\n",
            // Control byte in header value / request line.
            b"GET / HTTP/1.1\r\nHost: a.b\r\nX-A: \x0b1\r\n\r\n",
            b"GET /\x00 HTTP/1.1\r\nHost: a.b\r\n\r\n",
            // Extra request-line token / bogus version.
            b"GET / HTTP/1.1 EXTRA\r\nHost: a.b\r\n\r\n",
            b"GET / HTTP/9.9\r\nHost: a.b\r\n\r\n",
            b"GET / XYZ/1.1\r\nHost: a.b\r\n\r\n",
            // Tab inside target / separator in method (QC release-lab):
            // some origins split on tab, disagreeing with our routing.
            b"GET /\tfoo HTTP/1.1\r\nHost: a.b\r\n\r\n",
            b"GE(T / HTTP/1.1\r\nHost: a.b\r\n\r\n",
        ];
        for raw in bad {
            let head_len = find_subslice(raw, b"\r\n\r\n")
                .map(|p| p + 4)
                .unwrap_or(raw.len());
            assert!(
                parse_http_head(raw, head_len, peer, "http").is_err(),
                "must reject: {:?}",
                String::from_utf8_lossy(raw)
            );
        }
        // head_len beyond the buffer must be an error, never a panic.
        assert!(parse_http_head(b"GET / HTTP/1.1\r\n\r\n", 9999, peer, "http").is_err());
        // A normal request still passes.
        let ok = b"POST /x HTTP/1.1\r\nHost: a.b\r\nContent-Length: 5\r\nX-A: 1\r\n\r\nhello";
        let head_len = find_subslice(ok, b"\r\n\r\n").unwrap() + 4;
        assert!(parse_http_head(ok, head_len, peer, "http").is_ok());
    }
}

#[cfg(test)]
mod domain_task_bounded_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    }

    /// D1: gate full -> excess refused fast, nothing queued.
    #[test]
    fn gate_full_refuses_fast_without_queueing() {
        let rt = runtime();
        rt.block_on(async {
            let gate = Arc::new(Semaphore::new(MAX_DOMAIN_TASKS));
            let started = Arc::new(AtomicU64::new(0));
            let mut joins = Vec::new();
            for _ in 0..MAX_DOMAIN_TASKS {
                let gate = gate.clone();
                let started = started.clone();
                joins.push(tokio::spawn(async move {
                    run_domain_task_bounded(&gate, Duration::from_secs(10), move || {
                        started.fetch_add(1, AtomicOrdering::SeqCst);
                        std::thread::sleep(Duration::from_millis(900));
                        1
                    })
                    .await
                }));
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
            assert_eq!(
                started.load(AtomicOrdering::SeqCst),
                MAX_DOMAIN_TASKS as u64
            );
            let t0 = std::time::Instant::now();
            for _ in 0..8 {
                let outcome = run_domain_task_bounded(&gate, Duration::from_secs(10), || 2).await;
                assert_eq!(outcome, DomainTaskOutcome::Busy);
            }
            assert!(
                t0.elapsed() < Duration::from_secs(2),
                "refusal must be fast"
            );
            for join in joins {
                assert_eq!(join.await.unwrap(), DomainTaskOutcome::Completed(1));
            }
            // Gate recovered: a new task completes.
            let after = run_domain_task_bounded(&gate, Duration::from_secs(5), || 3).await;
            assert_eq!(after, DomainTaskOutcome::Completed(3));
        });
    }

    /// D2: deadline cuts the await; permit stays with the
    /// blocking work past the deadline, then frees.
    #[test]
    fn deadline_times_out_and_permit_held_until_work_ends() {
        let rt = runtime();
        rt.block_on(async {
            let gate = Arc::new(Semaphore::new(1));
            let t0 = std::time::Instant::now();
            let outcome = run_domain_task_bounded(&gate, Duration::from_millis(200), || {
                std::thread::sleep(Duration::from_millis(1100));
                7
            })
            .await;
            assert_eq!(outcome, DomainTaskOutcome::TimedOut);
            assert!(t0.elapsed() < Duration::from_millis(800));
            let busy = run_domain_task_bounded(&gate, Duration::from_millis(200), || 8).await;
            assert_eq!(busy, DomainTaskOutcome::Busy, "no second task queued");
            tokio::time::sleep(Duration::from_millis(1200)).await;
            let after = run_domain_task_bounded(&gate, Duration::from_secs(5), || 9).await;
            assert_eq!(after, DomainTaskOutcome::Completed(9));
        });
    }

    /// Panic fails closed and releases the gate.
    #[test]
    fn panicking_domain_task_fails_closed() {
        let rt = runtime();
        rt.block_on(async {
            let gate = Arc::new(Semaphore::new(1));
            let outcome = run_domain_task_bounded(&gate, Duration::from_secs(5), || -> i32 {
                panic!("simulated resolver panic")
            })
            .await;
            assert_eq!(outcome, DomainTaskOutcome::Failed);
            let after = run_domain_task_bounded(&gate, Duration::from_secs(5), || 3).await;
            assert_eq!(after, DomainTaskOutcome::Completed(3));
        });
    }
}

#[cfg(test)]
mod refusal_audit_shutdown_tests {
    use super::*;

    /// F-R5: coalesce accounting exact per unit.
    #[test]
    fn refusal_audit_coalesce_accounting() {
        let c = RefusalAuditCoalescer::new();
        for _ in 0..100 {
            c.emit("quota_refused", Some("tok1"), "reason=monthly");
        }
        assert_eq!(c.emitted.load(Ordering::SeqCst), 100);
        assert_eq!(c.coalesced.load(Ordering::SeqCst), 99);
        assert_eq!(c.dropped.load(Ordering::SeqCst), 0);
        let entries = c.take_all();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].count, 100);
        assert_eq!(c.mark_written(entries[0].count), AuditResolution::Normal);
        // Exact per unit: 100 emitted = 1 written row +
        // 99 coalesced + 0 dropped.
        assert_eq!(
            c.emitted.load(Ordering::SeqCst),
            c.written.load(Ordering::SeqCst)
                + c.coalesced.load(Ordering::SeqCst)
                + c.dropped.load(Ordering::SeqCst)
        );
    }

    /// F-R5: distinct-key flood drops counted, queue bounded.
    #[test]
    fn refusal_audit_queue_cap_drops_counted() {
        let c = RefusalAuditCoalescer::new();
        for i in 0..(REFUSAL_AUDIT_QUEUE_CAP + 50) {
            c.emit("auth_lockout", None, &format!("reason=r{i}"));
        }
        assert_eq!(c.queued_len(), REFUSAL_AUDIT_QUEUE_CAP);
        assert_eq!(c.dropped.load(Ordering::SeqCst), 50);
        assert_eq!(
            c.emitted.load(Ordering::SeqCst),
            REFUSAL_AUDIT_QUEUE_CAP as u64 + 50
        );
    }

    /// F-R2: drain deadline cuts a stuck task, fast tasks pass.
    #[test]
    fn drain_deadline_cuts_stuck_task() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let fast = tokio::spawn(async {});
            let stuck = tokio::spawn(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
            let force = AtomicBool::new(false);
            let t0 = std::time::Instant::now();
            let cut =
                drain_tasks_bounded(vec![fast, stuck], Duration::from_millis(300), &force).await;
            assert_eq!(cut, 1);
            assert!(t0.elapsed() < Duration::from_secs(2));
            let done = tokio::spawn(async {});
            assert_eq!(
                drain_tasks_bounded(vec![done], Duration::from_secs(2), &force).await,
                0
            );
            // Second-signal force cuts immediately, counted.
            let stuck = tokio::spawn(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
            force.store(true, Ordering::SeqCst);
            let t0 = std::time::Instant::now();
            assert_eq!(
                drain_tasks_bounded(vec![stuck], Duration::from_secs(60), &force).await,
                1
            );
            assert!(t0.elapsed() < Duration::from_secs(2));
        });
    }

    /// F-R6: shutdown close counts queued + in-flight as
    /// dropped; invariant exact; late emits drop counted.
    #[test]
    fn refusal_audit_close_counts_dropped_exact() {
        let c = RefusalAuditCoalescer::new();
        for _ in 0..10 {
            c.emit("quota_refused", Some("tok1"), "reason=monthly");
        }
        for _ in 0..3 {
            c.emit("auth_lockout", None, "reason=brute_force_guard");
        }
        let inflight = c.take_all();
        assert_eq!(inflight.len(), 2);
        c.emit("anomaly", None, "kind=public_rate_limited total=100");
        assert_eq!(c.close_count_dropped(), 14);
        assert_eq!(c.close_count_dropped(), 0);
        c.emit("quota_refused", Some("tok1"), "reason=monthly");
        assert_eq!(c.emitted.load(Ordering::SeqCst), 15);
        assert_eq!(
            c.emitted.load(Ordering::SeqCst),
            c.written.load(Ordering::SeqCst)
                + c.coalesced.load(Ordering::SeqCst)
                + c.dropped.load(Ordering::SeqCst)
        );
        // A late worker completion never double-counts.
        assert_eq!(c.mark_written(10), AuditResolution::AlreadyCounted);
        assert_eq!(c.written.load(Ordering::SeqCst), 0);
    }

    /// Lab.32 lane F: the entry already inside its blocking
    /// write at close is counted dropped provisionally, so
    /// emitted = written + coalesced + dropped holds at
    /// shutdown return (process exit loses the row inside
    /// the dropped term). A late landing transfers it to
    /// written + coalesced exactly once; a late failure
    /// leaves it dropped, counted once.
    #[test]
    fn refusal_audit_writing_entry_not_double_counted_at_close() {
        let c = RefusalAuditCoalescer::new();
        for _ in 0..40 {
            c.emit("quota_refused", Some("tok1"), "reason=monthly");
        }
        let taken = c.take_all();
        assert_eq!(taken.len(), 1);
        assert!(c.begin_write(taken[0].count));
        for _ in 0..5 {
            c.emit("auth_lockout", None, "reason=brute_force_guard");
        }
        // Queued 5 + pending writing 40 all drop at close:
        // exact at shutdown return, pending included.
        assert_eq!(c.close_count_dropped(), 45);
        assert_eq!(c.dropped.load(Ordering::SeqCst), 45);
        assert_eq!(c.coalesced.load(Ordering::SeqCst), 0);
        assert_eq!(
            c.emitted.load(Ordering::SeqCst),
            c.written.load(Ordering::SeqCst)
                + c.coalesced.load(Ordering::SeqCst)
                + c.dropped.load(Ordering::SeqCst)
        );
        assert!(!c.begin_write(5), "no new write may begin after close");
        assert_eq!(
            c.mark_written(40),
            AuditResolution::LateAfterClose,
            "late landing transfers out of dropped"
        );
        assert_eq!(c.written.load(Ordering::SeqCst), 1);
        assert_eq!(c.dropped.load(Ordering::SeqCst), 5);
        assert_eq!(c.coalesced.load(Ordering::SeqCst), 39);
        assert_eq!(
            c.emitted.load(Ordering::SeqCst),
            c.written.load(Ordering::SeqCst)
                + c.coalesced.load(Ordering::SeqCst)
                + c.dropped.load(Ordering::SeqCst)
        );

        let c = RefusalAuditCoalescer::new();
        for _ in 0..7 {
            c.emit("quota_refused", Some("tok1"), "reason=monthly");
        }
        let taken = c.take_all();
        assert!(c.begin_write(taken[0].count));
        assert_eq!(c.close_count_dropped(), 7);
        assert_eq!(c.dropped.load(Ordering::SeqCst), 7);
        assert_eq!(
            c.mark_failed(7),
            AuditResolution::LateAfterClose,
            "failed late write stays dropped, counted once"
        );
        assert_eq!(c.dropped.load(Ordering::SeqCst), 7);
        assert_eq!(c.coalesced.load(Ordering::SeqCst), 0);
        assert_eq!(
            c.emitted.load(Ordering::SeqCst),
            c.written.load(Ordering::SeqCst)
                + c.coalesced.load(Ordering::SeqCst)
                + c.dropped.load(Ordering::SeqCst)
        );
    }

    /// Lab.31 lane F: the shutdown sweep closes claims
    /// atomically; no fixed/random claim lands after it.
    #[test]
    fn slug_claims_closed_after_shutdown_sweep() {
        let mut registry = SlugRegistry::new();
        registry.claim_fixed("lab31-live", 1, "hash-a").unwrap();
        assert!(registry.claim_still_live("lab31-live", 1));
        assert!(!registry.claim_still_live("lab31-live", 2));
        assert_eq!(registry.release_all_to_freeze(), 1);
        assert!(!registry.claim_still_live("lab31-live", 1));
        assert!(registry.claim_fixed("lab31-late", 2, "hash-b").is_err());
        assert!(registry.claim_random(2, "hash-b").is_err());
        assert!(!registry.contains("lab31-late"));
        assert_eq!(registry.len(), 0);
    }

    /// Lab.30 lane F: after shutdown close counts taken
    /// entries dropped, the worker gate is closed so entries
    /// not yet started are never written late.
    #[test]
    fn refusal_audit_closed_gate_blocks_late_writes() {
        let c = RefusalAuditCoalescer::new();
        for i in 0..3 {
            c.emit("auth_lockout", None, &format!("reason=r{i}"));
        }
        let taken = c.take_all();
        assert_eq!(taken.len(), 3);
        assert!(!c.is_closed());
        assert_eq!(c.close_count_dropped(), 3);
        assert!(c.is_closed(), "worker must skip remaining taken entries");
        assert_eq!(c.dropped.load(Ordering::SeqCst), 3);
        assert_eq!(c.written.load(Ordering::SeqCst), 0);
    }
}

// Lab.38 lane F residual, dynamic (unit fixture, real broker
// + real store, no mocks): a cleanup that already won
// `claim_cleanup` but is preempted in the sync segment before
// registering in `pending_cleanups`. The streams-lock barrier
// widens that segment deterministically: cleanup claims,
// unmaps itself, then blocks inside `close_all_streams`
// before the pending registration (baseline ordering), while
// shutdown's sweep (session no longer mapped; claim already
// lost) and rescue take (nothing registered yet) both pass
// it by. When cleanup resumes it registers, then is cut at
// the saturated admission gate — the entry is orphaned and
// lease release / quota flush / `session_close` never land.
// The fix registers atomically with the claim, so rescue
// lands the blocking half exactly once (force = detached,
// lands while the process stays alive; open < close).
// Baseline: leases=1, events=[session_open], quota_active=1
// at shutdown return and at quiescence.
#[cfg(test)]
mod cleanup_claimed_before_register_tests {
    use super::*;

    fn lease_count(db: &Path, slug: &str) -> i64 {
        let conn = rusqlite::Connection::open(db).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM ha_slug_leases WHERE slug = ?1",
            [slug],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn audit_session_events(db: &Path) -> Vec<String> {
        let conn = rusqlite::Connection::open(db).unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT event FROM audit_log \
                 WHERE event IN ('session_open','session_close') ORDER BY id",
            )
            .unwrap();
        let rows = stmt.query_map([], |row| row.get::<_, String>(0)).unwrap();
        rows.map(|r| r.unwrap()).collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cleanup_claimed_before_register_lands_exactly_once_via_rescue() {
        let dir = std::env::temp_dir().join(format!(
            "tunnello-lab38f-{}-{}",
            std::process::id(),
            generate_slug()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("tokens.db");
        let store = TokenStore::open(&db).unwrap();
        let (record, _token) = store
            .create_token(NewToken {
                slug: Some("lab38-cleanup".to_string()),
                scopes: vec![TunnelKind::Http],
                max_sessions: Some(1),
                ..NewToken::default()
            })
            .unwrap();
        let tokens = store.list_tokens(false).unwrap();
        let broker = start_broker(BrokerConfig {
            tokens,
            store: Some(store),
            slug_freeze_file: Some(slug_freeze_path_for_store(&db)),
            base_domain: "localhost".to_string(),
            max_concurrent_admissions: 1,
            ..BrokerConfig::default()
        })
        .await
        .expect("broker starts");
        let state = broker.state.clone();

        // Admit + register a live session exactly as the
        // connection handler does after admission, with the
        // lease row and `session_open` audit landed.
        let owner = state.next_owner.fetch_add(1, Ordering::SeqCst);
        let (slug, quota_runtime) = match admit_session(&state, &record, Limits::default(), owner) {
            AdmissionOutcome::Admitted {
                slug,
                quota_runtime,
            } => (slug, quota_runtime),
            _ => panic!("admission must succeed"),
        };
        assert_eq!(slug, "lab38-cleanup");
        let (outbound_tx, _outbound_rx) = mpsc::channel(16);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let (force_close_tx, _force_close_rx) = watch::channel(false);
        let session = Arc::new(SessionHandle::new(
            slug.clone(),
            format!("sess-{}", generate_slug()),
            owner,
            record.id.clone(),
            record.token_hash.clone(),
            vec![TunnelKind::Http],
            Limits::default(),
            record.expires_at,
            quota_runtime,
            state.udp_bind_ip,
            state.udp_idle_timeout,
            state.udp_limits,
            outbound_tx,
            shutdown_tx,
            force_close_tx,
            state.stats.clone(),
        ));
        state
            .sessions
            .lock()
            .unwrap()
            .insert(slug.clone(), session.clone());
        state.metrics.session_opened();
        assert!(state.audit("session_open", Some(&record.id), ""));
        assert_eq!(lease_count(&db, "lab38-cleanup"), 1, "lease landed");
        assert_eq!(audit_session_events(&db), vec!["session_open".to_string()]);
        assert_eq!(broker.session_count(), 1);
        assert_eq!(
            broker.quota_snapshot(&record.id).unwrap().active_sessions,
            1,
            "quota slot active"
        );

        // Saturate the single admission-gate permit so a
        // resumed cleanup is cut queueing for the gate, and
        // hold the streams lock so cleanup blocks in the sync
        // segment after claiming + unmapping, before the
        // pending registration (baseline ordering).
        let _gate_permit = state
            .admission_semaphore
            .clone()
            .acquire_owned()
            .await
            .unwrap();
        let streams_guard = session.streams_guard_for_test();
        let cleanup_state = state.clone();
        let cleanup_session_handle = session.clone();
        let cleanup_task = tokio::spawn(async move {
            cleanup_session(&cleanup_state, &cleanup_session_handle).await;
        });
        state.conn_tasks.lock().unwrap().push(cleanup_task);
        // Claimed + unmapped is observable: session_count 0
        // while cleanup has not finished (blocked on the
        // streams barrier). Registration state at this point
        // is exactly the residual window.
        let mut unmapped = false;
        for _ in 0..500 {
            if broker.session_count() == 0 {
                unmapped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(unmapped, "cleanup claimed and unmapped the session");
        eprintln!(
            "barrier state: pending_cleanups={}",
            state.pending_cleanups.lock().unwrap().len()
        );

        // Force shutdown: sweep sees no mapped session, rescue
        // takes whatever is registered by now.
        broker.force_shutdown();
        timeout(Duration::from_secs(10), broker.shutdown())
            .await
            .expect("shutdown resolves");
        assert!(
            broker.metrics_snapshot().shutdown_drain_cut_total >= 1,
            "cleanup task must be cut, not drained"
        );
        // Let cleanup resume: baseline registers late, then
        // the abort cuts it at the saturated gate and the
        // entry is orphaned; fixed code already registered
        // at claim time and rescue lands it detached.
        drop(streams_guard);
        let leases = lease_count(&db, "lab38-cleanup");
        let events = audit_session_events(&db);
        let active = broker
            .quota_snapshot(&record.id)
            .map(|q| q.active_sessions)
            .unwrap_or(0);
        eprintln!("at shutdown return: leases={leases} events={events:?} quota_active={active}");
        let mut landed = false;
        for _ in 0..300 {
            if lease_count(&db, "lab38-cleanup") == 0
                && audit_session_events(&db)
                    == vec!["session_open".to_string(), "session_close".to_string()]
                && broker
                    .quota_snapshot(&record.id)
                    .map(|q| q.active_sessions)
                    .unwrap_or(0)
                    == 0
            {
                landed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            landed,
            "claimed-but-unregistered cleanup must land exactly once via rescue \
             (leases={} events={:?} quota_active={})",
            lease_count(&db, "lab38-cleanup"),
            audit_session_events(&db),
            broker
                .quota_snapshot(&record.id)
                .map(|q| q.active_sessions)
                .unwrap_or(0)
        );
        let frozen = load_slug_freeze_file(&slug_freeze_path_for_store(&db)).unwrap();
        assert!(
            frozen.iter().any(|f| f.slug == "lab38-cleanup"),
            "slug stays frozen: {frozen:?}"
        );
        // Exactly once at quiescence: no duplicate close.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            audit_session_events(&db),
            vec!["session_open".to_string(), "session_close".to_string()],
            "no duplicate session_close at quiescence"
        );
        assert_eq!(lease_count(&db, "lab38-cleanup"), 0, "no lease residue");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
