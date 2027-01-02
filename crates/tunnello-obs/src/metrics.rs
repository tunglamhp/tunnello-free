//! Fixed-schema metrics with Prometheus text exposition.
//!
//! Privacy/cardinality contract (Wave 3, R3 log-privacy):
//! - Every label value comes from a closed enum in this module. There is
//!   deliberately **no API that accepts a free-form label name or value**,
//!   so a slug, token, IP address or customer hostname cannot become a
//!   label, and the number of series is bounded by [`MAX_SERIES`] no
//!   matter how many tenants/sessions the broker serves. The one
//!   indexed label is the certificate slot (`slot`): the three fixed
//!   slots plus `https-custom-<index>` for a custom-domain slot, where
//!   the index is the slot's position in operator configuration order
//!   (never the domain) and is hard-capped by
//!   [`MAX_CERT_CUSTOM_SLOTS`] in this module, so even a caller bug
//!   cannot mint series past the cap (lab.17 lane B).
//! - The only non-enum label is `version` on `tunnello_build_info`, taken
//!   from a `&'static str` (compile-time constant of the binary) and
//!   validated to a short `[A-Za-z0-9._+-]` string; anything else renders
//!   as `unknown` rather than leaking an arbitrary string.
//! - Counters/gauges are aggregates over all tenants. Per-tenant numbers
//!   belong behind the authenticated dashboard API, never in metrics.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use serde::Serialize;

/// Hard cap on per-custom-domain certificate slot series
/// (`https-custom-0` ..= `https-custom-255`). Matches the broker's
/// operator-configuration cap on custom-domain certificates, and is
/// enforced again here: [`Metrics::set_cert_slot_generation`] refuses
/// an index at or past the cap instead of creating a series, so the
/// cardinality bound does not depend on the caller behaving.
pub const MAX_CERT_CUSTOM_SLOTS: usize = 256;

/// Hard cap on per-slot certificate generation series: the three
/// fixed slots (`ws`, `https-default`, `admin`) plus the capped
/// custom slots.
pub const MAX_CERT_SLOT_SERIES: usize = 3 + MAX_CERT_CUSTOM_SLOTS;

/// Hard upper bound on rendered series (samples), independent of tenant
/// count. Breakdown: sessions 6 + streams 15 + bytes 6 + auth 4 +
/// active_sessions 1 + active_streams 3 + up 1 + ready 1 +
/// cert_expiry 1 + cert_reloads 2 + cert_generation 1 +
/// cert_slot_generation [`MAX_CERT_SLOT_SERIES`] (259) +
/// quota_accounts 3 + build_info 1 +
/// request histogram (13 buckets + sum + count) x 3 protocols 45 +
/// handshake histogram 15 + handshake pool 4 (capacity/in-use
/// gauges, rejected/admission-timeout counters; lab.24 lane A) +
/// blocking-store gate 5 (admission-gate capacity/in-use gauges,
/// auth-reload-deferred/quota-stale/store-task-failure counters;
/// lab.25) + admin handler gate 1 (rejected counter; lab.27
/// lane A) + public relay pool 5 (capacity/in-use gauges,
/// pool/per-IP refusal and idle-timeout counters; lab.27
/// lane B) + domain task gate 2 (gate-rejected/timeout
/// counters; lab.29 lane D) + http error-write gate 2
/// (refused/timeout counters; lab.29 lane E) + guard-map 2
/// (evicted/fail-closed counters; lab.29 lane E) + mock-mail
/// outbox 2 (rotation/dropped counters; lab.29 lane E) +
/// refusal-audit/shutdown 3 (coalesced/dropped/drain-cut
/// counters; lab.29 lane F) = 390. Only slots the broker actually configured ever
/// render; the bound is the worst case at the
/// custom-certificate configuration cap.
pub const MAX_SERIES: usize = 131 + MAX_CERT_SLOT_SERIES;

/// Finite histogram bucket bounds in seconds (plus the implicit `+Inf`).
pub const LATENCY_BUCKETS_SECONDS: [f64; 12] = [
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Component {
    Broker,
    Dashboard,
    Acme,
    Client,
}

impl Component {
    fn label(self) -> &'static str {
        match self {
            Component::Broker => "broker",
            Component::Dashboard => "dashboard",
            Component::Acme => "acme",
            Component::Client => "client",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Http,
    Tcp,
    Udp,
}

impl Protocol {
    const ALL: [Protocol; 3] = [Protocol::Http, Protocol::Tcp, Protocol::Udp];
    fn label(self) -> &'static str {
        match self {
            Protocol::Http => "http",
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
    fn idx(self) -> usize {
        self as usize
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
}

impl Direction {
    const ALL: [Direction; 2] = [Direction::In, Direction::Out];
    fn label(self) -> &'static str {
        match self {
            Direction::In => "in",
            Direction::Out => "out",
        }
    }
    fn idx(self) -> usize {
        self as usize
    }
}

/// Outcome of a control-channel session attempt (aggregate only; the
/// client still receives one uniform auth error).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionResult {
    Accepted,
    AuthFailed,
    QuotaExceeded,
    SlugUnavailable,
    RateLimited,
    InternalError,
}

impl SessionResult {
    const ALL: [SessionResult; 6] = [
        SessionResult::Accepted,
        SessionResult::AuthFailed,
        SessionResult::QuotaExceeded,
        SessionResult::SlugUnavailable,
        SessionResult::RateLimited,
        SessionResult::InternalError,
    ];
    fn label(self) -> &'static str {
        match self {
            SessionResult::Accepted => "accepted",
            SessionResult::AuthFailed => "auth_failed",
            SessionResult::QuotaExceeded => "quota_exceeded",
            SessionResult::SlugUnavailable => "slug_unavailable",
            SessionResult::RateLimited => "rate_limited",
            SessionResult::InternalError => "internal_error",
        }
    }
    fn idx(self) -> usize {
        self as usize
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamResult {
    Ok,
    UpstreamError,
    Timeout,
    QuotaExceeded,
    InternalError,
}

impl StreamResult {
    const ALL: [StreamResult; 5] = [
        StreamResult::Ok,
        StreamResult::UpstreamError,
        StreamResult::Timeout,
        StreamResult::QuotaExceeded,
        StreamResult::InternalError,
    ];
    fn label(self) -> &'static str {
        match self {
            StreamResult::Ok => "ok",
            StreamResult::UpstreamError => "upstream_error",
            StreamResult::Timeout => "timeout",
            StreamResult::QuotaExceeded => "quota_exceeded",
            StreamResult::InternalError => "internal_error",
        }
    }
    fn idx(self) -> usize {
        self as usize
    }
}

/// Internal aggregate reason for an auth failure. Never returned to the
/// client (uniform error) and only exposed on the admin metrics endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthFailureReason {
    Invalid,
    Expired,
    Revoked,
    RateLimited,
}

impl AuthFailureReason {
    const ALL: [AuthFailureReason; 4] = [
        AuthFailureReason::Invalid,
        AuthFailureReason::Expired,
        AuthFailureReason::Revoked,
        AuthFailureReason::RateLimited,
    ];
    fn label(self) -> &'static str {
        match self {
            AuthFailureReason::Invalid => "invalid",
            AuthFailureReason::Expired => "expired",
            AuthFailureReason::Revoked => "revoked",
            AuthFailureReason::RateLimited => "rate_limited",
        }
    }
    fn idx(self) -> usize {
        self as usize
    }
}

/// Aggregate quota state of an account, for the `quota_accounts` gauge.
/// Counts only: which account is near its quota is dashboard data behind
/// authentication, not a metric label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaState {
    Ok,
    Warning,
    Exhausted,
}

impl QuotaState {
    const ALL: [QuotaState; 3] = [QuotaState::Ok, QuotaState::Warning, QuotaState::Exhausted];
    fn label(self) -> &'static str {
        match self {
            QuotaState::Ok => "ok",
            QuotaState::Warning => "warning",
            QuotaState::Exhausted => "exhausted",
        }
    }
    fn idx(self) -> usize {
        self as usize
    }
}

/// One serving-certificate slot, for the per-slot generation gauge
/// (lab.17 lane B). Closed set: the three fixed listeners, or a
/// custom-domain slot identified only by its index in operator
/// configuration order — the domain itself is tenant identity and
/// never becomes a label. An index at or past
/// [`MAX_CERT_CUSTOM_SLOTS`] has no series (the setter refuses it),
/// which is what makes the cardinality cap a property of this
/// module rather than of the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertSlotLabel {
    Ws,
    HttpsDefault,
    Admin,
    HttpsCustom(u16),
}

impl CertSlotLabel {
    /// Storage/render index, or `None` past the custom-slot cap.
    /// Order is render order: ws, https-default, custom slots in
    /// configuration order, admin last (the broker's slot load
    /// order, so exposition and `cert_status()` line up).
    fn idx(self) -> Option<usize> {
        match self {
            CertSlotLabel::Ws => Some(0),
            CertSlotLabel::HttpsDefault => Some(1),
            CertSlotLabel::HttpsCustom(index) => {
                let index = usize::from(index);
                (index < MAX_CERT_CUSTOM_SLOTS).then_some(2 + index)
            }
            CertSlotLabel::Admin => Some(2 + MAX_CERT_CUSTOM_SLOTS),
        }
    }

    fn from_idx(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(CertSlotLabel::Ws),
            1 => Some(CertSlotLabel::HttpsDefault),
            i if i == 2 + MAX_CERT_CUSTOM_SLOTS => Some(CertSlotLabel::Admin),
            i if (2..2 + MAX_CERT_CUSTOM_SLOTS).contains(&i) => {
                Some(CertSlotLabel::HttpsCustom((i - 2) as u16))
            }
            _ => None,
        }
    }

    /// The `slot` label value. Fixed strings plus the bounded
    /// custom index; never a hostname.
    pub fn label(self) -> String {
        match self {
            CertSlotLabel::Ws => "ws".to_string(),
            CertSlotLabel::HttpsDefault => "https-default".to_string(),
            CertSlotLabel::Admin => "admin".to_string(),
            CertSlotLabel::HttpsCustom(index) => format!("https-custom-{index}"),
        }
    }
}

struct Histogram {
    /// Non-cumulative counts per finite bucket, plus overflow in last slot.
    buckets: [AtomicU64; LATENCY_BUCKETS_SECONDS.len() + 1],
    sum_micros: AtomicU64,
    count: AtomicU64,
}

impl Histogram {
    fn new() -> Self {
        Self {
            buckets: Default::default(),
            sum_micros: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    fn observe(&self, seconds: f64) {
        if seconds.is_nan() {
            return;
        }
        let seconds = seconds.max(0.0);
        let slot = LATENCY_BUCKETS_SECONDS
            .iter()
            .position(|bound| seconds <= *bound)
            .unwrap_or(LATENCY_BUCKETS_SECONDS.len());
        self.buckets[slot].fetch_add(1, Ordering::Relaxed);
        let micros = (seconds * 1_000_000.0).min(u64::MAX as f64) as u64;
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    /// `labels` is a complete label set without braces ("" or
    /// `protocol="http"`); bucket lines append `le` correctly and
    /// sum/count omit braces entirely when there are no labels.
    fn render(&self, out: &mut String, name: &str, labels: &str) {
        let sep = if labels.is_empty() { "" } else { "," };
        let mut cumulative: u64 = 0;
        for (i, bound) in LATENCY_BUCKETS_SECONDS.iter().enumerate() {
            cumulative += self.buckets[i].load(Ordering::Relaxed);
            out.push_str(&format!(
                "{name}_bucket{{{labels}{sep}le=\"{bound}\"}} {cumulative}\n"
            ));
        }
        cumulative += self.buckets[LATENCY_BUCKETS_SECONDS.len()].load(Ordering::Relaxed);
        out.push_str(&format!(
            "{name}_bucket{{{labels}{sep}le=\"+Inf\"}} {cumulative}\n"
        ));
        let sum = self.sum_micros.load(Ordering::Relaxed) as f64 / 1_000_000.0;
        let braces = if labels.is_empty() {
            String::new()
        } else {
            format!("{{{labels}}}")
        };
        out.push_str(&format!("{name}_sum{braces} {sum}\n"));
        out.push_str(&format!(
            "{name}_count{braces} {}\n",
            self.count.load(Ordering::Relaxed)
        ));
    }
}

fn counters<const N: usize>() -> [AtomicU64; N] {
    std::array::from_fn(|_| AtomicU64::new(0))
}

/// The whole metrics registry for one process. Cheap to share behind an
/// `Arc`; all updates are relaxed atomics, rendering takes no locks.
pub struct Metrics {
    component: Component,
    version: &'static str,
    sessions_total: [AtomicU64; 6],
    streams_total: [[AtomicU64; 5]; 3],
    bytes_total: [[AtomicU64; 3]; 2],
    auth_failures_total: [AtomicU64; 4],
    active_sessions: AtomicI64,
    active_streams: [AtomicI64; 3],
    up: AtomicI64,
    ready: AtomicI64,
    /// Seconds until certificate expiry; `i64::MIN` = not set (absent).
    cert_expiry_seconds: AtomicI64,
    /// Hot-reload outcomes: [ok, failed]. Aggregate only, no label
    /// beyond the closed result set.
    cert_reloads_total: [AtomicU64; 2],
    /// Sum of per-slot serving generations; `i64::MIN` = not set
    /// (absent until the broker reports its slots). Moves by one per
    /// successful swap — the aggregate SIGHUP ack gauge, kept for
    /// the export hook that already scrapes it.
    cert_generation: AtomicI64,
    /// Per-slot serving generation by [`CertSlotLabel`] index;
    /// `i64::MIN` = slot not configured/reported (absent). This is
    /// the unambiguous ack: a hook watching one slot's series
    /// cannot be acked by another slot's swap (lab.17 lane B).
    cert_slot_generation: [AtomicI64; MAX_CERT_SLOT_SERIES],
    quota_accounts: [AtomicI64; 3],
    /// WS handshake pool (lab.24 lane A): capacity/in-use gauges
    /// refreshed from the broker's permit semaphore at scrape
    /// time, plus since-start counters for peers refused 503 at
    /// accept and post-Hello admissions that hit the overall
    /// handshake deadline (slow/hung store). Aggregate only.
    handshake_pool_capacity: AtomicI64,
    handshake_pool_in_use: AtomicI64,
    handshake_pool_rejected_total: AtomicU64,
    handshake_admission_timeouts_total: AtomicU64,
    /// Blocking-store gate (lab.25): capacity/in-use gauges for
    /// the semaphore bounding every synchronous store task run
    /// off async workers (admission, cleanup, auth-reload and
    /// quota refresh background work, session-open audit), plus
    /// since-start counters for the bounded-wait paths: auth
    /// reloads deferred because the store was contended, quota
    /// scrapes served stale, and blocking store tasks that
    /// panicked. Aggregate only.
    admission_gate_capacity: AtomicI64,
    admission_gate_in_use: AtomicI64,
    auth_reload_deferred_total: AtomicU64,
    quota_stale_total: AtomicU64,
    store_task_failures_total: AtomicU64,
    /// Dashboard/portal handler gate (lab.27): requests refused
    /// fail-closed with 503 because the bounded blocking-handler
    /// gate was full, its queue deadline passed, the handler
    /// exceeded its execution deadline, or it panicked.
    /// Aggregate only.
    admin_gate_rejected_total: AtomicU64,
    domain_task_gate_rejected_total: AtomicU64,
    domain_task_timeout_total: AtomicU64,
    http_error_write_rejected_total: AtomicU64,
    http_error_write_timeout_total: AtomicU64,
    guard_map_evicted_total: AtomicU64,
    guard_map_fail_closed_total: AtomicU64,
    mail_outbox_rotation_total: AtomicU64,
    mail_outbox_dropped_total: AtomicU64,
    shutdown_drain_cut_total: AtomicU64,
    refusal_audit_dropped_total: AtomicU64,
    refusal_audit_coalesced_total: AtomicU64,
    /// Public relay pool (lab.27 lane B): capacity/in-use gauges
    /// for the shared HTTP/HTTPS/TCP visitor permit pool, plus
    /// since-start counters for visitors refused because the pool
    /// was exhausted, refused because their source IP already held
    /// the per-IP concurrent cap, and relay streams reaped by the
    /// idle deadline. Aggregate only: no source IP, slug or token
    /// ever labels these series.
    public_pool_capacity: AtomicI64,
    public_pool_in_use: AtomicI64,
    public_pool_rejected_total: AtomicU64,
    public_per_ip_rejected_total: AtomicU64,
    public_idle_timeouts_total: AtomicU64,
    request_duration: [Histogram; 3],
    handshake_duration: Histogram,
}

impl Metrics {
    /// `version` must be a compile-time constant of the binary (for
    /// example `env!("CARGO_PKG_VERSION")`); it is validated again at
    /// render time and replaced by `unknown` if it is not a short
    /// version-shaped string.
    pub fn new(component: Component, version: &'static str) -> Self {
        Self {
            component,
            version,
            sessions_total: counters(),
            streams_total: [counters(), counters(), counters()],
            bytes_total: [counters(), counters()],
            auth_failures_total: counters(),
            active_sessions: AtomicI64::new(0),
            active_streams: [AtomicI64::new(0), AtomicI64::new(0), AtomicI64::new(0)],
            up: AtomicI64::new(1),
            ready: AtomicI64::new(0),
            cert_expiry_seconds: AtomicI64::new(i64::MIN),
            cert_reloads_total: counters(),
            cert_generation: AtomicI64::new(i64::MIN),
            cert_slot_generation: std::array::from_fn(|_| AtomicI64::new(i64::MIN)),
            quota_accounts: [AtomicI64::new(0), AtomicI64::new(0), AtomicI64::new(0)],
            handshake_pool_capacity: AtomicI64::new(0),
            handshake_pool_in_use: AtomicI64::new(0),
            handshake_pool_rejected_total: AtomicU64::new(0),
            handshake_admission_timeouts_total: AtomicU64::new(0),
            admission_gate_capacity: AtomicI64::new(0),
            admission_gate_in_use: AtomicI64::new(0),
            auth_reload_deferred_total: AtomicU64::new(0),
            quota_stale_total: AtomicU64::new(0),
            store_task_failures_total: AtomicU64::new(0),
            admin_gate_rejected_total: AtomicU64::new(0),
            domain_task_gate_rejected_total: AtomicU64::new(0),
            domain_task_timeout_total: AtomicU64::new(0),
            http_error_write_rejected_total: AtomicU64::new(0),
            http_error_write_timeout_total: AtomicU64::new(0),
            guard_map_evicted_total: AtomicU64::new(0),
            guard_map_fail_closed_total: AtomicU64::new(0),
            mail_outbox_rotation_total: AtomicU64::new(0),
            mail_outbox_dropped_total: AtomicU64::new(0),
            shutdown_drain_cut_total: AtomicU64::new(0),
            refusal_audit_dropped_total: AtomicU64::new(0),
            refusal_audit_coalesced_total: AtomicU64::new(0),
            public_pool_capacity: AtomicI64::new(0),
            public_pool_in_use: AtomicI64::new(0),
            public_pool_rejected_total: AtomicU64::new(0),
            public_per_ip_rejected_total: AtomicU64::new(0),
            public_idle_timeouts_total: AtomicU64::new(0),
            request_duration: [Histogram::new(), Histogram::new(), Histogram::new()],
            handshake_duration: Histogram::new(),
        }
    }

    pub fn inc_session(&self, result: SessionResult) {
        self.sessions_total[result.idx()].fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_stream(&self, protocol: Protocol, result: StreamResult) {
        self.streams_total[protocol.idx()][result.idx()].fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_bytes(&self, direction: Direction, protocol: Protocol, bytes: u64) {
        self.bytes_total[direction.idx()][protocol.idx()].fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn inc_auth_failure(&self, reason: AuthFailureReason) {
        self.auth_failures_total[reason.idx()].fetch_add(1, Ordering::Relaxed);
    }

    pub fn session_opened(&self) {
        self.active_sessions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn session_closed(&self) {
        dec_floor_zero(&self.active_sessions);
    }

    pub fn set_active_sessions(&self, value: u64) {
        self.active_sessions
            .store(value.min(i64::MAX as u64) as i64, Ordering::Relaxed);
    }

    pub fn stream_opened(&self, protocol: Protocol) {
        self.active_streams[protocol.idx()].fetch_add(1, Ordering::Relaxed);
    }

    pub fn stream_closed(&self, protocol: Protocol) {
        dec_floor_zero(&self.active_streams[protocol.idx()]);
    }

    pub fn set_active_streams(&self, protocol: Protocol, value: u64) {
        self.active_streams[protocol.idx()]
            .store(value.min(i64::MAX as u64) as i64, Ordering::Relaxed);
    }

    pub fn set_up(&self, up: bool) {
        self.up.store(i64::from(up), Ordering::Relaxed);
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(i64::from(ready), Ordering::Relaxed);
    }

    /// Seconds until the serving certificate expires (negative once
    /// expired). Callers pass `not_after_unix - now_unix`; no hostname
    /// or SAN ever enters metrics.
    pub fn set_cert_expiry_seconds(&self, seconds: i64) {
        self.cert_expiry_seconds.store(seconds, Ordering::Relaxed);
    }

    /// One hot-reload attempt finished: `ok` = new certificate now
    /// serving, `!ok` = candidate rejected, previous certificate kept.
    pub fn inc_cert_reload(&self, ok: bool) {
        self.cert_reloads_total[usize::from(!ok)].fetch_add(1, Ordering::Relaxed);
    }

    /// Aggregate serving-certificate generation (sum over slots).
    pub fn set_cert_generation(&self, generation: u64) {
        self.cert_generation
            .store(generation.min(i64::MAX as u64) as i64, Ordering::Relaxed);
    }

    /// Serving generation of one certificate slot. Returns `false`
    /// (and creates no series) for a custom index at or past
    /// [`MAX_CERT_CUSTOM_SLOTS`]: the cardinality cap is enforced
    /// here, fail-closed, whatever the caller configured.
    pub fn set_cert_slot_generation(&self, slot: CertSlotLabel, generation: u64) -> bool {
        let Some(idx) = slot.idx() else {
            return false;
        };
        self.cert_slot_generation[idx]
            .store(generation.min(i64::MAX as u64) as i64, Ordering::Relaxed);
        true
    }

    /// Aggregate account counts per quota state (dashboard/broker
    /// computes these from its store; identities stay there).
    pub fn set_quota_accounts(&self, ok: u64, warning: u64, exhausted: u64) {
        for (slot, value) in self.quota_accounts.iter().zip([ok, warning, exhausted]) {
            slot.store(value.min(i64::MAX as u64) as i64, Ordering::Relaxed);
        }
    }

    /// Handshake-pool occupancy at scrape time. In-use never
    /// renders past a known capacity, so a caller race cannot
    /// mint a nonsensical saturation ratio for alert rules.
    pub fn set_handshake_pool(&self, capacity: u64, in_use: u64) {
        let capacity = capacity.min(i64::MAX as u64);
        let in_use = if capacity > 0 {
            in_use.min(capacity)
        } else {
            in_use.min(i64::MAX as u64)
        };
        self.handshake_pool_capacity
            .store(capacity as i64, Ordering::Relaxed);
        self.handshake_pool_in_use
            .store(in_use as i64, Ordering::Relaxed);
    }

    /// One peer refused 503 at accept because the handshake pool
    /// was exhausted (reconnect storm / slowloris saturation).
    pub fn inc_handshake_pool_rejected(&self) {
        self.handshake_pool_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// One post-Hello admission refused at the overall handshake
    /// deadline (admission gate queue or blocking store work did
    /// not finish in budget; fail-closed, client retries).
    pub fn inc_handshake_admission_timeout(&self) {
        self.handshake_admission_timeouts_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn handshake_pool_rejected_total(&self) -> u64 {
        self.handshake_pool_rejected_total.load(Ordering::Relaxed)
    }

    pub fn handshake_admission_timeouts_total(&self) -> u64 {
        self.handshake_admission_timeouts_total
            .load(Ordering::Relaxed)
    }

    /// Blocking-store gate occupancy at scrape time (lab.25).
    /// In-use clamps to a known capacity, like the handshake pool.
    pub fn set_admission_gate(&self, capacity: u64, in_use: u64) {
        let capacity = capacity.min(i64::MAX as u64);
        let in_use = if capacity > 0 {
            in_use.min(capacity)
        } else {
            in_use.min(i64::MAX as u64)
        };
        self.admission_gate_capacity
            .store(capacity as i64, Ordering::Relaxed);
        self.admission_gate_in_use
            .store(in_use as i64, Ordering::Relaxed);
    }

    /// One auth reload-on-miss deferred because the store (or the
    /// single-flight reload lock) was contended: the upgrade was
    /// refused uniformly without queueing behind a hung store,
    /// and a gated background reload was scheduled (lab.25).
    pub fn inc_auth_reload_deferred(&self) {
        self.auth_reload_deferred_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn auth_reload_deferred_total(&self) -> u64 {
        self.auth_reload_deferred_total.load(Ordering::Relaxed)
    }

    /// One metrics/doctor quota read served from the cache
    /// because the store was contended (lab.25): the scrape did
    /// not queue behind a hung store.
    pub fn inc_quota_stale(&self) {
        self.quota_stale_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn quota_stale_total(&self) -> u64 {
        self.quota_stale_total.load(Ordering::Relaxed)
    }

    /// One blocking store task (admission/cleanup/auth-reload/
    /// quota/audit) panicked; the caller failed closed or logged
    /// and counted it here instead of silently losing the work.
    pub fn inc_store_task_failure(&self) {
        self.store_task_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn store_task_failures_total(&self) -> u64 {
        self.store_task_failures_total.load(Ordering::Relaxed)
    }

    /// One dashboard/portal request refused fail-closed (503)
    /// by the bounded handler gate (lab.27): gate full, queue
    /// deadline, execution deadline, or handler panic. The
    /// request never queued unbounded on an async worker.
    pub fn inc_admin_gate_rejected(&self) {
        self.admin_gate_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn admin_gate_rejected_total(&self) -> u64 {
        self.admin_gate_rejected_total.load(Ordering::Relaxed)
    }

    /// One domain-verify/ACME-complete task refused fast (503)
    /// because the lab.29 lane D gate (4 concurrent) was full.
    /// Aggregate only, no tenant/domain identity.
    pub fn inc_domain_task_gate_rejected(&self) {
        self.domain_task_gate_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn domain_task_gate_rejected_total(&self) -> u64 {
        self.domain_task_gate_rejected_total.load(Ordering::Relaxed)
    }

    /// One domain-verify/ACME-complete task whose await hit the
    /// lab.29 lane D 10 s deadline (the blocking work keeps its
    /// gate permit until it truly finishes).
    pub fn inc_domain_task_timeout(&self) {
        self.domain_task_timeout_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn domain_task_timeout_total(&self) -> u64 {
        self.domain_task_timeout_total.load(Ordering::Relaxed)
    }

    /// One public refusal error-write dropped without writing
    /// because the lab.29 lane E error-write gate was full
    /// (connection closed at once instead). Aggregate only.
    pub fn inc_http_error_write_rejected(&self) {
        self.http_error_write_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn http_error_write_rejected_total(&self) -> u64 {
        self.http_error_write_rejected_total.load(Ordering::Relaxed)
    }

    /// One refusal error-write whose write hit
    /// `HTTP_ERROR_WRITE_TIMEOUT` (lab.29 lane E integrator):
    /// the slow reader is cut, counted, never held. Aggregate
    /// only.
    pub fn inc_http_error_write_timeout(&self) {
        self.http_error_write_timeout_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn http_error_write_timeout_total(&self) -> u64 {
        self.http_error_write_timeout_total.load(Ordering::Relaxed)
    }

    /// Guard-map evictions / full-locked fail-closed refusals
    /// (lab.29 lane E integrator). The counters live in the
    /// broker guard modules (no metrics handle there); the
    /// broker syncs the process totals in at scrape time via
    /// these setters, so the series are monotonic counters.
    /// Aggregate only: no key, IP or username ever labels them.
    pub fn set_guard_map_counters(&self, evicted: u64, fail_closed: u64) {
        self.guard_map_evicted_total
            .store(evicted, Ordering::Relaxed);
        self.guard_map_fail_closed_total
            .store(fail_closed, Ordering::Relaxed);
    }

    pub fn guard_map_evicted_total(&self) -> u64 {
        self.guard_map_evicted_total.load(Ordering::Relaxed)
    }

    pub fn guard_map_fail_closed_total(&self) -> u64 {
        self.guard_map_fail_closed_total.load(Ordering::Relaxed)
    }

    /// Mock-mail outbox rotation deletions / refused writes
    /// (lab.29 lane E integrator), synced at scrape time from
    /// the transport counters like the guard-map pair above.
    /// Aggregate only: no recipient or token ever labels them.
    pub fn set_mail_outbox_counters(&self, rotation: u64, dropped: u64) {
        self.mail_outbox_rotation_total
            .store(rotation, Ordering::Relaxed);
        self.mail_outbox_dropped_total
            .store(dropped, Ordering::Relaxed);
    }

    pub fn mail_outbox_rotation_total(&self) -> u64 {
        self.mail_outbox_rotation_total.load(Ordering::Relaxed)
    }

    pub fn mail_outbox_dropped_total(&self) -> u64 {
        self.mail_outbox_dropped_total.load(Ordering::Relaxed)
    }

    /// Refusal-audit events coalesced into an existing queued
    /// row (lab.29 lane F). Accounting: emitted = written +
    /// coalesced + dropped. Aggregate only.
    pub fn inc_refusal_audit_coalesced_by(&self, n: u64) {
        self.refusal_audit_coalesced_total
            .fetch_add(n, Ordering::Relaxed);
    }

    pub fn refusal_audit_coalesced_total(&self) -> u64 {
        self.refusal_audit_coalesced_total.load(Ordering::Relaxed)
    }

    /// Refusal-audit events dropped: bounded coalesce queue
    /// full, write failure, or shutdown close (lab.29/32
    /// lane F). At shutdown close the at most one row still
    /// pending inside its blocking write is included
    /// provisionally, so emitted = written + coalesced +
    /// dropped is exact at shutdown return even if exit
    /// loses that row.
    pub fn inc_refusal_audit_dropped_by(&self, n: u64) {
        self.refusal_audit_dropped_total
            .fetch_add(n, Ordering::Relaxed);
    }

    /// Transfer a provisional shutdown drop back out when
    /// the pending row lands after shutdown returned
    /// (lab.32 lane F): the caller adds it to written +
    /// coalesced instead. Bounded to that one entry; the
    /// counter never goes below zero.
    pub fn dec_refusal_audit_dropped_by(&self, n: u64) {
        let mut cur = self.refusal_audit_dropped_total.load(Ordering::Relaxed);
        loop {
            match self.refusal_audit_dropped_total.compare_exchange_weak(
                cur,
                cur.saturating_sub(n),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn refusal_audit_dropped_total(&self) -> u64 {
        self.refusal_audit_dropped_total.load(Ordering::Relaxed)
    }

    /// Connection/relay tasks cut by the shutdown drain
    /// deadline instead of finishing (lab.29 lane F).
    pub fn inc_shutdown_drain_cut(&self, n: u64) {
        self.shutdown_drain_cut_total
            .fetch_add(n, Ordering::Relaxed);
    }

    pub fn shutdown_drain_cut_total(&self) -> u64 {
        self.shutdown_drain_cut_total.load(Ordering::Relaxed)
    }

    /// Public relay pool occupancy at scrape time (lab.27).
    /// In-use clamps to a known capacity, like the handshake pool.
    pub fn set_public_pool(&self, capacity: u64, in_use: u64) {
        let capacity = capacity.min(i64::MAX as u64);
        let in_use = if capacity > 0 {
            in_use.min(capacity)
        } else {
            in_use.min(i64::MAX as u64)
        };
        self.public_pool_capacity
            .store(capacity as i64, Ordering::Relaxed);
        self.public_pool_in_use
            .store(in_use as i64, Ordering::Relaxed);
    }

    /// One public visitor refused because the shared relay pool
    /// was exhausted (aggregate; the source is never recorded).
    pub fn inc_public_pool_rejected(&self) {
        self.public_pool_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// One public visitor refused because its source IP already
    /// held the per-IP concurrent-connection cap (lab.27).
    pub fn inc_public_per_ip_rejected(&self) {
        self.public_per_ip_rejected_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// One public relay stream closed by the idle deadline: no
    /// bytes in either direction for the configured window, or a
    /// write/credit wait that outlived it (lab.27).
    pub fn inc_public_idle_timeout(&self) {
        self.public_idle_timeouts_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn public_pool_rejected_total(&self) -> u64 {
        self.public_pool_rejected_total.load(Ordering::Relaxed)
    }

    pub fn public_per_ip_rejected_total(&self) -> u64 {
        self.public_per_ip_rejected_total.load(Ordering::Relaxed)
    }

    pub fn public_idle_timeouts_total(&self) -> u64 {
        self.public_idle_timeouts_total.load(Ordering::Relaxed)
    }

    pub fn observe_request_duration(&self, protocol: Protocol, seconds: f64) {
        self.request_duration[protocol.idx()].observe(seconds);
    }

    pub fn observe_handshake_duration(&self, seconds: f64) {
        self.handshake_duration.observe(seconds);
    }

    fn version_label(&self) -> &'static str {
        let v = self.version;
        if !v.is_empty()
            && v.len() <= 32
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
        {
            v
        } else {
            "unknown"
        }
    }

    /// Prometheus text exposition (version 0.0.4). Deterministic order,
    /// every series present from process start (except cert expiry,
    /// absent until first set so `absent()` alerts can fire).
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(4096);
        let component = self.component.label();

        out.push_str("# HELP tunnello_build_info Build information.\n");
        out.push_str("# TYPE tunnello_build_info gauge\n");
        out.push_str(&format!(
            "tunnello_build_info{{component=\"{component}\",version=\"{}\"}} 1\n",
            self.version_label()
        ));

        out.push_str("# HELP tunnello_up Whether the process is up.\n");
        out.push_str("# TYPE tunnello_up gauge\n");
        out.push_str(&format!(
            "tunnello_up{{component=\"{component}\"}} {}\n",
            self.up.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP tunnello_ready Whether the process is ready to serve.\n");
        out.push_str("# TYPE tunnello_ready gauge\n");
        out.push_str(&format!(
            "tunnello_ready{{component=\"{component}\"}} {}\n",
            self.ready.load(Ordering::Relaxed)
        ));

        out.push_str(
            "# HELP tunnello_sessions_total Control-channel session attempts by result.\n",
        );
        out.push_str("# TYPE tunnello_sessions_total counter\n");
        for result in SessionResult::ALL {
            out.push_str(&format!(
                "tunnello_sessions_total{{result=\"{}\"}} {}\n",
                result.label(),
                self.sessions_total[result.idx()].load(Ordering::Relaxed)
            ));
        }

        out.push_str("# HELP tunnello_streams_total Completed streams by protocol and result.\n");
        out.push_str("# TYPE tunnello_streams_total counter\n");
        for protocol in Protocol::ALL {
            for result in StreamResult::ALL {
                out.push_str(&format!(
                    "tunnello_streams_total{{protocol=\"{}\",result=\"{}\"}} {}\n",
                    protocol.label(),
                    result.label(),
                    self.streams_total[protocol.idx()][result.idx()].load(Ordering::Relaxed)
                ));
            }
        }

        out.push_str(
            "# HELP tunnello_bytes_total Payload bytes relayed by direction and protocol.\n",
        );
        out.push_str("# TYPE tunnello_bytes_total counter\n");
        for direction in Direction::ALL {
            for protocol in Protocol::ALL {
                out.push_str(&format!(
                    "tunnello_bytes_total{{direction=\"{}\",protocol=\"{}\"}} {}\n",
                    direction.label(),
                    protocol.label(),
                    self.bytes_total[direction.idx()][protocol.idx()].load(Ordering::Relaxed)
                ));
            }
        }

        out.push_str(
            "# HELP tunnello_auth_failures_total Authentication failures by internal reason.\n",
        );
        out.push_str("# TYPE tunnello_auth_failures_total counter\n");
        for reason in AuthFailureReason::ALL {
            out.push_str(&format!(
                "tunnello_auth_failures_total{{reason=\"{}\"}} {}\n",
                reason.label(),
                self.auth_failures_total[reason.idx()].load(Ordering::Relaxed)
            ));
        }

        out.push_str("# HELP tunnello_active_sessions Currently connected sessions.\n");
        out.push_str("# TYPE tunnello_active_sessions gauge\n");
        out.push_str(&format!(
            "tunnello_active_sessions {}\n",
            self.active_sessions.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP tunnello_active_streams Currently open streams by protocol.\n");
        out.push_str("# TYPE tunnello_active_streams gauge\n");
        for protocol in Protocol::ALL {
            out.push_str(&format!(
                "tunnello_active_streams{{protocol=\"{}\"}} {}\n",
                protocol.label(),
                self.active_streams[protocol.idx()].load(Ordering::Relaxed)
            ));
        }

        out.push_str("# HELP tunnello_handshake_pool_capacity Concurrent WebSocket handshakes admitted by the pool.\n");
        out.push_str("# TYPE tunnello_handshake_pool_capacity gauge\n");
        out.push_str(&format!(
            "tunnello_handshake_pool_capacity {}\n",
            self.handshake_pool_capacity.load(Ordering::Relaxed)
        ));
        out.push_str(
            "# HELP tunnello_handshake_pool_in_use Handshake pool permits currently held.\n",
        );
        out.push_str("# TYPE tunnello_handshake_pool_in_use gauge\n");
        out.push_str(&format!(
            "tunnello_handshake_pool_in_use {}\n",
            self.handshake_pool_in_use.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_handshake_pool_rejected_total Peers refused 503 at accept because the handshake pool was exhausted.\n");
        out.push_str("# TYPE tunnello_handshake_pool_rejected_total counter\n");
        out.push_str(&format!(
            "tunnello_handshake_pool_rejected_total {}\n",
            self.handshake_pool_rejected_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_handshake_admission_timeouts_total Post-Hello admissions refused at the overall handshake deadline.\n");
        out.push_str("# TYPE tunnello_handshake_admission_timeouts_total counter\n");
        out.push_str(&format!(
            "tunnello_handshake_admission_timeouts_total {}\n",
            self.handshake_admission_timeouts_total
                .load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_admission_gate_capacity Blocking store tasks admitted concurrently by the gate.\n");
        out.push_str("# TYPE tunnello_admission_gate_capacity gauge\n");
        out.push_str(&format!(
            "tunnello_admission_gate_capacity {}\n",
            self.admission_gate_capacity.load(Ordering::Relaxed)
        ));
        out.push_str(
            "# HELP tunnello_admission_gate_in_use Admission gate permits currently held.\n",
        );
        out.push_str("# TYPE tunnello_admission_gate_in_use gauge\n");
        out.push_str(&format!(
            "tunnello_admission_gate_in_use {}\n",
            self.admission_gate_in_use.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_auth_reload_deferred_total Auth reloads deferred because the store was contended.\n");
        out.push_str("# TYPE tunnello_auth_reload_deferred_total counter\n");
        out.push_str(&format!(
            "tunnello_auth_reload_deferred_total {}\n",
            self.auth_reload_deferred_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_quota_stale_total Quota reads served stale because the store was contended.\n");
        out.push_str("# TYPE tunnello_quota_stale_total counter\n");
        out.push_str(&format!(
            "tunnello_quota_stale_total {}\n",
            self.quota_stale_total.load(Ordering::Relaxed)
        ));
        out.push_str(
            "# HELP tunnello_store_task_failures_total Blocking store tasks that panicked.\n",
        );
        out.push_str("# TYPE tunnello_store_task_failures_total counter\n");
        out.push_str(&format!(
            "tunnello_store_task_failures_total {}\n",
            self.store_task_failures_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_admin_gate_rejected_total Dashboard/portal requests refused 503 by the bounded handler gate.\n");
        out.push_str("# TYPE tunnello_admin_gate_rejected_total counter\n");
        out.push_str(&format!(
            "tunnello_admin_gate_rejected_total {}\n",
            self.admin_gate_rejected_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_domain_task_gate_rejected_total Domain verify/ACME-complete tasks refused 503 by the bounded domain task gate.\n");
        out.push_str("# TYPE tunnello_domain_task_gate_rejected_total counter\n");
        out.push_str(&format!(
            "tunnello_domain_task_gate_rejected_total {}\n",
            self.domain_task_gate_rejected_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_domain_task_timeout_total Domain verify/ACME-complete tasks whose await hit the domain task deadline.\n");
        out.push_str("# TYPE tunnello_domain_task_timeout_total counter\n");
        out.push_str(&format!(
            "tunnello_domain_task_timeout_total {}\n",
            self.domain_task_timeout_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_http_error_write_rejected_total Public refusal error-writes dropped because the bounded error-write gate was full.\n");
        out.push_str("# TYPE tunnello_http_error_write_rejected_total counter\n");
        out.push_str(&format!(
            "tunnello_http_error_write_rejected_total {}\n",
            self.http_error_write_rejected_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_http_error_write_timeout_total Public refusal error-writes cut by the error-write timeout.\n");
        out.push_str("# TYPE tunnello_http_error_write_timeout_total counter\n");
        out.push_str(&format!(
            "tunnello_http_error_write_timeout_total {}\n",
            self.http_error_write_timeout_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_guard_map_evicted_total Guard-map entries evicted under the hard cap (expired first, then oldest non-locked/non-refusing).\n");
        out.push_str("# TYPE tunnello_guard_map_evicted_total counter\n");
        out.push_str(&format!(
            "tunnello_guard_map_evicted_total {}\n",
            self.guard_map_evicted_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_guard_map_fail_closed_total Guard-map admissions/failure-records refused fail-closed because every slot was locked/refusing.\n");
        out.push_str("# TYPE tunnello_guard_map_fail_closed_total counter\n");
        out.push_str(&format!(
            "tunnello_guard_map_fail_closed_total {}\n",
            self.guard_map_fail_closed_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_mail_outbox_rotation_total Mock-mail outbox files deleted by rotation under the file/byte caps.\n");
        out.push_str("# TYPE tunnello_mail_outbox_rotation_total counter\n");
        out.push_str(&format!(
            "tunnello_mail_outbox_rotation_total {}\n",
            self.mail_outbox_rotation_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_mail_outbox_dropped_total Mock-mail outbox writes refused (oversize, caps, scan or write failure).\n");
        out.push_str("# TYPE tunnello_mail_outbox_dropped_total counter\n");
        out.push_str(&format!(
            "tunnello_mail_outbox_dropped_total {}\n",
            self.mail_outbox_dropped_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_refusal_audit_coalesced_total Refusal audit events coalesced into a queued row.\n");
        out.push_str("# TYPE tunnello_refusal_audit_coalesced_total counter\n");
        out.push_str(&format!(
            "tunnello_refusal_audit_coalesced_total {}\n",
            self.refusal_audit_coalesced_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_refusal_audit_dropped_total Refusal audit events dropped (queue full, write failure, or shutdown close incl. at most one pending write counted provisionally; a late landing transfers it to written/coalesced).\n");
        out.push_str("# TYPE tunnello_refusal_audit_dropped_total counter\n");
        out.push_str(&format!(
            "tunnello_refusal_audit_dropped_total {}\n",
            self.refusal_audit_dropped_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_shutdown_drain_cut_total Connection/relay tasks cut by the shutdown drain deadline.\n");
        out.push_str("# TYPE tunnello_shutdown_drain_cut_total counter\n");
        out.push_str(&format!(
            "tunnello_shutdown_drain_cut_total {}\n",
            self.shutdown_drain_cut_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_public_pool_capacity Concurrent public visitor connections admitted by the relay pool.\n");
        out.push_str("# TYPE tunnello_public_pool_capacity gauge\n");
        out.push_str(&format!(
            "tunnello_public_pool_capacity {}\n",
            self.public_pool_capacity.load(Ordering::Relaxed)
        ));
        out.push_str(
            "# HELP tunnello_public_pool_in_use Public relay pool permits currently held.\n",
        );
        out.push_str("# TYPE tunnello_public_pool_in_use gauge\n");
        out.push_str(&format!(
            "tunnello_public_pool_in_use {}\n",
            self.public_pool_in_use.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_public_pool_rejected_total Public visitors refused because the relay pool was exhausted.\n");
        out.push_str("# TYPE tunnello_public_pool_rejected_total counter\n");
        out.push_str(&format!(
            "tunnello_public_pool_rejected_total {}\n",
            self.public_pool_rejected_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_public_per_ip_rejected_total Public visitors refused because the source already held the per-IP concurrent cap.\n");
        out.push_str("# TYPE tunnello_public_per_ip_rejected_total counter\n");
        out.push_str(&format!(
            "tunnello_public_per_ip_rejected_total {}\n",
            self.public_per_ip_rejected_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP tunnello_public_idle_timeouts_total Public relay streams closed by the idle deadline.\n");
        out.push_str("# TYPE tunnello_public_idle_timeouts_total counter\n");
        out.push_str(&format!(
            "tunnello_public_idle_timeouts_total {}\n",
            self.public_idle_timeouts_total.load(Ordering::Relaxed)
        ));

        let cert = self.cert_expiry_seconds.load(Ordering::Relaxed);
        if cert != i64::MIN {
            out.push_str("# HELP tunnello_cert_expiry_seconds Seconds until the serving certificate expires.\n");
            out.push_str("# TYPE tunnello_cert_expiry_seconds gauge\n");
            out.push_str(&format!("tunnello_cert_expiry_seconds {cert}\n"));
        }

        let generation = self.cert_generation.load(Ordering::Relaxed);
        if generation != i64::MIN {
            out.push_str(
                "# HELP tunnello_cert_generation Sum of serving certificate generations; \
                 moves by one per successful hot-reload swap.\n",
            );
            out.push_str("# TYPE tunnello_cert_generation gauge\n");
            out.push_str(&format!("tunnello_cert_generation {generation}\n"));
        }

        // Per-slot generation (lab.17 lane B): only reported slots
        // render, in slot load order. The custom index is the
        // operator's configuration order, never the domain.
        let mut slot_lines = String::new();
        for (idx, slot_generation) in self.cert_slot_generation.iter().enumerate() {
            let generation = slot_generation.load(Ordering::Relaxed);
            if generation != i64::MIN {
                let slot = CertSlotLabel::from_idx(idx).expect("idx within slot series cap");
                slot_lines.push_str(&format!(
                    "tunnello_cert_slot_generation{{slot=\"{}\"}} {generation}\n",
                    slot.label()
                ));
            }
        }
        if !slot_lines.is_empty() {
            out.push_str(
                "# HELP tunnello_cert_slot_generation Serving certificate generation \
                 per slot; moves by one per successful hot-reload swap of that slot. \
                 Custom slots are numbered by configuration order, never by domain.\n",
            );
            out.push_str("# TYPE tunnello_cert_slot_generation gauge\n");
            out.push_str(&slot_lines);
        }

        out.push_str(
            "# HELP tunnello_cert_reloads_total Certificate hot-reload attempts by result.\n",
        );
        out.push_str("# TYPE tunnello_cert_reloads_total counter\n");
        for (idx, result) in ["ok", "failed"].iter().enumerate() {
            out.push_str(&format!(
                "tunnello_cert_reloads_total{{result=\"{result}\"}} {}\n",
                self.cert_reloads_total[idx].load(Ordering::Relaxed)
            ));
        }

        out.push_str("# HELP tunnello_quota_accounts Accounts by aggregate quota state.\n");
        out.push_str("# TYPE tunnello_quota_accounts gauge\n");
        for state in QuotaState::ALL {
            out.push_str(&format!(
                "tunnello_quota_accounts{{state=\"{}\"}} {}\n",
                state.label(),
                self.quota_accounts[state.idx()].load(Ordering::Relaxed)
            ));
        }

        out.push_str(
            "# HELP tunnello_request_duration_seconds Stream/request duration by protocol.\n",
        );
        out.push_str("# TYPE tunnello_request_duration_seconds histogram\n");
        for protocol in Protocol::ALL {
            let labels = format!("protocol=\"{}\"", protocol.label());
            self.request_duration[protocol.idx()].render(
                &mut out,
                "tunnello_request_duration_seconds",
                &labels,
            );
        }

        out.push_str(
            "# HELP tunnello_handshake_duration_seconds Control-channel handshake duration.\n",
        );
        out.push_str("# TYPE tunnello_handshake_duration_seconds histogram\n");
        self.handshake_duration
            .render(&mut out, "tunnello_handshake_duration_seconds", "");

        out
    }

    /// Number of sample lines the exposition currently contains.
    /// Always `<= MAX_SERIES`.
    pub fn series_count(&self) -> usize {
        self.render_prometheus()
            .lines()
            .filter(|line| !line.starts_with('#'))
            .count()
    }

    /// Aggregate snapshot for the authenticated dashboard. Same
    /// no-identity contract as the exposition.
    pub fn snapshot(&self) -> MetricsSnapshot {
        let sessions: u64 = self
            .sessions_total
            .iter()
            .map(|c| c.load(Ordering::Relaxed))
            .sum();
        let streams: u64 = self
            .streams_total
            .iter()
            .flat_map(|row| row.iter())
            .map(|c| c.load(Ordering::Relaxed))
            .sum();
        let stream_errors: u64 = self
            .streams_total
            .iter()
            .flat_map(|row| row.iter().enumerate())
            .filter(|(idx, _)| *idx != StreamResult::Ok.idx())
            .map(|(_, c)| c.load(Ordering::Relaxed))
            .sum();
        let bytes: u64 = self
            .bytes_total
            .iter()
            .flat_map(|row| row.iter())
            .map(|c| c.load(Ordering::Relaxed))
            .sum();
        let auth_failures: u64 = self
            .auth_failures_total
            .iter()
            .map(|c| c.load(Ordering::Relaxed))
            .sum();
        let cert = self.cert_expiry_seconds.load(Ordering::Relaxed);
        let generation = self.cert_generation.load(Ordering::Relaxed);
        MetricsSnapshot {
            component: self.component.label(),
            version: self.version_label(),
            up: self.up.load(Ordering::Relaxed) != 0,
            ready: self.ready.load(Ordering::Relaxed) != 0,
            sessions_total: sessions,
            streams_total: streams,
            stream_errors_total: stream_errors,
            bytes_total: bytes,
            auth_failures_total: auth_failures,
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
            active_streams_http: self.active_streams[Protocol::Http.idx()].load(Ordering::Relaxed),
            active_streams_tcp: self.active_streams[Protocol::Tcp.idx()].load(Ordering::Relaxed),
            cert_expiry_seconds: (cert != i64::MIN).then_some(cert),
            cert_generation: (generation != i64::MIN).then_some(generation as u64),
            cert_slot_generations: (0..MAX_CERT_SLOT_SERIES)
                .filter_map(|idx| {
                    let generation = self.cert_slot_generation[idx].load(Ordering::Relaxed);
                    (generation != i64::MIN).then(|| CertSlotGeneration {
                        slot: CertSlotLabel::from_idx(idx)
                            .expect("idx within slot series cap")
                            .label(),
                        generation: generation as u64,
                    })
                })
                .collect(),
            cert_reloads_ok: self.cert_reloads_total[0].load(Ordering::Relaxed),
            cert_reloads_failed: self.cert_reloads_total[1].load(Ordering::Relaxed),
            quota_accounts_ok: self.quota_accounts[QuotaState::Ok.idx()].load(Ordering::Relaxed),
            quota_accounts_warning: self.quota_accounts[QuotaState::Warning.idx()]
                .load(Ordering::Relaxed),
            quota_accounts_exhausted: self.quota_accounts[QuotaState::Exhausted.idx()]
                .load(Ordering::Relaxed),
            handshake_pool_capacity: self.handshake_pool_capacity.load(Ordering::Relaxed),
            handshake_pool_in_use: self.handshake_pool_in_use.load(Ordering::Relaxed),
            handshake_pool_rejected_total: self
                .handshake_pool_rejected_total
                .load(Ordering::Relaxed),
            handshake_admission_timeouts_total: self
                .handshake_admission_timeouts_total
                .load(Ordering::Relaxed),
            admission_gate_capacity: self.admission_gate_capacity.load(Ordering::Relaxed),
            admission_gate_in_use: self.admission_gate_in_use.load(Ordering::Relaxed),
            auth_reload_deferred_total: self.auth_reload_deferred_total.load(Ordering::Relaxed),
            quota_stale_total: self.quota_stale_total.load(Ordering::Relaxed),
            store_task_failures_total: self.store_task_failures_total.load(Ordering::Relaxed),
            admin_gate_rejected_total: self.admin_gate_rejected_total.load(Ordering::Relaxed),
            domain_task_gate_rejected_total: self
                .domain_task_gate_rejected_total
                .load(Ordering::Relaxed),
            domain_task_timeout_total: self.domain_task_timeout_total.load(Ordering::Relaxed),
            http_error_write_rejected_total: self
                .http_error_write_rejected_total
                .load(Ordering::Relaxed),
            http_error_write_timeout_total: self
                .http_error_write_timeout_total
                .load(Ordering::Relaxed),
            guard_map_evicted_total: self.guard_map_evicted_total.load(Ordering::Relaxed),
            guard_map_fail_closed_total: self.guard_map_fail_closed_total.load(Ordering::Relaxed),
            mail_outbox_rotation_total: self.mail_outbox_rotation_total.load(Ordering::Relaxed),
            mail_outbox_dropped_total: self.mail_outbox_dropped_total.load(Ordering::Relaxed),
            refusal_audit_coalesced_total: self
                .refusal_audit_coalesced_total
                .load(Ordering::Relaxed),
            refusal_audit_dropped_total: self.refusal_audit_dropped_total.load(Ordering::Relaxed),
            shutdown_drain_cut_total: self.shutdown_drain_cut_total.load(Ordering::Relaxed),
            public_pool_capacity: self.public_pool_capacity.load(Ordering::Relaxed),
            public_pool_in_use: self.public_pool_in_use.load(Ordering::Relaxed),
            public_pool_rejected_total: self.public_pool_rejected_total.load(Ordering::Relaxed),
            public_per_ip_rejected_total: self.public_per_ip_rejected_total.load(Ordering::Relaxed),
            public_idle_timeouts_total: self.public_idle_timeouts_total.load(Ordering::Relaxed),
        }
    }
}

fn dec_floor_zero(value: &AtomicI64) {
    let mut current = value.load(Ordering::Relaxed);
    loop {
        if current <= 0 {
            return;
        }
        match value.compare_exchange_weak(
            current,
            current - 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

/// One slot's serving generation in a [`MetricsSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CertSlotGeneration {
    pub slot: String,
    pub generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MetricsSnapshot {
    pub component: &'static str,
    pub version: &'static str,
    pub up: bool,
    pub ready: bool,
    pub sessions_total: u64,
    pub streams_total: u64,
    pub stream_errors_total: u64,
    pub bytes_total: u64,
    pub auth_failures_total: u64,
    pub active_sessions: i64,
    pub active_streams_http: i64,
    pub active_streams_tcp: i64,
    pub cert_expiry_seconds: Option<i64>,
    pub cert_generation: Option<u64>,
    /// Per-slot serving generations for reported slots only, in
    /// slot load order (custom slots numbered by configuration
    /// order, never by domain).
    pub cert_slot_generations: Vec<CertSlotGeneration>,
    pub cert_reloads_ok: u64,
    pub cert_reloads_failed: u64,
    pub quota_accounts_ok: i64,
    pub quota_accounts_warning: i64,
    pub quota_accounts_exhausted: i64,
    /// WS handshake pool occupancy + storm counters (lab.24
    /// lane A). Aggregate only, no tenant identity.
    pub handshake_pool_capacity: i64,
    pub handshake_pool_in_use: i64,
    pub handshake_pool_rejected_total: u64,
    pub handshake_admission_timeouts_total: u64,
    /// Blocking-store gate occupancy + bounded-wait counters
    /// (lab.25). Aggregate only, no tenant identity.
    pub admission_gate_capacity: i64,
    pub admission_gate_in_use: i64,
    pub auth_reload_deferred_total: u64,
    pub quota_stale_total: u64,
    pub store_task_failures_total: u64,
    /// Dashboard/portal handler-gate refusals (lab.27).
    /// Aggregate only, no tenant identity.
    pub admin_gate_rejected_total: u64,
    /// Domain task gate refusals/timeouts (lab.29 lane D).
    /// Aggregate only, no tenant/domain identity.
    pub domain_task_gate_rejected_total: u64,
    pub domain_task_timeout_total: u64,
    /// Error-write gate refusals (lab.29 lane E). Aggregate only.
    pub http_error_write_rejected_total: u64,
    pub http_error_write_timeout_total: u64,
    /// Guard-map evicted/fail-closed + mock-mail outbox
    /// rotation/dropped counters (lab.29 lane E integrator).
    /// Aggregate only.
    pub guard_map_evicted_total: u64,
    pub guard_map_fail_closed_total: u64,
    pub mail_outbox_rotation_total: u64,
    pub mail_outbox_dropped_total: u64,
    /// Refusal-audit coalesce/drop + shutdown drain-cut
    /// counters (lab.29 lane F). Aggregate only.
    pub refusal_audit_coalesced_total: u64,
    pub refusal_audit_dropped_total: u64,
    pub shutdown_drain_cut_total: u64,
    /// Public relay pool occupancy + refusal/idle counters
    /// (lab.27). Aggregate only; no source IP is ever recorded.
    pub public_pool_capacity: i64,
    pub public_pool_in_use: i64,
    pub public_pool_rejected_total: u64,
    pub public_per_ip_rejected_total: u64,
    pub public_idle_timeouts_total: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_label_rejects_arbitrary_strings() {
        let m = Metrics::new(Component::Broker, "0.1.0");
        assert!(m.render_prometheus().contains("version=\"0.1.0\""));
        let m = Metrics::new(Component::Broker, "slug.example.com/evil");
        let text = m.render_prometheus();
        assert!(text.contains("version=\"unknown\""), "{text}");
        assert!(!text.contains("evil"));
    }

    #[test]
    fn active_gauges_never_go_negative() {
        let m = Metrics::new(Component::Broker, "0.1.0");
        m.session_closed();
        m.stream_closed(Protocol::Tcp);
        let snap = m.snapshot();
        assert_eq!(snap.active_sessions, 0);
        assert_eq!(snap.active_streams_tcp, 0);
    }

    #[test]
    fn cert_slot_generation_distinguishes_custom_slots_without_domain() {
        let m = Metrics::new(Component::Broker, "0.1.0");
        assert!(m.set_cert_slot_generation(CertSlotLabel::Ws, 1));
        assert!(m.set_cert_slot_generation(CertSlotLabel::HttpsCustom(0), 2));
        assert!(m.set_cert_slot_generation(CertSlotLabel::HttpsCustom(1), 5));
        assert!(m.set_cert_slot_generation(CertSlotLabel::Admin, 3));
        let text = m.render_prometheus();
        assert!(
            text.contains("tunnello_cert_slot_generation{slot=\"ws\"} 1\n"),
            "{text}"
        );
        assert!(
            text.contains("tunnello_cert_slot_generation{slot=\"https-custom-0\"} 2\n"),
            "{text}"
        );
        assert!(
            text.contains("tunnello_cert_slot_generation{slot=\"https-custom-1\"} 5\n"),
            "{text}"
        );
        assert!(
            text.contains("tunnello_cert_slot_generation{slot=\"admin\"} 3\n"),
            "{text}"
        );
        assert!(
            !text.contains("https-default"),
            "unreported slot absent: {text}"
        );
        let snap = m.snapshot();
        let slots: Vec<(&str, u64)> = snap
            .cert_slot_generations
            .iter()
            .map(|s| (s.slot.as_str(), s.generation))
            .collect();
        assert_eq!(
            slots,
            [
                ("ws", 1),
                ("https-custom-0", 2),
                ("https-custom-1", 5),
                ("admin", 3)
            ]
        );
    }

    #[test]
    fn cert_slot_generation_cardinality_is_capped_in_this_module() {
        let m = Metrics::new(Component::Broker, "0.1.0");
        // Every slot at the cap renders, and the total stays bounded.
        assert!(m.set_cert_slot_generation(CertSlotLabel::Ws, 1));
        assert!(m.set_cert_slot_generation(CertSlotLabel::HttpsDefault, 1));
        for index in 0..MAX_CERT_CUSTOM_SLOTS {
            assert!(m.set_cert_slot_generation(CertSlotLabel::HttpsCustom(index as u16), 1));
        }
        assert!(m.set_cert_slot_generation(CertSlotLabel::Admin, 1));
        m.set_cert_expiry_seconds(86_400);
        m.set_cert_generation(259);
        assert_eq!(m.series_count(), MAX_SERIES);
        // Past the cap: refused, no series minted, count unmoved.
        assert!(!m
            .set_cert_slot_generation(CertSlotLabel::HttpsCustom(MAX_CERT_CUSTOM_SLOTS as u16), 9));
        assert!(!m.set_cert_slot_generation(CertSlotLabel::HttpsCustom(u16::MAX), 9));
        assert_eq!(m.series_count(), MAX_SERIES);
        let text = m.render_prometheus();
        assert!(text.contains("slot=\"https-custom-255\""), "{text}");
        assert!(!text.contains("https-custom-256"), "{text}");
        assert_eq!(
            m.snapshot().cert_slot_generations.len(),
            MAX_CERT_SLOT_SERIES
        );
    }

    #[test]
    fn handshake_pool_series_render_and_clamp() {
        let m = Metrics::new(Component::Broker, "0.1.0");
        m.set_handshake_pool(256, 300);
        m.inc_handshake_pool_rejected();
        m.inc_handshake_pool_rejected();
        m.inc_handshake_admission_timeout();
        let text = m.render_prometheus();
        assert!(
            text.contains("tunnello_handshake_pool_capacity 256\n"),
            "{text}"
        );
        // In-use clamps to capacity: saturation ratio stays <= 1.
        assert!(
            text.contains("tunnello_handshake_pool_in_use 256\n"),
            "{text}"
        );
        assert!(
            text.contains("tunnello_handshake_pool_rejected_total 2\n"),
            "{text}"
        );
        assert!(
            text.contains("tunnello_handshake_admission_timeouts_total 1\n"),
            "{text}"
        );
        let snap = m.snapshot();
        assert_eq!(snap.handshake_pool_capacity, 256);
        assert_eq!(snap.handshake_pool_in_use, 256);
        assert_eq!(snap.handshake_pool_rejected_total, 2);
        assert_eq!(snap.handshake_admission_timeouts_total, 1);
        // Lab.25 blocking-store gate series render and clamp.
        m.set_admission_gate(32, 99);
        m.inc_auth_reload_deferred();
        m.inc_quota_stale();
        m.inc_quota_stale();
        m.inc_store_task_failure();
        m.inc_admin_gate_rejected();
        m.inc_admin_gate_rejected();
        let text = m.render_prometheus();
        assert!(
            text.contains("tunnello_admission_gate_capacity 32\n"),
            "{text}"
        );
        assert!(
            text.contains("tunnello_admission_gate_in_use 32\n"),
            "{text}"
        );
        assert!(
            text.contains("tunnello_auth_reload_deferred_total 1\n"),
            "{text}"
        );
        assert!(text.contains("tunnello_quota_stale_total 2\n"), "{text}");
        assert!(
            text.contains("tunnello_store_task_failures_total 1\n"),
            "{text}"
        );
        assert!(
            text.contains("tunnello_admin_gate_rejected_total 2\n"),
            "{text}"
        );
        // Lab.27 public relay pool series render and clamp.
        m.set_public_pool(4096, 9999);
        m.inc_public_pool_rejected();
        m.inc_public_per_ip_rejected();
        m.inc_public_per_ip_rejected();
        m.inc_public_idle_timeout();
        let text = m.render_prometheus();
        assert!(
            text.contains("tunnello_public_pool_capacity 4096\n"),
            "{text}"
        );
        assert!(
            text.contains("tunnello_public_pool_in_use 4096\n"),
            "{text}"
        );
        assert!(
            text.contains("tunnello_public_pool_rejected_total 1\n"),
            "{text}"
        );
        assert!(
            text.contains("tunnello_public_per_ip_rejected_total 2\n"),
            "{text}"
        );
        assert!(
            text.contains("tunnello_public_idle_timeouts_total 1\n"),
            "{text}"
        );
        let snap = m.snapshot();
        assert_eq!(snap.public_pool_capacity, 4096);
        assert_eq!(snap.public_pool_in_use, 4096);
        assert_eq!(snap.public_pool_rejected_total, 1);
        assert_eq!(snap.public_per_ip_rejected_total, 2);
        assert_eq!(snap.public_idle_timeouts_total, 1);
        assert_eq!(snap.admission_gate_capacity, 32);
        assert_eq!(snap.admission_gate_in_use, 32);
        assert_eq!(snap.auth_reload_deferred_total, 1);
        assert_eq!(snap.quota_stale_total, 2);
        assert_eq!(snap.store_task_failures_total, 1);
        assert_eq!(snap.admin_gate_rejected_total, 2);
    }

    #[test]
    fn histogram_ignores_nan_and_clamps_negative() {
        let m = Metrics::new(Component::Broker, "0.1.0");
        m.observe_handshake_duration(f64::NAN);
        m.observe_handshake_duration(-5.0);
        let text = m.render_prometheus();
        assert!(
            text.contains("tunnello_handshake_duration_seconds_count 1\n"),
            "{text}"
        );
        assert!(
            text.contains("tunnello_handshake_duration_seconds_sum 0\n"),
            "{text}"
        );
    }
}
