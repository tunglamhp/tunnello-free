//! Fixed-schema metrics with Prometheus text exposition.
//!
//! Privacy/cardinality contract (Wave 3, R3 log-privacy):
//! - Every label value comes from a closed enum in this module. There is
//!   deliberately **no API that accepts a free-form label name or value**,
//!   so a slug, token, IP address or customer hostname cannot become a
//!   label, and the number of series is bounded by [`MAX_SERIES`] no
//!   matter how many tenants/sessions the broker serves.
//! - The only non-enum label is `version` on `tunnello_build_info`, taken
//!   from a `&'static str` (compile-time constant of the binary) and
//!   validated to a short `[A-Za-z0-9._+-]` string; anything else renders
//!   as `unknown` rather than leaking an arbitrary string.
//! - Counters/gauges are aggregates over all tenants. Per-tenant numbers
//!   belong behind the authenticated dashboard API, never in metrics.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use serde::Serialize;

/// Hard upper bound on rendered series (samples), independent of tenant
/// count. Breakdown: sessions 6 + streams 10 + bytes 4 + auth 4 +
/// active_sessions 1 + active_streams 2 + up 1 + ready 1 +
/// cert_expiry 1 + cert_reloads 2 + cert_generation 1 +
/// quota_accounts 3 + build_info 1 +
/// request histogram (13 buckets + sum + count) x 2 protocols 30 +
/// handshake histogram 15 = 82.
pub const MAX_SERIES: usize = 82;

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
}

impl Protocol {
    const ALL: [Protocol; 2] = [Protocol::Http, Protocol::Tcp];
    fn label(self) -> &'static str {
        match self {
            Protocol::Http => "http",
            Protocol::Tcp => "tcp",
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
    streams_total: [[AtomicU64; 5]; 2],
    bytes_total: [[AtomicU64; 2]; 2],
    auth_failures_total: [AtomicU64; 4],
    active_sessions: AtomicI64,
    active_streams: [AtomicI64; 2],
    up: AtomicI64,
    ready: AtomicI64,
    /// Seconds until certificate expiry; `i64::MIN` = not set (absent).
    cert_expiry_seconds: AtomicI64,
    /// Hot-reload outcomes: [ok, failed]. Aggregate only, no label
    /// beyond the closed result set.
    cert_reloads_total: [AtomicU64; 2],
    /// Sum of per-slot serving generations; `i64::MIN` = not set
    /// (absent until the broker reports its slots). Moves by one per
    /// successful swap — the SIGHUP ack gauge.
    cert_generation: AtomicI64,
    quota_accounts: [AtomicI64; 3],
    request_duration: [Histogram; 2],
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
            streams_total: [counters(), counters()],
            bytes_total: [counters(), counters()],
            auth_failures_total: counters(),
            active_sessions: AtomicI64::new(0),
            active_streams: [AtomicI64::new(0), AtomicI64::new(0)],
            up: AtomicI64::new(1),
            ready: AtomicI64::new(0),
            cert_expiry_seconds: AtomicI64::new(i64::MIN),
            cert_reloads_total: counters(),
            cert_generation: AtomicI64::new(i64::MIN),
            quota_accounts: [AtomicI64::new(0), AtomicI64::new(0), AtomicI64::new(0)],
            request_duration: [Histogram::new(), Histogram::new()],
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

    /// Aggregate account counts per quota state (dashboard/broker
    /// computes these from its store; identities stay there).
    pub fn set_quota_accounts(&self, ok: u64, warning: u64, exhausted: u64) {
        for (slot, value) in self.quota_accounts.iter().zip([ok, warning, exhausted]) {
            slot.store(value.min(i64::MAX as u64) as i64, Ordering::Relaxed);
        }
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
            cert_reloads_ok: self.cert_reloads_total[0].load(Ordering::Relaxed),
            cert_reloads_failed: self.cert_reloads_total[1].load(Ordering::Relaxed),
            quota_accounts_ok: self.quota_accounts[QuotaState::Ok.idx()].load(Ordering::Relaxed),
            quota_accounts_warning: self.quota_accounts[QuotaState::Warning.idx()]
                .load(Ordering::Relaxed),
            quota_accounts_exhausted: self.quota_accounts[QuotaState::Exhausted.idx()]
                .load(Ordering::Relaxed),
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
    pub cert_reloads_ok: u64,
    pub cert_reloads_failed: u64,
    pub quota_accounts_ok: i64,
    pub quota_accounts_warning: i64,
    pub quota_accounts_exhausted: i64,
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
