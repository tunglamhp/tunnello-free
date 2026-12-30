//! Integration checks for the Wave 3 observability contract:
//! exposition parses, cardinality is bounded, no identity can appear,
//! health transitions, doctor thresholds through the trait input.

use std::collections::BTreeSet;

use tunnello_obs::doctor::{run_doctor, DoctorInputs, DoctorThresholds, QuotaSource, QuotaUsage};
use tunnello_obs::health::{CheckId, CheckStatus, Health};
use tunnello_obs::logging::{redact_str, Level, LogEvent};
use tunnello_obs::metrics::{
    AuthFailureReason, CertSlotLabel, Component, Direction, Metrics, Protocol, SessionResult,
    StreamResult, MAX_CERT_CUSTOM_SLOTS, MAX_SERIES,
};
use tunnello_obs::{quota_counts, CertWindow, DiskSpace, StoreStatus};

/// Minimal Prometheus text-exposition parser: enough to prove the
/// output is well-formed (HELP/TYPE, metric names, label syntax,
/// numeric values) without adding a parser dependency.
type Sample = (String, Vec<(String, String)>, f64);

fn parse_exposition(text: &str) -> Vec<Sample> {
    let mut samples = Vec::new();
    let mut types = BTreeSet::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            let name = parts.next().expect("TYPE name");
            let kind = parts.next().expect("TYPE kind");
            assert!(
                ["counter", "gauge", "histogram"].contains(&kind),
                "bad TYPE kind in {line:?}"
            );
            types.insert(name.to_string());
            continue;
        }
        if line.starts_with('#') {
            assert!(line.starts_with("# HELP "), "unexpected comment {line:?}");
            continue;
        }
        assert!(!line.trim().is_empty(), "blank line in exposition");
        let (head, value) = line.rsplit_once(' ').expect("sample has a value");
        let value: f64 = value
            .parse()
            .unwrap_or_else(|_| panic!("bad value in {line:?}"));
        let (name, labels) = match head.split_once('{') {
            Some((name, rest)) => {
                let rest = rest.strip_suffix('}').expect("labels close");
                let labels = rest
                    .split(',')
                    .map(|pair| {
                        let (k, v) = pair.split_once('=').expect("label pair");
                        let v = v
                            .strip_prefix('"')
                            .and_then(|v| v.strip_suffix('"'))
                            .expect("label value quoted");
                        (k.to_string(), v.to_string())
                    })
                    .collect();
                (name.to_string(), labels)
            }
            None => (head.to_string(), Vec::new()),
        };
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                && name.starts_with("tunnello_"),
            "bad metric name {name:?}"
        );
        samples.push((name, labels, value));
    }
    for expected in [
        "tunnello_sessions_total",
        "tunnello_streams_total",
        "tunnello_bytes_total",
        "tunnello_auth_failures_total",
        "tunnello_active_sessions",
        "tunnello_request_duration_seconds",
        "tunnello_handshake_duration_seconds",
    ] {
        assert!(types.contains(expected), "missing TYPE for {expected}");
    }
    samples
}

fn busy_metrics() -> Metrics {
    let m = Metrics::new(Component::Broker, "0.1.0");
    for _ in 0..100 {
        m.inc_session(SessionResult::Accepted);
    }
    m.inc_session(SessionResult::AuthFailed);
    m.inc_auth_failure(AuthFailureReason::Expired);
    m.inc_stream(Protocol::Http, StreamResult::Ok);
    m.inc_stream(Protocol::Tcp, StreamResult::Timeout);
    m.add_bytes(Direction::In, Protocol::Http, 1_000);
    m.add_bytes(Direction::Out, Protocol::Tcp, 2_000);
    m.session_opened();
    m.stream_opened(Protocol::Http);
    m.set_ready(true);
    m.set_cert_expiry_seconds(45 * 86_400);
    // Per-slot generations (lab.17 lane B): two custom slots told
    // apart by configuration-order index, never by domain.
    assert!(m.set_cert_slot_generation(CertSlotLabel::Ws, 2));
    assert!(m.set_cert_slot_generation(CertSlotLabel::HttpsCustom(0), 3));
    assert!(m.set_cert_slot_generation(CertSlotLabel::HttpsCustom(1), 1));
    m.set_quota_accounts(90, 8, 2);
    for secs in [0.0005, 0.003, 0.04, 0.3, 2.0, 30.0] {
        m.observe_request_duration(Protocol::Http, secs);
        m.observe_handshake_duration(secs / 10.0);
    }
    m
}

#[test]
fn exposition_parses_and_values_are_right() {
    let samples = parse_exposition(&busy_metrics().render_prometheus());
    let get = |name: &str, label: (&str, &str)| {
        samples
            .iter()
            .find(|(n, labels, _)| {
                n == name && labels.iter().any(|(k, v)| k == label.0 && v == label.1)
            })
            .map(|(_, _, v)| *v)
    };
    assert_eq!(
        get("tunnello_sessions_total", ("result", "accepted")),
        Some(100.0)
    );
    assert_eq!(
        get("tunnello_auth_failures_total", ("reason", "expired")),
        Some(1.0)
    );
    assert_eq!(
        get("tunnello_quota_accounts", ("state", "exhausted")),
        Some(2.0)
    );
    assert_eq!(get("tunnello_ready", ("component", "broker")), Some(1.0));
    let cert = samples
        .iter()
        .find(|(n, _, _)| n == "tunnello_cert_expiry_seconds")
        .map(|(_, _, v)| *v);
    assert_eq!(cert, Some(45.0 * 86_400.0));
    assert_eq!(
        get("tunnello_cert_slot_generation", ("slot", "ws")),
        Some(2.0)
    );
    assert_eq!(
        get("tunnello_cert_slot_generation", ("slot", "https-custom-0")),
        Some(3.0)
    );
    assert_eq!(
        get("tunnello_cert_slot_generation", ("slot", "https-custom-1")),
        Some(1.0)
    );
    assert_eq!(
        get("tunnello_cert_slot_generation", ("slot", "admin")),
        None,
        "unreported slot renders no series"
    );
}

#[test]
fn cardinality_is_bounded_regardless_of_event_volume() {
    let m = Metrics::new(Component::Broker, "0.1.0");
    let before = m.series_count();
    // Simulate many tenants' worth of events; there is no per-tenant
    // input to the API, so the series count cannot move.
    for i in 0..50_000u64 {
        m.inc_session(SessionResult::Accepted);
        m.inc_stream(Protocol::Http, StreamResult::Ok);
        m.add_bytes(Direction::In, Protocol::Tcp, i % 97);
        m.observe_request_duration(Protocol::Tcp, 0.01);
    }
    m.set_cert_expiry_seconds(86_400);
    m.set_cert_generation(7);
    let after = m.series_count();
    assert!(
        after <= MAX_SERIES,
        "{after} series exceeds bound {MAX_SERIES}"
    );
    assert_eq!(
        after,
        before + 2,
        "only the cert expiry + generation gauges appear once set"
    );
    // Per-slot generation series are the only other optional series,
    // hard-capped in the metrics module: filling every slot reaches
    // exactly MAX_SERIES, and an index past the custom cap is
    // refused without minting a series (lab.17 lane B).
    assert!(m.set_cert_slot_generation(CertSlotLabel::Ws, 1));
    assert!(m.set_cert_slot_generation(CertSlotLabel::HttpsDefault, 1));
    for index in 0..MAX_CERT_CUSTOM_SLOTS {
        assert!(m.set_cert_slot_generation(CertSlotLabel::HttpsCustom(index as u16), 1));
    }
    assert!(m.set_cert_slot_generation(CertSlotLabel::Admin, 1));
    assert_eq!(m.series_count(), MAX_SERIES);
    assert!(
        !m.set_cert_slot_generation(CertSlotLabel::HttpsCustom(MAX_CERT_CUSTOM_SLOTS as u16), 2)
    );
    assert_eq!(m.series_count(), MAX_SERIES, "cap refusal mints no series");
}

#[test]
fn only_allowlisted_label_keys_and_values_render() {
    let samples = parse_exposition(&busy_metrics().render_prometheus());
    let allowed_keys: BTreeSet<&str> = [
        "component",
        "version",
        "result",
        "protocol",
        "direction",
        "reason",
        "state",
        "le",
        "slot",
    ]
    .into_iter()
    .collect();
    for (_, labels, _) in &samples {
        for (key, value) in labels {
            assert!(
                allowed_keys.contains(key.as_str()),
                "label key {key} not allowed"
            );
            assert!(
                !value.contains('@') && !value.contains("tnl_") && value.len() <= 32,
                "suspicious label value {value:?}"
            );
            if key == "slot" {
                // A hostname would carry a dot; slot values are the
                // fixed names or https-custom-<index> only.
                assert!(
                    !value.contains('.')
                        && (["ws", "https-default", "admin"].contains(&value.as_str())
                            || value.strip_prefix("https-custom-").is_some_and(
                                |n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
                            )),
                    "slot label is not a fixed/indexed value: {value:?}"
                );
            }
        }
    }
}

#[test]
fn histogram_buckets_are_cumulative_and_count_matches() {
    let samples = parse_exposition(&busy_metrics().render_prometheus());
    for (name, protocol) in [
        ("tunnello_request_duration_seconds_bucket", Some("http")),
        ("tunnello_handshake_duration_seconds_bucket", None),
    ] {
        let buckets: Vec<f64> = samples
            .iter()
            .filter(|(n, labels, _)| {
                n == name
                    && protocol
                        .is_none_or(|p| labels.iter().any(|(k, v)| k == "protocol" && v == p))
            })
            .map(|(_, _, v)| *v)
            .collect();
        assert_eq!(buckets.len(), 13, "{name} bucket count");
        assert!(
            buckets.windows(2).all(|w| w[0] <= w[1]),
            "{name} not cumulative: {buckets:?}"
        );
        assert_eq!(
            *buckets.last().unwrap(),
            6.0,
            "{name} +Inf equals observations"
        );
    }
}

#[test]
fn cert_gauge_absent_until_set() {
    let m = Metrics::new(Component::Acme, "0.1.0");
    assert!(!m.render_prometheus().contains("cert_expiry"));
    m.set_cert_expiry_seconds(-60);
    assert!(m
        .render_prometheus()
        .contains("tunnello_cert_expiry_seconds -60"));
}

#[test]
fn snapshot_aggregates_without_identity() {
    let snap = busy_metrics().snapshot();
    assert_eq!(snap.sessions_total, 101);
    assert_eq!(snap.streams_total, 2);
    assert_eq!(snap.stream_errors_total, 1);
    assert_eq!(snap.bytes_total, 3_000);
    assert_eq!(snap.auth_failures_total, 1);
    assert_eq!(snap.active_sessions, 1);
    assert_eq!(snap.quota_accounts_warning, 8);
    let json = serde_json::to_string(&snap).unwrap();
    for forbidden in ["slug", "token", "hostname", "ip"] {
        assert!(!json.contains(&format!("\"{forbidden}\"")), "{json}");
    }
}

#[test]
fn health_full_lifecycle() {
    let h = Health::new();
    assert!(h.live() && !h.ready());
    for id in CheckId::ALL {
        h.set_check(id, CheckStatus::Pass);
    }
    assert!(!h.ready(), "still Starting");
    h.mark_running().unwrap();
    assert!(h.ready());
    h.set_check(CheckId::Listener, CheckStatus::Fail);
    assert!(!h.ready() && h.live());
    h.set_check(CheckId::Listener, CheckStatus::Pass);
    assert!(h.ready());
    h.begin_drain().unwrap();
    assert!(!h.ready() && h.live());
    h.mark_stopped().unwrap();
    assert!(!h.live() && !h.ready());
    let body = h.render_json();
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"], "stopped");
    assert_eq!(v["checks"]["store"], "pass");
}

#[test]
fn log_line_never_contains_identity_or_secrets() {
    let line = LogEvent::new(Level::Warn, "auth_failed")
        .message(
            "login failed for alice@example.com from 203.0.113.9 \
             slug=myshop host=myshop.localhost Bearer abc123secret \
             Cookie: session=zzz999 token=tnl_0123456789abcdef",
        )
        .field_str("result", "auth_failed")
        .field_str("authorization", "Bearer abc123secret")
        .field_str("cookie", "session=zzz999")
        .field_str("client_ip", "203.0.113.9")
        .field_u64("attempts", 3)
        .render_json(1_700_000_000_000);
    for forbidden in [
        "alice@example.com",
        "203.0.113.9",
        "myshop",
        "abc123secret",
        "zzz999",
        "tnl_",
    ] {
        assert!(!line.contains(forbidden), "{forbidden} leaked in {line}");
    }
    let v: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["result"], "auth_failed");
    assert_eq!(v["attempts"], 3);
}

#[test]
fn redact_str_covers_ipv6_and_jwt() {
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart";
    let s = redact_str(&format!(
        "peer [2001:db8:85a3::8a2e:370:7334]:443 jwt {jwt}"
    ));
    assert!(!s.contains("2001:db8"), "{s}");
    assert!(!s.contains("eyJ"), "{s}");
}

struct FakeQuota(Vec<QuotaUsage>);

impl QuotaSource for FakeQuota {
    fn quota_usage(&self) -> Vec<QuotaUsage> {
        self.0.clone()
    }
}

#[test]
fn doctor_through_trait_warns_on_quota_and_cert() {
    let now = 1_800_000_000;
    let quota = FakeQuota(vec![
        QuotaUsage {
            used_bytes: 85,
            limit_bytes: Some(100),
        },
        QuotaUsage {
            used_bytes: 10,
            limit_bytes: Some(100),
        },
    ]);
    let report = run_doctor(&DoctorInputs {
        now_unix: now,
        cert: Some(CertWindow {
            not_before_unix: now - 86_400,
            not_after_unix: now + 20 * 86_400,
        }),
        cert_expected: true,
        cert_reload_error: false,
        quota: &quota,
        quota_stale: false,
        store: StoreStatus::Ok,
        handshake_pool: Some(tunnello_obs::HandshakePoolStatus {
            capacity: 256,
            in_use: 0,
            rejected_total: 0,
            admission_timeouts_total: 0,
            admission_gate_capacity: 32,
            admission_gate_in_use: 0,
            auth_reload_deferred_total: 0,
            quota_stale_total: 0,
        }),
        clock_offset_seconds: Some(1),
        disk: Some(DiskSpace {
            free_bytes: 50 * 1024 * 1024 * 1024,
            total_bytes: 100 * 1024 * 1024 * 1024,
        }),
        thresholds: DoctorThresholds::default(),
    });
    assert!(report.healthy(), "warnings only: {}", report.render());
    assert!(report.has_warnings());
    assert_eq!(report.exit_code(false), 0);
    assert_eq!(report.exit_code(true), 1, "strict mode fails on warnings");
    let counts = quota_counts(&quota.quota_usage(), &DoctorThresholds::default());
    assert_eq!((counts.ok, counts.warning, counts.exhausted), (1, 1, 0));
    // Report carries counts only — there is no identity to print.
    let json = report.render_json();
    assert!(!json.contains("slug") && !json.contains("token"), "{json}");
}

#[test]
fn alert_rules_file_has_no_identity_labels() {
    let rules = include_str!("../alerts/prometheus-rules.yml");
    for required in [
        "TunnelloCertExpiringSoon",
        "TunnelloQuotaExhausted",
        "TunnelloStreamErrorRateHigh",
        "tunnello_cert_expiry_seconds",
        "tunnello_quota_accounts",
    ] {
        assert!(rules.contains(required), "missing {required}");
    }
    for forbidden in [
        "$labels.slug",
        "$labels.token",
        "$labels.hostname",
        "$labels.instance",
    ] {
        assert!(
            !rules.contains(forbidden),
            "alert rules mention {forbidden}"
        );
    }
}
