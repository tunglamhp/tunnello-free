//! Extended doctor checks: certificate expiry, quota headroom, store,
//! clock skew and disk space.
//!
//! Inputs are aggregates and probe results only. In particular the
//! quota input carries **no account identity** ([`QuotaUsage`] has no
//! id/slug/token field by construction), so a doctor report can be
//! pasted into a support thread without leaking whose quota is nearly
//! exhausted. Thresholds are explicit and boundary-tested.

use serde::Serialize;

/// One account's quota usage, identity-free by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaUsage {
    pub used_bytes: u64,
    /// `None` = no monthly quota configured for this account.
    pub limit_bytes: Option<u64>,
}

impl QuotaUsage {
    /// Used fraction in `0.0..=1.0+`; `None` when unlimited or when the
    /// limit is zero (a stored zero limit is invalid configuration and
    /// is reported separately, never treated as unlimited).
    pub fn ratio(&self) -> Option<f64> {
        match self.limit_bytes {
            Some(limit) if limit > 0 => Some(self.used_bytes as f64 / limit as f64),
            _ => None,
        }
    }
}

/// Source of identity-free quota usage. The broker/dashboard implements
/// this over its store; doctor never sees account ids.
pub trait QuotaSource {
    fn quota_usage(&self) -> Vec<QuotaUsage>;
}

impl QuotaSource for [QuotaUsage] {
    fn quota_usage(&self) -> Vec<QuotaUsage> {
        self.to_vec()
    }
}

impl QuotaSource for Vec<QuotaUsage> {
    fn quota_usage(&self) -> Vec<QuotaUsage> {
        self.clone()
    }
}

/// Aggregate counts per quota state, for the metrics gauge. Uses the
/// same thresholds as the doctor check so dashboard, metrics and
/// doctor can never disagree about what "warning" means.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuotaCounts {
    pub ok: u64,
    pub warning: u64,
    pub exhausted: u64,
    /// Accounts whose stored limit is `Some(0)` (invalid config).
    pub invalid_limit: u64,
}

pub fn quota_counts(usage: &[QuotaUsage], thresholds: &DoctorThresholds) -> QuotaCounts {
    let mut counts = QuotaCounts::default();
    for entry in usage {
        match entry.limit_bytes {
            None => counts.ok += 1,
            Some(0) => counts.invalid_limit += 1,
            Some(_) => {
                let ratio = entry.ratio().unwrap_or(0.0);
                if ratio >= 1.0 {
                    counts.exhausted += 1;
                } else if ratio >= thresholds.quota_warn_ratio {
                    counts.warning += 1;
                } else {
                    counts.ok += 1;
                }
            }
        }
    }
    counts
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreStatus {
    Ok,
    Degraded,
    Unavailable,
    Unknown,
}

/// WS handshake-pool state for doctor (lab.24 lane A): current
/// occupancy plus since-start storm counters. Counts only — no
/// peer, slug or token identity, like every doctor input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakePoolStatus {
    /// Configured pool permits (`serve --ws-max-handshakes`).
    /// Zero is invalid configuration, never unlimited.
    pub capacity: u64,
    /// Permits held right now (accept .. Hello ack/admission).
    pub in_use: u64,
    /// Peers refused 503 at accept since process start.
    pub rejected_total: u64,
    /// Post-Hello admissions refused at the overall handshake
    /// deadline since process start (slow/hung store evidence).
    pub admission_timeouts_total: u64,
    /// Configured blocking-store gate permits
    /// (`serve --ws-max-admissions`, lab.25): every synchronous
    /// store task run off async workers (admission, cleanup,
    /// auth-reload/quota background work, session-open audit)
    /// holds one. Zero is invalid configuration, never unlimited.
    pub admission_gate_capacity: u64,
    /// Gate permits held right now.
    pub admission_gate_in_use: u64,
    /// Auth reloads deferred since process start because the
    /// store was contended (lab.25 bounded wait).
    pub auth_reload_deferred_total: u64,
    /// Quota reads served stale since process start because the
    /// store was contended (lab.25 bounded wait).
    pub quota_stale_total: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertWindow {
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskSpace {
    pub free_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DoctorThresholds {
    /// Warn when fewer than this many days of certificate remain
    /// (renewal should be scheduled; matches the ACME warn horizon).
    pub cert_warn_days: i64,
    /// Fail when fewer than this many days remain (renewal overdue).
    pub cert_fail_days: i64,
    /// Fail with a critical detail when fewer than this many days
    /// remain (last-chance renewal window).
    pub cert_critical_days: i64,
    /// Warn when an account reaches this fraction of its quota.
    pub quota_warn_ratio: f64,
    /// Warn above this absolute clock offset, seconds.
    pub clock_warn_seconds: i64,
    /// Fail above this absolute clock offset, seconds.
    pub clock_fail_seconds: i64,
    /// Warn below this free-disk fraction.
    pub disk_warn_free_ratio: f64,
    /// Fail below this free-disk fraction.
    pub disk_fail_free_ratio: f64,
    /// Fail below this absolute free space regardless of fraction.
    pub disk_fail_free_bytes: u64,
}

impl Default for DoctorThresholds {
    fn default() -> Self {
        Self {
            cert_warn_days: 45,
            cert_fail_days: 14,
            cert_critical_days: 3,
            quota_warn_ratio: 0.80,
            clock_warn_seconds: 2,
            clock_fail_seconds: 30,
            disk_warn_free_ratio: 0.20,
            disk_fail_free_ratio: 0.10,
            disk_fail_free_bytes: 512 * 1024 * 1024,
        }
    }
}

pub struct DoctorInputs<'a, Q: QuotaSource + ?Sized> {
    pub now_unix: i64,
    /// Serving certificate window, if TLS is configured.
    pub cert: Option<CertWindow>,
    /// True when this deployment is expected to serve TLS; a missing
    /// certificate is then a failure, otherwise a warning.
    pub cert_expected: bool,
    /// True when the most recent hot-reload attempt was rejected and
    /// the previous certificate is still serving. Never silently ok:
    /// it downgrades a passing cert check to Warn and is named in the
    /// detail of a Warn/Fail check.
    pub cert_reload_error: bool,
    pub quota: &'a Q,
    /// True when the quota usage above is the last cached read,
    /// served because the store was contended at scrape time
    /// (lab.25): never silently fresh — a passing quota check
    /// downgrades to Warn and the detail names the staleness.
    pub quota_stale: bool,
    pub store: StoreStatus,
    /// Handshake-pool probe; `None` warns (never silently ok),
    /// matching the clock/disk unprobed handling.
    pub handshake_pool: Option<HandshakePoolStatus>,
    /// Local clock minus a trusted reference, seconds; `None` when no
    /// reference was available (warning, never silently ok).
    pub clock_offset_seconds: Option<i64>,
    pub disk: Option<DiskSpace>,
    pub thresholds: DoctorThresholds,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub status: CheckStatus,
    /// Operator-facing detail: counts, days, percents. Never identity.
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn healthy(&self) -> bool {
        self.checks.iter().all(|c| c.status != CheckStatus::Fail)
    }

    pub fn has_warnings(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Warn)
    }

    /// Process exit code for a doctor CLI: 0 healthy (warnings allowed
    /// unless `strict`), 1 on any failure.
    pub fn exit_code(&self, strict: bool) -> i32 {
        if !self.healthy() || (strict && self.has_warnings()) {
            1
        } else {
            0
        }
    }

    pub fn check(&self, name: &str) -> Option<&DoctorCheck> {
        self.checks.iter().find(|c| c.name == name)
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for check in &self.checks {
            let label = match check.status {
                CheckStatus::Pass => "PASS",
                CheckStatus::Warn => "WARN",
                CheckStatus::Fail => "FAIL",
            };
            out.push_str(&format!("[{label}] {}: {}\n", check.name, check.detail));
        }
        out.push_str(if self.healthy() {
            "doctor: healthy\n"
        } else {
            "doctor: UNHEALTHY (see FAIL above)\n"
        });
        out
    }

    pub fn render_json(&self) -> String {
        serde_json::to_string(self).expect("doctor report always serializes")
    }
}

fn check(name: &'static str, status: CheckStatus, detail: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        name,
        status,
        detail: detail.into(),
    }
}

const DAY_SECONDS: i64 = 86_400;

pub fn run_doctor<Q: QuotaSource + ?Sized>(inputs: &DoctorInputs<'_, Q>) -> DoctorReport {
    let t = &inputs.thresholds;
    let mut checks = Vec::new();

    // --- certificate -------------------------------------------------
    match inputs.cert {
        None if inputs.cert_expected => checks.push(check(
            "cert",
            CheckStatus::Fail,
            "no serving certificate but TLS is expected",
        )),
        None => checks.push(check(
            "cert",
            CheckStatus::Warn,
            "no serving certificate (TLS not configured)",
        )),
        Some(cert) if inputs.now_unix < cert.not_before_unix => checks.push(check(
            "cert",
            CheckStatus::Fail,
            "certificate is not yet valid (check clock and issuance)",
        )),
        Some(cert) if inputs.now_unix >= cert.not_after_unix => checks.push(check(
            "cert",
            CheckStatus::Fail,
            format!(
                "certificate expired {} day(s) ago",
                (inputs.now_unix - cert.not_after_unix).div_euclid(DAY_SECONDS)
            ),
        )),
        Some(cert) => {
            let remaining = cert.not_after_unix - inputs.now_unix;
            let days = remaining.div_euclid(DAY_SECONDS);
            if remaining < t.cert_critical_days * DAY_SECONDS {
                checks.push(check(
                    "cert",
                    CheckStatus::Fail,
                    format!(
                        "certificate expires in {days} day(s); renewal is critical \
                         (under {} day(s) left)",
                        t.cert_critical_days
                    ),
                ));
            } else if remaining < t.cert_fail_days * DAY_SECONDS {
                checks.push(check(
                    "cert",
                    CheckStatus::Fail,
                    format!("certificate expires in {days} day(s); renewal is overdue"),
                ));
            } else if remaining < t.cert_warn_days * DAY_SECONDS {
                checks.push(check(
                    "cert",
                    CheckStatus::Warn,
                    format!("certificate expires in {days} day(s); renewal should be scheduled"),
                ));
            } else {
                checks.push(check(
                    "cert",
                    CheckStatus::Pass,
                    format!("certificate valid for {days} more day(s)"),
                ));
            }
        }
    }

    if inputs.cert_reload_error {
        if let Some(cert_check) = checks.iter_mut().find(|c| c.name == "cert") {
            if cert_check.status == CheckStatus::Pass {
                cert_check.status = CheckStatus::Warn;
            }
            cert_check
                .detail
                .push_str("; last certificate reload failed, previous certificate still serving");
        }
    }

    // --- quota --------------------------------------------------------
    // Advisory only: an exhausted account warns, it never makes the
    // whole deployment "unhealthy". Invalid stored limits do fail,
    // because they mean quota enforcement cannot be trusted.
    let stale_note = if inputs.quota_stale {
        "; quota usage is stale (store contended at scrape time, serving the last cached read)"
    } else {
        ""
    };
    let usage = inputs.quota.quota_usage();
    let counts = quota_counts(&usage, t);
    let worst_percent = usage
        .iter()
        .filter_map(|u| u.ratio())
        .fold(0.0f64, f64::max)
        * 100.0;
    if counts.invalid_limit > 0 {
        checks.push(check(
            "quota",
            CheckStatus::Fail,
            format!(
                "{} account(s) have an invalid zero quota limit; fix configuration{stale_note}",
                counts.invalid_limit
            ),
        ));
    } else if counts.exhausted > 0 || counts.warning > 0 {
        checks.push(check(
            "quota",
            CheckStatus::Warn,
            format!(
                "{} account(s) at/above {}% of quota ({} exhausted); worst usage {:.0}%{stale_note}",
                counts.warning + counts.exhausted,
                (t.quota_warn_ratio * 100.0).round() as i64,
                counts.exhausted,
                worst_percent
            ),
        ));
    } else if inputs.quota_stale {
        checks.push(check(
            "quota",
            CheckStatus::Warn,
            format!(
                "{} account(s) within quota; worst usage {:.0}%{stale_note}",
                counts.ok, worst_percent
            ),
        ));
    } else {
        checks.push(check(
            "quota",
            CheckStatus::Pass,
            format!(
                "{} account(s) within quota; worst usage {:.0}%",
                counts.ok, worst_percent
            ),
        ));
    }

    // --- store ---------------------------------------------------------
    checks.push(match inputs.store {
        StoreStatus::Ok => check("store", CheckStatus::Pass, "store probe ok"),
        StoreStatus::Degraded => check(
            "store",
            CheckStatus::Warn,
            "store probe degraded; investigate before it becomes unavailable",
        ),
        StoreStatus::Unavailable => check("store", CheckStatus::Fail, "store unavailable"),
        StoreStatus::Unknown => check(
            "store",
            CheckStatus::Fail,
            "store was not probed; refusing to report healthy",
        ),
    });

    // --- handshake pool ------------------------------------------------
    // Saturation is a live login outage (new peers get 503 at
    // accept), so a full pool fails. Near-full occupancy, any
    // since-start rejection, or any admission timeout warns:
    // the storm may be over, but the operator should know the
    // pool/store was the bottleneck and by how much. Counters
    // are since process start, named as such in the detail.
    checks.push(match inputs.handshake_pool {
        None => check(
            "handshake_pool",
            CheckStatus::Warn,
            "handshake pool was not probed",
        ),
        Some(pool) if pool.capacity == 0 => check(
            "handshake_pool",
            CheckStatus::Fail,
            "handshake pool capacity is 0 (invalid; 0 is never unlimited)",
        ),
        Some(pool) => {
            let detail = format!(
                "handshake pool {}/{} permits in use; {} rejected at accept and {} admission timeout(s) since start; blocking-store gate {}/{} permits in use, {} auth reload(s) deferred and {} quota read(s) served stale since start",
                pool.in_use,
                pool.capacity,
                pool.rejected_total,
                pool.admission_timeouts_total,
                pool.admission_gate_in_use,
                pool.admission_gate_capacity,
                pool.auth_reload_deferred_total,
                pool.quota_stale_total
            );
            if pool.in_use >= pool.capacity {
                check(
                    "handshake_pool",
                    CheckStatus::Fail,
                    format!(
                        "{detail}; pool saturated, new logins get 503                          (raise --ws-max-handshakes or investigate slow                          handshakes/store)"
                    ),
                )
            } else if pool.in_use * 5 >= pool.capacity * 4
                || pool.rejected_total > 0
                || pool.admission_timeouts_total > 0
                || pool.admission_gate_capacity == 0
                || pool.admission_gate_in_use >= pool.admission_gate_capacity
                || pool.auth_reload_deferred_total > 0
                || pool.quota_stale_total > 0
            {
                check("handshake_pool", CheckStatus::Warn, detail)
            } else {
                check("handshake_pool", CheckStatus::Pass, detail)
            }
        }
    });

    // --- clock ---------------------------------------------------------
    match inputs.clock_offset_seconds {
        None => checks.push(check(
            "clock",
            CheckStatus::Warn,
            "no trusted time reference available; offset unknown",
        )),
        Some(offset) if offset.abs() > t.clock_fail_seconds => checks.push(check(
            "clock",
            CheckStatus::Fail,
            format!(
                "clock offset {offset}s exceeds {}s; token expiry and certificate checks are unreliable",
                t.clock_fail_seconds
            ),
        )),
        Some(offset) if offset.abs() > t.clock_warn_seconds => checks.push(check(
            "clock",
            CheckStatus::Warn,
            format!("clock offset {offset}s; enable time synchronisation"),
        )),
        Some(offset) => checks.push(check(
            "clock",
            CheckStatus::Pass,
            format!("clock offset {offset}s"),
        )),
    }

    // --- disk ----------------------------------------------------------
    match inputs.disk {
        None => checks.push(check(
            "disk",
            CheckStatus::Warn,
            "disk space was not probed",
        )),
        Some(disk) if disk.total_bytes == 0 => checks.push(check(
            "disk",
            CheckStatus::Warn,
            "disk probe returned zero total space",
        )),
        Some(disk) => {
            let free_ratio = disk.free_bytes as f64 / disk.total_bytes as f64;
            let detail = format!(
                "{} MiB free ({:.0}% of {} MiB)",
                disk.free_bytes / (1024 * 1024),
                free_ratio * 100.0,
                disk.total_bytes / (1024 * 1024)
            );
            if free_ratio < t.disk_fail_free_ratio || disk.free_bytes < t.disk_fail_free_bytes {
                checks.push(check("disk", CheckStatus::Fail, detail));
            } else if free_ratio < t.disk_warn_free_ratio {
                checks.push(check("disk", CheckStatus::Warn, detail));
            } else {
                checks.push(check("disk", CheckStatus::Pass, detail));
            }
        }
    }

    DoctorReport { checks }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn inputs<'a>(quota: &'a [QuotaUsage]) -> DoctorInputs<'a, [QuotaUsage]> {
        DoctorInputs {
            now_unix: NOW,
            cert: Some(CertWindow {
                not_before_unix: NOW - DAY_SECONDS,
                not_after_unix: NOW + 60 * DAY_SECONDS,
            }),
            cert_expected: true,
            cert_reload_error: false,
            quota,
            quota_stale: false,
            store: StoreStatus::Ok,
            handshake_pool: Some(HandshakePoolStatus {
                capacity: 256,
                in_use: 0,
                rejected_total: 0,
                admission_timeouts_total: 0,
                admission_gate_capacity: 32,
                admission_gate_in_use: 0,
                auth_reload_deferred_total: 0,
                quota_stale_total: 0,
            }),
            clock_offset_seconds: Some(0),
            disk: Some(DiskSpace {
                free_bytes: 50 * 1024 * 1024 * 1024,
                total_bytes: 100 * 1024 * 1024 * 1024,
            }),
            thresholds: DoctorThresholds::default(),
        }
    }

    fn status(report: &DoctorReport, name: &str) -> CheckStatus {
        report.check(name).unwrap().status
    }

    #[test]
    fn healthy_baseline_passes() {
        let quota = [QuotaUsage {
            used_bytes: 10,
            limit_bytes: Some(100),
        }];
        let report = run_doctor(&inputs(&quota));
        assert!(report.healthy(), "{}", report.render());
        assert_eq!(report.exit_code(true), 0);
    }

    #[test]
    fn cert_threshold_boundaries() {
        let quota: [QuotaUsage; 0] = [];
        for (days, expected) in [
            (60, CheckStatus::Pass),
            (45, CheckStatus::Pass),
            (44, CheckStatus::Warn),
            (14, CheckStatus::Warn),
            (13, CheckStatus::Fail),
            (3, CheckStatus::Fail),
            (2, CheckStatus::Fail),
            (0, CheckStatus::Fail),
            (-1, CheckStatus::Fail),
        ] {
            let mut input = inputs(&quota);
            input.cert = Some(CertWindow {
                not_before_unix: NOW - DAY_SECONDS,
                not_after_unix: NOW + days * DAY_SECONDS,
            });
            let report = run_doctor(&input);
            assert_eq!(status(&report, "cert"), expected, "days={days}");
        }
    }

    #[test]
    fn cert_missing_and_not_yet_valid() {
        let quota: [QuotaUsage; 0] = [];
        let mut input = inputs(&quota);
        input.cert = None;
        assert_eq!(status(&run_doctor(&input), "cert"), CheckStatus::Fail);
        input.cert_expected = false;
        assert_eq!(status(&run_doctor(&input), "cert"), CheckStatus::Warn);
        input.cert = Some(CertWindow {
            not_before_unix: NOW + DAY_SECONDS,
            not_after_unix: NOW + 60 * DAY_SECONDS,
        });
        assert_eq!(status(&run_doctor(&input), "cert"), CheckStatus::Fail);
    }

    #[test]
    fn cert_critical_tier_and_reload_error_are_named() {
        let quota: [QuotaUsage; 0] = [];
        let mut input = inputs(&quota);
        input.cert = Some(CertWindow {
            not_before_unix: NOW - DAY_SECONDS,
            not_after_unix: NOW + 2 * DAY_SECONDS,
        });
        let report = run_doctor(&input);
        let cert = report.check("cert").unwrap();
        assert_eq!(cert.status, CheckStatus::Fail);
        assert!(cert.detail.contains("critical"), "{}", cert.detail);
        // A rejected reload downgrades an otherwise passing cert.
        input.cert = Some(CertWindow {
            not_before_unix: NOW - DAY_SECONDS,
            not_after_unix: NOW + 90 * DAY_SECONDS,
        });
        input.cert_reload_error = true;
        let report = run_doctor(&input);
        let cert = report.check("cert").unwrap();
        assert_eq!(cert.status, CheckStatus::Warn);
        assert!(cert.detail.contains("reload failed"), "{}", cert.detail);
    }

    #[test]
    fn quota_threshold_boundaries_warn_never_fail() {
        for (used, expected) in [
            (79, CheckStatus::Pass),
            (80, CheckStatus::Warn),
            (95, CheckStatus::Warn),
            (100, CheckStatus::Warn),
            (150, CheckStatus::Warn),
        ] {
            let quota = [QuotaUsage {
                used_bytes: used,
                limit_bytes: Some(100),
            }];
            let report = run_doctor(&inputs(&quota));
            assert_eq!(status(&report, "quota"), expected, "used={used}");
            assert!(report.healthy(), "quota alone must not fail doctor");
        }
    }

    #[test]
    fn quota_zero_limit_fails_and_unlimited_passes() {
        let quota = [QuotaUsage {
            used_bytes: 0,
            limit_bytes: Some(0),
        }];
        let report = run_doctor(&inputs(&quota));
        assert_eq!(status(&report, "quota"), CheckStatus::Fail);
        let quota = [QuotaUsage {
            used_bytes: u64::MAX / 2,
            limit_bytes: None,
        }];
        assert_eq!(
            status(&run_doctor(&inputs(&quota)), "quota"),
            CheckStatus::Pass
        );
    }

    #[test]
    fn quota_counts_match_doctor_thresholds() {
        let usage = [
            QuotaUsage {
                used_bytes: 10,
                limit_bytes: Some(100),
            },
            QuotaUsage {
                used_bytes: 80,
                limit_bytes: Some(100),
            },
            QuotaUsage {
                used_bytes: 100,
                limit_bytes: Some(100),
            },
            QuotaUsage {
                used_bytes: 5,
                limit_bytes: None,
            },
            QuotaUsage {
                used_bytes: 0,
                limit_bytes: Some(0),
            },
        ];
        let counts = quota_counts(&usage, &DoctorThresholds::default());
        assert_eq!(
            counts,
            QuotaCounts {
                ok: 2,
                warning: 1,
                exhausted: 1,
                invalid_limit: 1
            }
        );
    }

    #[test]
    fn store_clock_disk_thresholds() {
        let quota: [QuotaUsage; 0] = [];
        let mut input = inputs(&quota);
        input.store = StoreStatus::Unknown;
        assert_eq!(status(&run_doctor(&input), "store"), CheckStatus::Fail);
        input.store = StoreStatus::Degraded;
        assert_eq!(status(&run_doctor(&input), "store"), CheckStatus::Warn);
        input.store = StoreStatus::Ok;

        for (offset, expected) in [
            (Some(2), CheckStatus::Pass),
            (Some(-2), CheckStatus::Pass),
            (Some(3), CheckStatus::Warn),
            (Some(30), CheckStatus::Warn),
            (Some(31), CheckStatus::Fail),
            (Some(-31), CheckStatus::Fail),
            (None, CheckStatus::Warn),
        ] {
            input.clock_offset_seconds = offset;
            assert_eq!(status(&run_doctor(&input), "clock"), expected, "{offset:?}");
        }
        input.clock_offset_seconds = Some(0);

        let gib = 1024 * 1024 * 1024;
        for (free, expected) in [
            (20 * gib, CheckStatus::Pass),
            (19 * gib, CheckStatus::Warn),
            (10 * gib, CheckStatus::Warn),
            (9 * gib, CheckStatus::Fail),
        ] {
            input.disk = Some(DiskSpace {
                free_bytes: free,
                total_bytes: 100 * gib,
            });
            assert_eq!(status(&run_doctor(&input), "disk"), expected, "free={free}");
        }
        // Absolute floor fails even on a huge disk.
        input.disk = Some(DiskSpace {
            free_bytes: 100 * 1024 * 1024,
            total_bytes: 10_000 * gib,
        });
        assert_eq!(status(&run_doctor(&input), "disk"), CheckStatus::Fail);
        input.disk = None;
        assert_eq!(status(&run_doctor(&input), "disk"), CheckStatus::Warn);
    }
    #[test]
    fn handshake_pool_boundaries() {
        let quota: [QuotaUsage; 0] = [];
        let pool = |capacity, in_use, rejected_total, admission_timeouts_total| {
            Some(HandshakePoolStatus {
                capacity,
                in_use,
                rejected_total,
                admission_timeouts_total,
                admission_gate_capacity: 32,
                admission_gate_in_use: 0,
                auth_reload_deferred_total: 0,
                quota_stale_total: 0,
            })
        };
        for (value, expected) in [
            (pool(256, 0, 0, 0), CheckStatus::Pass),
            (pool(256, 204, 0, 0), CheckStatus::Pass),
            // 205/256 is the first occupancy at/above 80%.
            (pool(256, 205, 0, 0), CheckStatus::Warn),
            (pool(256, 0, 1, 0), CheckStatus::Warn),
            (pool(256, 0, 0, 1), CheckStatus::Warn),
            (pool(256, 255, 0, 0), CheckStatus::Warn),
            (pool(256, 256, 0, 0), CheckStatus::Fail),
            (pool(1, 1, 3, 2), CheckStatus::Fail),
            (pool(0, 0, 0, 0), CheckStatus::Fail),
            (None, CheckStatus::Warn),
        ] {
            let mut input = inputs(&quota);
            input.handshake_pool = value;
            let report = run_doctor(&input);
            assert_eq!(
                status(&report, "handshake_pool"),
                expected,
                "{value:?}: {}",
                report.check("handshake_pool").unwrap().detail
            );
        }
        // Detail carries exact counts, never identity.
        let mut input = inputs(&quota);
        input.handshake_pool = pool(256, 256, 17, 4);
        let report = run_doctor(&input);
        let detail = &report.check("handshake_pool").unwrap().detail;
        assert!(detail.contains("256/256"), "{detail}");
        assert!(detail.contains("17 rejected"), "{detail}");
        assert!(detail.contains("4 admission timeout"), "{detail}");
        assert!(detail.contains("blocking-store gate 0/32"), "{detail}");
        // Lab.25: a saturated/zero gate or any deferred/stale
        // bounded-wait evidence warns; stale quota downgrades a
        // passing quota check to Warn and names the staleness.
        for mutate in [
            |p: &mut HandshakePoolStatus| p.admission_gate_in_use = 32,
            |p: &mut HandshakePoolStatus| p.admission_gate_capacity = 0,
            |p: &mut HandshakePoolStatus| p.auth_reload_deferred_total = 1,
            |p: &mut HandshakePoolStatus| p.quota_stale_total = 1,
        ] {
            let mut input = inputs(&quota);
            let mut value = pool(256, 0, 0, 0).unwrap();
            mutate(&mut value);
            input.handshake_pool = Some(value);
            assert_eq!(
                status(&run_doctor(&input), "handshake_pool"),
                CheckStatus::Warn,
                "{value:?}"
            );
        }
        let usage = [QuotaUsage {
            used_bytes: 10,
            limit_bytes: Some(100),
        }];
        let mut input = inputs(&usage);
        assert_eq!(status(&run_doctor(&input), "quota"), CheckStatus::Pass);
        input.quota_stale = true;
        let report = run_doctor(&input);
        assert_eq!(status(&report, "quota"), CheckStatus::Warn);
        assert!(
            report.check("quota").unwrap().detail.contains("stale"),
            "{}",
            report.check("quota").unwrap().detail
        );
    }
}
