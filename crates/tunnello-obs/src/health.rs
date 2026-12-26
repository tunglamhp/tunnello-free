//! Liveness/readiness semantics shared by broker and dashboard.
//!
//! - **Liveness** (`/healthz`): the process is running and not in a
//!   terminal state. It must stay green while draining so an
//!   orchestrator does not kill a process that is shutting down
//!   cleanly; it goes red only on `Failed`/`Stopped`.
//! - **Readiness** (`/readyz`): the process should receive new work.
//!   Green only in `Running` with every *critical* check `Pass` or
//!   `Warn`. A critical `Fail`/`Unknown` (fail-closed: never probed =
//!   not ready), `Starting`, `Draining`, `Failed` and `Stopped` are
//!   all not ready. Non-critical failures degrade but stay ready.
//!
//! Check details are enums, never caller-supplied strings, so a health
//! body cannot leak a path, hostname, slug or error message containing
//! a secret. Bodies contain only component/check names and statuses.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifecycle {
    Starting,
    Running,
    Draining,
    Stopped,
    Failed,
}

impl Lifecycle {
    pub fn label(self) -> &'static str {
        match self {
            Lifecycle::Starting => "starting",
            Lifecycle::Running => "running",
            Lifecycle::Draining => "draining",
            Lifecycle::Stopped => "stopped",
            Lifecycle::Failed => "failed",
        }
    }
}

/// Fixed set of dependency checks. Adding one is a code change, not a
/// runtime string, so health output stays bounded and leak-free.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckId {
    Store,
    Listener,
    Cert,
    Disk,
    Clock,
    Quota,
}

impl CheckId {
    pub const ALL: [CheckId; 6] = [
        CheckId::Store,
        CheckId::Listener,
        CheckId::Cert,
        CheckId::Disk,
        CheckId::Clock,
        CheckId::Quota,
    ];

    pub fn label(self) -> &'static str {
        match self {
            CheckId::Store => "store",
            CheckId::Listener => "listener",
            CheckId::Cert => "cert",
            CheckId::Disk => "disk",
            CheckId::Clock => "clock",
            CheckId::Quota => "quota",
        }
    }

    /// Critical checks gate readiness. Quota is advisory by design: an
    /// exhausted account must never make the whole broker unready.
    pub fn critical(self) -> bool {
        !matches!(self, CheckId::Quota)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Unknown,
}

impl CheckStatus {
    pub fn label(self) -> &'static str {
        match self {
            CheckStatus::Pass => "pass",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "fail",
            CheckStatus::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthError {
    /// Illegal lifecycle transition (for example `Draining -> Running`;
    /// a drained process must restart, never silently rejoin).
    IllegalTransition { from: Lifecycle, to: Lifecycle },
}

impl std::fmt::Display for HealthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HealthError::IllegalTransition { from, to } => {
                write!(
                    f,
                    "illegal health transition {} -> {}",
                    from.label(),
                    to.label()
                )
            }
        }
    }
}

impl std::error::Error for HealthError {}

struct Inner {
    lifecycle: Lifecycle,
    checks: BTreeMap<CheckId, CheckStatus>,
}

/// Thread-safe health handle; clone freely into server tasks.
#[derive(Clone)]
pub struct Health {
    inner: Arc<Mutex<Inner>>,
}

impl Default for Health {
    fn default() -> Self {
        Self::new()
    }
}

impl Health {
    /// Starts in `Starting` with every check `Unknown` (not ready).
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                lifecycle: Lifecycle::Starting,
                checks: CheckId::ALL
                    .into_iter()
                    .map(|id| (id, CheckStatus::Unknown))
                    .collect(),
            })),
        }
    }

    fn transition(&self, to: Lifecycle, allowed: &[Lifecycle]) -> Result<(), HealthError> {
        let mut inner = self.inner.lock().expect("health mutex poisoned");
        if inner.lifecycle == to {
            return Ok(());
        }
        if !allowed.contains(&inner.lifecycle) {
            return Err(HealthError::IllegalTransition {
                from: inner.lifecycle,
                to,
            });
        }
        inner.lifecycle = to;
        Ok(())
    }

    /// `Starting -> Running` once listeners/store are up. Readiness
    /// still requires the critical checks to pass.
    pub fn mark_running(&self) -> Result<(), HealthError> {
        self.transition(Lifecycle::Running, &[Lifecycle::Starting])
    }

    /// `Starting|Running -> Draining`: stop taking new work, finish
    /// in-flight streams. Irreversible within this process.
    pub fn begin_drain(&self) -> Result<(), HealthError> {
        self.transition(
            Lifecycle::Draining,
            &[Lifecycle::Starting, Lifecycle::Running],
        )
    }

    /// Any non-terminal state -> `Stopped` (clean shutdown finished).
    pub fn mark_stopped(&self) -> Result<(), HealthError> {
        self.transition(
            Lifecycle::Stopped,
            &[Lifecycle::Starting, Lifecycle::Running, Lifecycle::Draining],
        )
    }

    /// Any non-terminal state -> `Failed` (unrecoverable; liveness red).
    pub fn mark_failed(&self) -> Result<(), HealthError> {
        self.transition(
            Lifecycle::Failed,
            &[Lifecycle::Starting, Lifecycle::Running, Lifecycle::Draining],
        )
    }

    pub fn set_check(&self, id: CheckId, status: CheckStatus) {
        self.inner
            .lock()
            .expect("health mutex poisoned")
            .checks
            .insert(id, status);
    }

    pub fn lifecycle(&self) -> Lifecycle {
        self.inner.lock().expect("health mutex poisoned").lifecycle
    }

    pub fn check_status(&self, id: CheckId) -> CheckStatus {
        self.inner
            .lock()
            .expect("health mutex poisoned")
            .checks
            .get(&id)
            .copied()
            .unwrap_or(CheckStatus::Unknown)
    }

    /// Liveness: green while starting/running/draining.
    pub fn live(&self) -> bool {
        matches!(
            self.lifecycle(),
            Lifecycle::Starting | Lifecycle::Running | Lifecycle::Draining
        )
    }

    /// Readiness: running and every critical check `Pass`/`Warn`.
    pub fn ready(&self) -> bool {
        let inner = self.inner.lock().expect("health mutex poisoned");
        inner.lifecycle == Lifecycle::Running
            && inner.checks.iter().all(|(id, status)| {
                !id.critical() || matches!(status, CheckStatus::Pass | CheckStatus::Warn)
            })
    }

    /// Ready but with at least one `Warn`/`Fail` anywhere.
    pub fn degraded(&self) -> bool {
        if !self.ready() {
            return false;
        }
        self.inner
            .lock()
            .expect("health mutex poisoned")
            .checks
            .values()
            .any(|s| matches!(s, CheckStatus::Warn | CheckStatus::Fail))
    }

    pub fn live_http_status(&self) -> u16 {
        if self.live() {
            200
        } else {
            503
        }
    }

    pub fn ready_http_status(&self) -> u16 {
        if self.ready() {
            200
        } else {
            503
        }
    }

    /// Leak-free JSON body for `/healthz` and `/readyz`.
    pub fn body(&self) -> HealthBody {
        let inner = self.inner.lock().expect("health mutex poisoned");
        let ready = inner.lifecycle == Lifecycle::Running
            && inner.checks.iter().all(|(id, status)| {
                !id.critical() || matches!(status, CheckStatus::Pass | CheckStatus::Warn)
            });
        let degraded = ready
            && inner
                .checks
                .values()
                .any(|s| matches!(s, CheckStatus::Warn | CheckStatus::Fail));
        let status = match inner.lifecycle {
            Lifecycle::Starting => "starting",
            Lifecycle::Running if ready && degraded => "degraded",
            Lifecycle::Running if ready => "ok",
            Lifecycle::Running => "not_ready",
            Lifecycle::Draining => "draining",
            Lifecycle::Stopped => "stopped",
            Lifecycle::Failed => "failed",
        };
        HealthBody {
            status,
            lifecycle: inner.lifecycle.label(),
            live: matches!(
                inner.lifecycle,
                Lifecycle::Starting | Lifecycle::Running | Lifecycle::Draining
            ),
            ready,
            checks: inner
                .checks
                .iter()
                .map(|(id, s)| (id.label(), s.label()))
                .collect(),
        }
    }

    pub fn render_json(&self) -> String {
        serde_json::to_string(&self.body()).expect("health body always serializes")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HealthBody {
    pub status: &'static str,
    pub lifecycle: &'static str,
    pub live: bool,
    pub ready: bool,
    pub checks: BTreeMap<&'static str, &'static str>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready_health() -> Health {
        let h = Health::new();
        for id in CheckId::ALL {
            h.set_check(id, CheckStatus::Pass);
        }
        h.mark_running().unwrap();
        h
    }

    #[test]
    fn starts_live_but_not_ready() {
        let h = Health::new();
        assert!(h.live());
        assert!(!h.ready());
        assert_eq!(h.live_http_status(), 200);
        assert_eq!(h.ready_http_status(), 503);
        assert_eq!(h.body().status, "starting");
    }

    #[test]
    fn running_with_unknown_critical_check_is_not_ready() {
        let h = Health::new();
        h.mark_running().unwrap();
        assert!(!h.ready(), "fail-closed: unprobed critical check");
        assert_eq!(h.body().status, "not_ready");
    }

    #[test]
    fn warn_stays_ready_but_degraded() {
        let h = ready_health();
        h.set_check(CheckId::Cert, CheckStatus::Warn);
        assert!(h.ready());
        assert!(h.degraded());
        assert_eq!(h.body().status, "degraded");
    }

    #[test]
    fn quota_failure_never_blocks_readiness() {
        let h = ready_health();
        h.set_check(CheckId::Quota, CheckStatus::Fail);
        assert!(h.ready());
        assert!(h.degraded());
    }

    #[test]
    fn critical_failure_blocks_readiness_not_liveness() {
        let h = ready_health();
        h.set_check(CheckId::Store, CheckStatus::Fail);
        assert!(h.live());
        assert!(!h.ready());
        h.set_check(CheckId::Store, CheckStatus::Pass);
        assert!(h.ready(), "recovers when the check passes again");
    }

    #[test]
    fn drain_is_irreversible_and_stays_live() {
        let h = ready_health();
        h.begin_drain().unwrap();
        assert!(h.live());
        assert!(!h.ready());
        assert_eq!(h.body().status, "draining");
        assert!(h.mark_running().is_err(), "drained process must restart");
        h.mark_stopped().unwrap();
        assert!(!h.live());
        assert!(h.mark_running().is_err());
        assert!(h.begin_drain().is_err());
    }

    #[test]
    fn failed_is_terminal_and_not_live() {
        let h = ready_health();
        h.mark_failed().unwrap();
        assert!(!h.live());
        assert_eq!(h.live_http_status(), 503);
        assert!(h.mark_stopped().is_err());
    }
}
