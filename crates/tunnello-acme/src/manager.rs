//! Renewal state machine.
//!
//! `ensure` semantics (fail-closed where it matters):
//! - No certificate, expired, not-yet-valid, wrong SANs, or mismatched key:
//!   a new certificate **must** be obtained; if that fails after retries the
//!   call errors and the reload hook is never called with bad material.
//! - Valid but inside the renew window: try to renew; if renewal fails the
//!   existing (still valid) certificate keeps serving and the outcome reports
//!   the failure as a warning with a suggested retry delay — no downtime.
//! - Valid and fresh: do nothing, except retry a pending reload hook.
//! - A freshly issued certificate is validated (SANs, validity, pair) before
//!   install; the hook runs only after the atomic install.

use std::time::Duration;

use crate::backoff::BackoffPolicy;
use crate::cert::{self, CertInfo, ExpiryStatus};
use crate::config::AcmeConfig;
use crate::dns::DnsProvider;
use crate::driver::AcmeDriver;
use crate::error::{AcmeError, Result};
use crate::hook::ReloadHook;
use crate::store::{CertPaths, CertStore};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnsureOutcome {
    /// Existing certificate is valid and not due for renewal.
    AlreadyValid {
        days_remaining: i64,
        expiry_warning: Option<String>,
        reload_retried: bool,
    },
    /// A new certificate was issued, installed and the hook succeeded.
    Renewed {
        days_remaining: i64,
        warnings: Vec<String>,
    },
    /// Renewal was due and failed, but the existing certificate is still
    /// valid; keep serving it and retry after `retry_after`.
    RenewalFailedButValid {
        days_remaining: i64,
        error: String,
        retry_after: Duration,
    },
}

impl EnsureOutcome {
    pub fn is_healthy(&self) -> bool {
        !matches!(self, EnsureOutcome::RenewalFailedButValid { .. })
    }
}

pub struct CertManager<D, A, H>
where
    D: DnsProvider,
    A: AcmeDriver,
    H: ReloadHook,
{
    pub config: AcmeConfig,
    pub store: CertStore,
    pub dns: D,
    pub driver: A,
    pub hook: H,
    pub backoff: BackoffPolicy,
}

impl<D, A, H> CertManager<D, A, H>
where
    D: DnsProvider,
    A: AcmeDriver,
    H: ReloadHook,
{
    pub fn new(config: AcmeConfig, store: CertStore, dns: D, driver: A, hook: H) -> Self {
        Self {
            config,
            store,
            dns,
            driver,
            hook,
            backoff: BackoffPolicy::default(),
        }
    }

    pub fn current_paths(&self) -> CertPaths {
        self.store.current_paths()
    }

    /// Inspect the installed certificate, if any and parseable.
    pub fn current_info(&self) -> Option<CertInfo> {
        let (cert_pem, _key_pem) = self.store.load_current().ok()??;
        cert::parse_leaf(&cert_pem).ok()
    }

    /// Expiry warning for operators/monitoring, independent of renewal.
    pub fn expiry_warning(&self, now_unix: i64) -> Option<String> {
        let info = self.current_info()?;
        match info.status_at(now_unix, self.config.warn_before_days) {
            ExpiryStatus::Valid { .. } => None,
            ExpiryStatus::ExpiringSoon { days_remaining } => Some(format!(
                "certificate for {} expires in {days_remaining} day(s)",
                self.config.domain
            )),
            ExpiryStatus::Expired { days_overdue } => Some(format!(
                "certificate for {} EXPIRED {days_overdue} day(s) ago",
                self.config.domain
            )),
            ExpiryStatus::NotYetValid { starts_in_days } => Some(format!(
                "certificate for {} is not valid for another {starts_in_days} day(s)",
                self.config.domain
            )),
        }
    }

    pub async fn ensure(&mut self, now_unix: i64) -> Result<EnsureOutcome> {
        self.config.validate()?;
        self.store.ensure_state_dir()?;

        let existing = self.inspect_existing(now_unix);
        match existing {
            Existing::Usable(info)
                if !info.renewal_due(now_unix, self.config.renew_before_days) =>
            {
                // Fresh enough. Still honour a pending reload from a
                // previous run whose hook failed.
                let mut reload_retried = false;
                if self.store.reload_pending() {
                    self.run_hook().await?;
                    reload_retried = true;
                }
                Ok(EnsureOutcome::AlreadyValid {
                    days_remaining: info.days_remaining(now_unix),
                    expiry_warning: self.expiry_warning(now_unix),
                    reload_retried,
                })
            }
            Existing::Usable(info) => {
                // Due for renewal but still valid: failure must not take
                // the service down.
                match self.obtain_install_reload(now_unix).await {
                    Ok((new_info, warnings)) => Ok(EnsureOutcome::Renewed {
                        days_remaining: new_info.days_remaining(now_unix),
                        warnings,
                    }),
                    Err(error) => Ok(EnsureOutcome::RenewalFailedButValid {
                        days_remaining: info.days_remaining(now_unix),
                        error: error.to_string(),
                        retry_after: self.backoff.delay_random(self.config.max_attempts),
                    }),
                }
            }
            Existing::MissingOrUnusable(reason) => {
                // Fail-closed: no usable certificate means issuance must
                // succeed or the caller gets an error.
                let _ = reason;
                let (new_info, warnings) = self.obtain_install_reload(now_unix).await?;
                Ok(EnsureOutcome::Renewed {
                    days_remaining: new_info.days_remaining(now_unix),
                    warnings,
                })
            }
        }
    }

    /// Force renewal regardless of remaining validity (operator action).
    pub async fn renew_now(&mut self, now_unix: i64) -> Result<EnsureOutcome> {
        self.config.validate()?;
        self.store.ensure_state_dir()?;
        let (info, warnings) = self.obtain_install_reload(now_unix).await?;
        Ok(EnsureOutcome::Renewed {
            days_remaining: info.days_remaining(now_unix),
            warnings,
        })
    }

    fn inspect_existing(&self, now_unix: i64) -> Existing {
        let Some((cert_pem, key_pem)) = (match self.store.load_current() {
            Ok(pair) => pair,
            Err(e) => return Existing::MissingOrUnusable(e.to_string()),
        }) else {
            return Existing::MissingOrUnusable("no certificate installed".into());
        };
        let info = match cert::parse_leaf(&cert_pem) {
            Ok(info) => info,
            Err(e) => return Existing::MissingOrUnusable(e.to_string()),
        };
        if !info.covers_wildcard(&self.config.domain) {
            return Existing::MissingOrUnusable(format!(
                "installed SANs {:?} do not cover {} + *.{}",
                info.dns_names, self.config.domain, self.config.domain
            ));
        }
        if let Err(e) = cert::validate_pair(&cert_pem, &key_pem) {
            return Existing::MissingOrUnusable(e.to_string());
        }
        if now_unix >= info.not_after || now_unix < info.not_before {
            return Existing::MissingOrUnusable(
                "installed certificate expired/not yet valid".into(),
            );
        }
        Existing::Usable(info)
    }

    async fn obtain_install_reload(&mut self, now_unix: i64) -> Result<(CertInfo, Vec<String>)> {
        let mut last_error: Option<AcmeError> = None;
        for attempt in 0..self.config.max_attempts {
            if attempt > 0 {
                tokio::time::sleep(self.backoff.delay_random(attempt - 1)).await;
            }
            match self.obtain_once(now_unix).await {
                Ok(result) => return Ok(result),
                Err(error) => {
                    // Authentication / guard / config errors will not heal
                    // by retrying; fail fast so the operator fixes scope.
                    if matches!(
                        error,
                        AcmeError::ProviderAuth { .. }
                            | AcmeError::DnsGuard { .. }
                            | AcmeError::InvalidConfig(_)
                            | AcmeError::Secret(_)
                            | AcmeError::SecretFilePermissions { .. }
                            // Cert is installed; re-issuing would burn CA
                            // rate limits. The reload-pending marker makes
                            // the next run retry only the hook.
                            | AcmeError::Reload(_)
                    ) {
                        return Err(error);
                    }
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| AcmeError::Acme("no attempt was made".into())))
    }

    async fn obtain_once(&mut self, now_unix: i64) -> Result<(CertInfo, Vec<String>)> {
        let issued = self.driver.obtain(&self.config, &self.dns).await?;
        // Validate before install; never install/reload bad material.
        // Use a fresh clock, not the run-start `now_unix`: issuance
        // takes seconds and a CA that does not backdate notBefore
        // (Pebble; Let's Encrypt backdates ~1h) would otherwise look
        // "not yet valid" against the stale start time. Found by the
        // Pebble lab (scripts/pebble-lab.sh).
        let validate_now = now_unix.max(cert::now_unix());
        let info = cert::validate_issued(
            &issued.cert_chain_pem,
            &issued.key_pem,
            &self.config.domain,
            validate_now,
        )?;
        self.store
            .install(&issued.cert_chain_pem, &issued.key_pem)?;
        self.run_hook().await?;
        Ok((info, issued.warnings))
    }

    async fn run_hook(&self) -> Result<()> {
        let paths = self.store.current_paths();
        self.hook.reload(&paths).await?;
        self.store.clear_reload_pending()
    }
}

enum Existing {
    Usable(CertInfo),
    MissingOrUnusable(String),
}
