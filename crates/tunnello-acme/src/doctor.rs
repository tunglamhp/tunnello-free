//! `doctor` checks: read-only, fail-closed, no secret values in output.
//! An expired/mismatched/wrong-SAN certificate or a loose-permission secret
//! file is a `Fail`, never a warning that can be mistaken for healthy.

use crate::cert::{self, ExpiryStatus};
use crate::config::{AcmeConfig, Directory};
use crate::dns::ChallengeGuard;
use crate::secret::{check_secret_source, SecretSource};
use crate::store::{mode_of, CertStore};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct DoctorReport {
    pub checks: Vec<Check>,
}

impl DoctorReport {
    pub fn healthy(&self) -> bool {
        self.checks.iter().all(|c| c.status != CheckStatus::Fail)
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
}

fn check(name: &'static str, status: CheckStatus, detail: impl Into<String>) -> Check {
    Check {
        name,
        status,
        detail: detail.into(),
    }
}

/// Inputs doctor needs beyond config/store: where secrets come from (values
/// are never read into the report) and the DNS guard that will be used.
pub struct DoctorInputs<'a> {
    pub secret_sources: &'a [(&'static str, SecretSource)],
    pub guard: Option<&'a ChallengeGuard>,
    pub provider_name: Option<&'static str>,
}

pub fn doctor_check(
    config: &AcmeConfig,
    store: &CertStore,
    inputs: &DoctorInputs<'_>,
    now_unix: i64,
) -> DoctorReport {
    let mut checks = Vec::new();

    // Config validity.
    match config.validate() {
        Ok(()) => checks.push(check(
            "config",
            CheckStatus::Pass,
            format!(
                "domain {} + *.{}; challenge name {}",
                config.domain, config.domain, config.challenge_name
            ),
        )),
        Err(e) => checks.push(check("config", CheckStatus::Fail, e.to_string())),
    }

    // Directory: staging is safe but browsers reject its certificates.
    match &config.directory {
        Directory::Production => checks.push(check(
            "acme-directory",
            CheckStatus::Pass,
            "production directory (explicitly selected)",
        )),
        Directory::Staging => checks.push(check(
            "acme-directory",
            CheckStatus::Warn,
            "staging directory: certificates will NOT be trusted by browsers; select production explicitly for real service",
        )),
        Directory::Custom(url) => checks.push(check(
            "acme-directory",
            CheckStatus::Warn,
            format!("custom directory {url} (e.g. Pebble); certificates may not be publicly trusted"),
        )),
    }

    // B3 delegation posture.
    if config.is_delegated() {
        checks.push(check(
            "dns-delegation",
            CheckStatus::Pass,
            format!(
                "challenge delegated to {} (token should be scoped to that zone only)",
                config.challenge_name
            ),
        ));
    } else {
        checks.push(check(
            "dns-delegation",
            CheckStatus::Warn,
            "challenge name is in the main zone: the DNS token can edit that whole zone; \
             B3 recommends CNAME delegation to a dedicated challenge zone (docs/acme.md)",
        ));
    }

    // DNS guard consistency.
    if let (Some(guard), Some(provider)) = (inputs.guard, inputs.provider_name) {
        if guard.challenge_name == config.challenge_name {
            checks.push(check(
                "dns-guard",
                CheckStatus::Pass,
                format!(
                    "{provider} may only write TXT at {} in zone {}",
                    guard.challenge_name, guard.zone_name
                ),
            ));
        } else {
            checks.push(check(
                "dns-guard",
                CheckStatus::Fail,
                format!(
                    "provider guard allows {} but config challenge name is {}",
                    guard.challenge_name, config.challenge_name
                ),
            ));
        }
    }

    // Secret sources: presence + file permissions only.
    for (label, source) in inputs.secret_sources {
        match check_secret_source(source) {
            Ok(detail) => checks.push(check(
                "dns-secret",
                CheckStatus::Pass,
                format!("{label}: {detail} (value not shown)"),
            )),
            Err(e) => checks.push(check(
                "dns-secret",
                CheckStatus::Fail,
                format!("{label} ({}): {e}", source.describe()),
            )),
        }
    }

    // State directory permissions.
    let state_dir = store.state_dir();
    if state_dir.exists() {
        match mode_of(state_dir) {
            Ok(mode) if mode & 0o077 == 0 => checks.push(check(
                "state-dir",
                CheckStatus::Pass,
                format!("{} mode {mode:04o}", state_dir.display()),
            )),
            Ok(mode) => checks.push(check(
                "state-dir",
                CheckStatus::Fail,
                format!(
                    "{} mode {mode:04o}; must be 0700 (holds account key + cert key)",
                    state_dir.display()
                ),
            )),
            Err(e) => checks.push(check("state-dir", CheckStatus::Fail, e.to_string())),
        }
    } else {
        checks.push(check(
            "state-dir",
            CheckStatus::Warn,
            format!(
                "{} does not exist yet (first run will create it 0700)",
                state_dir.display()
            ),
        ));
    }

    // Account credentials permissions, if present.
    let account_path = store.account_path();
    if account_path.exists() {
        match mode_of(&account_path) {
            Ok(mode) if mode & 0o077 == 0 => checks.push(check(
                "acme-account",
                CheckStatus::Pass,
                format!("credentials present, mode {mode:04o}"),
            )),
            Ok(mode) => checks.push(check(
                "acme-account",
                CheckStatus::Fail,
                format!("credentials mode {mode:04o}; must be 0600"),
            )),
            Err(e) => checks.push(check("acme-account", CheckStatus::Fail, e.to_string())),
        }
    }

    // Certificate presence / SANs / pair / expiry / key permissions.
    let paths = store.current_paths();
    match store.load_current() {
        Ok(Some((cert_pem, key_pem))) => {
            match mode_of(&paths.key) {
                Ok(mode) if mode & 0o077 == 0 => checks.push(check(
                    "key-permissions",
                    CheckStatus::Pass,
                    format!("{} mode {mode:04o}", paths.key.display()),
                )),
                Ok(mode) => checks.push(check(
                    "key-permissions",
                    CheckStatus::Fail,
                    format!("{} mode {mode:04o}; must be 0600", paths.key.display()),
                )),
                Err(e) => checks.push(check("key-permissions", CheckStatus::Fail, e.to_string())),
            }
            match cert::parse_leaf(&cert_pem) {
                Ok(info) => {
                    if info.covers_wildcard(&config.domain) {
                        checks.push(check(
                            "cert-sans",
                            CheckStatus::Pass,
                            format!("SANs {:?}", info.dns_names),
                        ));
                    } else {
                        checks.push(check(
                            "cert-sans",
                            CheckStatus::Fail,
                            format!(
                                "SANs {:?} do not cover {} + *.{}",
                                info.dns_names, config.domain, config.domain
                            ),
                        ));
                    }
                    match info.status_at(now_unix, config.warn_before_days) {
                        ExpiryStatus::Valid { days_remaining } => checks.push(check(
                            "cert-expiry",
                            CheckStatus::Pass,
                            format!("{days_remaining} day(s) remaining"),
                        )),
                        ExpiryStatus::ExpiringSoon { days_remaining } => checks.push(check(
                            "cert-expiry",
                            CheckStatus::Warn,
                            format!(
                                "expires in {days_remaining} day(s); renewal due at {} day(s)",
                                config.renew_before_days
                            ),
                        )),
                        ExpiryStatus::Expired { days_overdue } => checks.push(check(
                            "cert-expiry",
                            CheckStatus::Fail,
                            format!("EXPIRED {days_overdue} day(s) ago; broker must not serve this as healthy"),
                        )),
                        ExpiryStatus::NotYetValid { starts_in_days } => checks.push(check(
                            "cert-expiry",
                            CheckStatus::Fail,
                            format!("not valid for another {starts_in_days} day(s) (check clock)"),
                        )),
                    }
                }
                Err(e) => checks.push(check("cert-parse", CheckStatus::Fail, e.to_string())),
            }
            match cert::validate_pair(&cert_pem, &key_pem) {
                Ok(()) => checks.push(check(
                    "cert-key-pair",
                    CheckStatus::Pass,
                    "rustls accepts the cert/key pair",
                )),
                Err(e) => checks.push(check("cert-key-pair", CheckStatus::Fail, e.to_string())),
            }
        }
        Ok(None) => checks.push(check(
            "certificate",
            CheckStatus::Fail,
            "no certificate installed yet; run `tunnello-acme ensure`",
        )),
        Err(e) => checks.push(check("certificate", CheckStatus::Fail, e.to_string())),
    }

    if store.reload_pending() {
        checks.push(check(
            "reload-pending",
            CheckStatus::Warn,
            "a reload hook is still owed; next `ensure` will retry it",
        ));
    }

    DoctorReport { checks }
}
