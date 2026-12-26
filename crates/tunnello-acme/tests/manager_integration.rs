//! Mock ACME + mock DNS integration tests for the renewal state machine.
//! No real CA, domain, or DNS credential is involved.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tunnello_acme::dns::{DnsProvider, PresentedRecord};
use tunnello_acme::doctor::{doctor_check, CheckStatus, DoctorInputs};
use tunnello_acme::driver::{AcmeDriver, IssuedCertificate};
use tunnello_acme::error::{AcmeError, Result};
use tunnello_acme::hook::ReloadHook;
use tunnello_acme::manager::{CertManager, EnsureOutcome};
use tunnello_acme::secret::SecretSource;
use tunnello_acme::store::{mode_of, CertPaths, CertStore};
use tunnello_acme::{AcmeConfig, BackoffPolicy, ChallengeGuard, Directory};

const DAY: i64 = 86_400;
const NOW: i64 = 1_800_000_000;

fn make_cert(names: &[&str], not_before: i64, not_after: i64) -> (String, String) {
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let mut params =
        rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap();
    params.not_before = rcgen::date_time_ymd(1970, 1, 1) + time::Duration::seconds(not_before);
    params.not_after = rcgen::date_time_ymd(1970, 1, 1) + time::Duration::seconds(not_after);
    let cert = params.self_signed(&key_pair).unwrap();
    (cert.pem(), key_pair.serialize_pem())
}

fn temp_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tunnello-acme-it-{tag}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[derive(Default)]
struct MockDnsState {
    records: HashMap<String, Vec<String>>,
    presented: usize,
    cleaned: usize,
}

#[derive(Clone, Default)]
struct MockDns {
    state: Arc<Mutex<MockDnsState>>,
    fail_auth: bool,
}

impl DnsProvider for MockDns {
    fn provider_name(&self) -> &'static str {
        "mock"
    }

    async fn present(&self, name: &str, value: &str) -> Result<PresentedRecord> {
        if self.fail_auth {
            return Err(AcmeError::ProviderAuth {
                provider: "mock",
                status: 403,
            });
        }
        if name != "_acme-challenge.example.com" {
            return Err(AcmeError::DnsGuard {
                name: name.into(),
                allowed: "_acme-challenge.example.com".into(),
            });
        }
        let mut state = self.state.lock().unwrap();
        state.presented += 1;
        state
            .records
            .entry(name.into())
            .or_default()
            .push(value.into());
        Ok(PresentedRecord {
            name: name.into(),
            value: value.into(),
            provider_id: format!("id-{}", state.presented),
        })
    }

    async fn cleanup(&self, record: &PresentedRecord) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        state.cleaned += 1;
        if let Some(values) = state.records.get_mut(&record.name) {
            values.retain(|v| v != &record.value);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DriverMode {
    Issue,
    AlwaysFail,
    AuthFail,
    IssueExpired,
    IssueWrongSan,
}

struct MockDriver {
    mode: DriverMode,
    fail_first: usize,
    calls: Arc<Mutex<usize>>,
    cert_days: i64,
}

impl MockDriver {
    fn new(mode: DriverMode) -> Self {
        Self {
            mode,
            fail_first: 0,
            calls: Arc::new(Mutex::new(0)),
            cert_days: 90,
        }
    }
}

impl AcmeDriver for MockDriver {
    async fn obtain<D: DnsProvider>(
        &mut self,
        config: &AcmeConfig,
        dns: &D,
    ) -> Result<IssuedCertificate> {
        *self.calls.lock().unwrap() += 1;
        if self.fail_first > 0 {
            self.fail_first -= 1;
            return Err(AcmeError::Acme("transient CA error".into()));
        }
        match self.mode {
            DriverMode::AlwaysFail => Err(AcmeError::Acme("CA unavailable".into())),
            DriverMode::AuthFail => Err(AcmeError::ProviderAuth {
                provider: "mock",
                status: 403,
            }),
            DriverMode::Issue | DriverMode::IssueExpired | DriverMode::IssueWrongSan => {
                // Simulate the two DNS-01 authorizations (apex + wildcard)
                // sharing one challenge name, then cleanup.
                let r1 = dns.present(&config.challenge_name, "value-apex").await?;
                let r2 = dns
                    .present(&config.challenge_name, "value-wildcard")
                    .await?;
                let (cert, key) = match self.mode {
                    DriverMode::IssueExpired => make_cert(
                        &["example.com", "*.example.com"],
                        NOW - 100 * DAY,
                        NOW - DAY,
                    ),
                    DriverMode::IssueWrongSan => {
                        make_cert(&["example.com"], NOW - DAY, NOW + 90 * DAY)
                    }
                    _ => make_cert(
                        &["example.com", "*.example.com"],
                        NOW - DAY,
                        NOW + self.cert_days * DAY,
                    ),
                };
                dns.cleanup(&r1).await?;
                dns.cleanup(&r2).await?;
                Ok(IssuedCertificate {
                    cert_chain_pem: cert,
                    key_pem: key,
                    warnings: vec![],
                })
            }
        }
    }
}

#[derive(Clone, Default)]
struct RecordingHook {
    calls: Arc<Mutex<usize>>,
    fail_first: Arc<Mutex<usize>>,
}

impl ReloadHook for RecordingHook {
    async fn reload(&self, _paths: &CertPaths) -> Result<()> {
        *self.calls.lock().unwrap() += 1;
        let mut fail_first = self.fail_first.lock().unwrap();
        if *fail_first > 0 {
            *fail_first -= 1;
            return Err(AcmeError::Reload("broker refused reload".into()));
        }
        Ok(())
    }
}

fn manager(
    dir: PathBuf,
    dns: MockDns,
    driver: MockDriver,
    hook: RecordingHook,
) -> CertManager<MockDns, MockDriver, RecordingHook> {
    let mut config = AcmeConfig::new("example.com", dir.clone()).unwrap();
    config.propagation_delay = Duration::ZERO;
    let mut manager = CertManager::new(config, CertStore::new(dir), dns, driver, hook);
    manager.backoff = BackoffPolicy {
        base: Duration::from_millis(1),
        cap: Duration::from_millis(4),
    };
    manager
}

fn install_existing(dir: &Path, not_after: i64) {
    let (cert, key) = make_cert(&["example.com", "*.example.com"], NOW - 80 * DAY, not_after);
    let store = CertStore::new(dir.to_path_buf());
    store.install(&cert, &key).unwrap();
    store.clear_reload_pending().unwrap();
}

#[tokio::test]
async fn ensure_without_cert_orders_challenges_installs_and_reloads() {
    let dir = temp_dir("issue");
    let dns = MockDns::default();
    let dns_state = dns.state.clone();
    let hook = RecordingHook::default();
    let hook_calls = hook.calls.clone();
    let mut mgr = manager(dir.clone(), dns, MockDriver::new(DriverMode::Issue), hook);

    let outcome = mgr.ensure(NOW).await.unwrap();
    assert!(matches!(outcome, EnsureOutcome::Renewed { .. }));
    assert_eq!(*hook_calls.lock().unwrap(), 1);
    {
        let state = dns_state.lock().unwrap();
        assert_eq!(state.presented, 2, "apex + wildcard TXT values");
        assert_eq!(state.cleaned, 2, "TXT records cleaned up");
        assert!(state.records["_acme-challenge.example.com"].is_empty());
    }
    let paths = mgr.current_paths();
    assert_eq!(mode_of(&paths.key).unwrap(), 0o600);
    assert_eq!(mode_of(&paths.cert).unwrap(), 0o600);
    assert!(!mgr.store.reload_pending());
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn ensure_with_fresh_cert_does_nothing() {
    let dir = temp_dir("fresh");
    install_existing(&dir, NOW + 80 * DAY);
    let driver = MockDriver::new(DriverMode::AlwaysFail);
    let calls = driver.calls.clone();
    let hook = RecordingHook::default();
    let hook_calls = hook.calls.clone();
    let mut mgr = manager(dir.clone(), MockDns::default(), driver, hook);

    let outcome = mgr.ensure(NOW).await.unwrap();
    assert!(matches!(
        outcome,
        EnsureOutcome::AlreadyValid {
            reload_retried: false,
            ..
        }
    ));
    assert_eq!(*calls.lock().unwrap(), 0);
    assert_eq!(*hook_calls.lock().unwrap(), 0);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn ensure_due_for_renewal_renews() {
    let dir = temp_dir("due");
    install_existing(&dir, NOW + 10 * DAY);
    let mut mgr = manager(
        dir.clone(),
        MockDns::default(),
        MockDriver::new(DriverMode::Issue),
        RecordingHook::default(),
    );
    let outcome = mgr.ensure(NOW).await.unwrap();
    match outcome {
        EnsureOutcome::Renewed { days_remaining, .. } => assert!(days_remaining > 80),
        other => panic!("expected Renewed, got {other:?}"),
    }
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn expired_cert_and_failed_issuance_is_fail_closed() {
    let dir = temp_dir("expired-fail");
    install_existing(&dir, NOW - DAY);
    let hook = RecordingHook::default();
    let hook_calls = hook.calls.clone();
    let mut mgr = manager(
        dir.clone(),
        MockDns::default(),
        MockDriver::new(DriverMode::AlwaysFail),
        hook,
    );
    mgr.config.max_attempts = 2;
    assert!(mgr.ensure(NOW).await.is_err());
    assert_eq!(
        *hook_calls.lock().unwrap(),
        0,
        "hook must never run with expired material"
    );
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn no_cert_and_failed_issuance_is_error() {
    let dir = temp_dir("nocert-fail");
    let mut mgr = manager(
        dir.clone(),
        MockDns::default(),
        MockDriver::new(DriverMode::AlwaysFail),
        RecordingHook::default(),
    );
    mgr.config.max_attempts = 1;
    assert!(mgr.ensure(NOW).await.is_err());
    assert!(mgr.store.load_current().unwrap().is_none());
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn renewal_failure_keeps_still_valid_cert_serving() {
    let dir = temp_dir("still-valid");
    install_existing(&dir, NOW + 10 * DAY);
    let hook = RecordingHook::default();
    let hook_calls = hook.calls.clone();
    let mut mgr = manager(
        dir.clone(),
        MockDns::default(),
        MockDriver::new(DriverMode::AlwaysFail),
        hook,
    );
    mgr.config.max_attempts = 2;
    let outcome = mgr.ensure(NOW).await.unwrap();
    match outcome {
        EnsureOutcome::RenewalFailedButValid {
            days_remaining,
            retry_after,
            ..
        } => {
            assert_eq!(days_remaining, 10);
            assert!(retry_after > Duration::ZERO);
        }
        other => panic!("expected RenewalFailedButValid, got {other:?}"),
    }
    assert_eq!(*hook_calls.lock().unwrap(), 0);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn wrong_dns_token_fails_fast_without_retries() {
    let dir = temp_dir("auth-fail");
    let driver = MockDriver::new(DriverMode::AuthFail);
    let calls = driver.calls.clone();
    let mut mgr = manager(
        dir.clone(),
        MockDns::default(),
        driver,
        RecordingHook::default(),
    );
    mgr.config.max_attempts = 5;
    let err = mgr.ensure(NOW).await.unwrap_err();
    assert!(matches!(err, AcmeError::ProviderAuth { .. }));
    assert_eq!(*calls.lock().unwrap(), 1, "auth errors must not retry");
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn transient_failures_retry_with_backoff_then_succeed() {
    let dir = temp_dir("retry");
    let mut driver = MockDriver::new(DriverMode::Issue);
    driver.fail_first = 2;
    let calls = driver.calls.clone();
    let mut mgr = manager(
        dir.clone(),
        MockDns::default(),
        driver,
        RecordingHook::default(),
    );
    mgr.config.max_attempts = 3;
    let outcome = mgr.ensure(NOW).await.unwrap();
    assert!(matches!(outcome, EnsureOutcome::Renewed { .. }));
    assert_eq!(*calls.lock().unwrap(), 3);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn issued_expired_or_wrong_san_cert_is_never_installed() {
    for mode in [DriverMode::IssueExpired, DriverMode::IssueWrongSan] {
        let dir = temp_dir("bad-issued");
        let hook = RecordingHook::default();
        let hook_calls = hook.calls.clone();
        let mut mgr = manager(dir.clone(), MockDns::default(), MockDriver::new(mode), hook);
        mgr.config.max_attempts = 1;
        assert!(mgr.ensure(NOW).await.is_err());
        assert!(mgr.store.load_current().unwrap().is_none());
        assert_eq!(*hook_calls.lock().unwrap(), 0);
        std::fs::remove_dir_all(dir).ok();
    }
}

#[tokio::test]
async fn hook_failure_retries_hook_only_on_next_ensure() {
    let dir = temp_dir("hook-retry");
    let driver = MockDriver::new(DriverMode::Issue);
    let driver_calls = driver.calls.clone();
    let hook = RecordingHook::default();
    *hook.fail_first.lock().unwrap() = 1;
    let hook_calls = hook.calls.clone();
    let mut mgr = manager(dir.clone(), MockDns::default(), driver, hook);

    // First run: cert installed, hook fails -> error, marker stays.
    assert!(matches!(mgr.ensure(NOW).await, Err(AcmeError::Reload(_))));
    assert!(mgr.store.reload_pending());
    assert!(mgr.store.load_current().unwrap().is_some());

    // Second run: cert is fresh, so only the hook is retried (no re-issue).
    let outcome = mgr.ensure(NOW).await.unwrap();
    assert!(matches!(
        outcome,
        EnsureOutcome::AlreadyValid {
            reload_retried: true,
            ..
        }
    ));
    assert_eq!(*driver_calls.lock().unwrap(), 1);
    assert_eq!(*hook_calls.lock().unwrap(), 2);
    assert!(!mgr.store.reload_pending());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn expiry_warning_levels() {
    let dir = temp_dir("warn");
    install_existing(&dir, NOW + 80 * DAY);
    let mgr = manager(
        dir.clone(),
        MockDns::default(),
        MockDriver::new(DriverMode::Issue),
        RecordingHook::default(),
    );
    assert!(mgr.expiry_warning(NOW).is_none());

    let dir2 = temp_dir("warn2");
    install_existing(&dir2, NOW + 20 * DAY);
    let mgr2 = manager(
        dir2.clone(),
        MockDns::default(),
        MockDriver::new(DriverMode::Issue),
        RecordingHook::default(),
    );
    assert!(mgr2.expiry_warning(NOW).unwrap().contains("expires in 20"));

    let dir3 = temp_dir("warn3");
    install_existing(&dir3, NOW - 2 * DAY);
    let mgr3 = manager(
        dir3.clone(),
        MockDns::default(),
        MockDriver::new(DriverMode::Issue),
        RecordingHook::default(),
    );
    assert!(mgr3.expiry_warning(NOW).unwrap().contains("EXPIRED"));
    std::fs::remove_dir_all(dir).ok();
    std::fs::remove_dir_all(dir2).ok();
    std::fs::remove_dir_all(dir3).ok();
}

#[test]
fn secret_file_permissions_enforced() {
    let dir = temp_dir("secret-file");
    let path = dir.join("token");
    std::fs::write(&path, "token-value\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(SecretSource::File(path.clone()).load().is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let secret = SecretSource::File(path).load().unwrap();
    assert_eq!(format!("{secret:?}"), "SecretString(<redacted>)");
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn production_directory_refuses_example_domain() {
    let dir = temp_dir("prod-example");
    let mut config = AcmeConfig::new("example.com", dir.clone()).unwrap();
    config.directory = Directory::Production;
    assert!(config.validate().is_err());
    config.directory = Directory::Staging;
    assert!(config.validate().is_ok());
    std::fs::remove_dir_all(dir).ok();
}

fn doctor_for(dir: &Path, config: &AcmeConfig) -> tunnello_acme::DoctorReport {
    let guard = ChallengeGuard::new("example.com", "_acme-challenge.example.com").unwrap();
    doctor_check(
        config,
        &CertStore::new(dir.to_path_buf()),
        &DoctorInputs {
            secret_sources: &[],
            guard: Some(&guard),
            provider_name: Some("mock"),
        },
        NOW,
    )
}

#[test]
fn doctor_healthy_with_valid_cert_and_warns_on_staging_and_no_delegation() {
    let dir = temp_dir("doctor-ok");
    install_existing(&dir, NOW + 80 * DAY);
    let config = AcmeConfig::new("example.com", dir.clone()).unwrap();
    let report = doctor_for(&dir, &config);
    assert!(report.healthy(), "{}", report.render());
    // Staging + non-delegated are warnings, not failures.
    assert!(report
        .checks
        .iter()
        .any(|c| c.name == "acme-directory" && c.status == CheckStatus::Warn));
    assert!(report
        .checks
        .iter()
        .any(|c| c.name == "dns-delegation" && c.status == CheckStatus::Warn));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn doctor_fails_on_expired_cert_and_loose_key_permissions() {
    let dir = temp_dir("doctor-expired");
    install_existing(&dir, NOW - DAY);
    let config = AcmeConfig::new("example.com", dir.clone()).unwrap();
    let report = doctor_for(&dir, &config);
    assert!(!report.healthy());
    assert!(report
        .checks
        .iter()
        .any(|c| c.name == "cert-expiry" && c.status == CheckStatus::Fail));

    let dir2 = temp_dir("doctor-perms");
    install_existing(&dir2, NOW + 80 * DAY);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key = CertStore::new(dir2.clone()).current_paths().key;
        // Resolve through the symlink to chmod the real file.
        let real = std::fs::canonicalize(&key).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let config2 = AcmeConfig::new("example.com", dir2.clone()).unwrap();
    let report2 = doctor_for(&dir2, &config2);
    assert!(!report2.healthy(), "{}", report2.render());
    std::fs::remove_dir_all(dir).ok();
    std::fs::remove_dir_all(dir2).ok();
}

#[test]
fn doctor_fails_without_certificate_or_secret() {
    let dir = temp_dir("doctor-empty");
    let config = AcmeConfig::new("example.com", dir.clone()).unwrap();
    let guard = ChallengeGuard::new("example.com", "_acme-challenge.example.com").unwrap();
    let report = doctor_check(
        &config,
        &CertStore::new(dir.to_path_buf()),
        &DoctorInputs {
            secret_sources: &[(
                "cloudflare token",
                SecretSource::Env("TUNNELLO_ACME_TEST_DEFINITELY_UNSET".into()),
            )],
            guard: Some(&guard),
            provider_name: Some("cloudflare"),
        },
        NOW,
    );
    assert!(!report.healthy());
    assert!(report
        .checks
        .iter()
        .any(|c| c.name == "certificate" && c.status == CheckStatus::Fail));
    assert!(report
        .checks
        .iter()
        .any(|c| c.name == "dns-secret" && c.status == CheckStatus::Fail));
    std::fs::remove_dir_all(dir).ok();
}
