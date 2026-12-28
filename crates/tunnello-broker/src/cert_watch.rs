//! Certificate hot reload + expiry watch (lab.13 lane A).
//!
//! Every TLS listener (tunnel WebSocket, public HTTPS SNI default +
//! per-custom-domain, admin dashboard) serves from a [`CertSlot`]: an
//! in-memory `Arc<CertifiedKey>` behind a lock, plus the validity
//! window parsed from the leaf. A background watcher polls the
//! operator-supplied PEM files (hash of cert+key bytes; a candidate
//! must be stable across two polls before it is attempted, so the
//! export hook replacing cert and key in two renames is never read
//! as a mismatched pair) and validates the candidate *before*
//! swapping:
//!
//! - PEM parses, chain is non-empty, every certificate parses as X.509;
//! - the private key matches the leaf (rustls `CertifiedKey::from_der`);
//! - the leaf is inside its validity window right now (an expired or
//!   not-yet-valid candidate is never installed);
//! - the leaf SANs cover every expected name for the slot (base +
//!   wildcard for the HTTPS default, the domain for a custom slot;
//!   slots without a known name skip this check).
//!
//! Any failure keeps the previous certificate serving, records the
//! error for doctor/dashboard, bumps the reload-failed metric and logs
//! a warning with the fixed slot label only (no hostname, path or key
//! material). Load errors are fixed categories plus the I/O error
//! kind, never the operator's file paths or file contents, so the
//! same string is safe in the log, `cert_status()` and the dashboard
//! (lab.14 lane B). The listener never goes down and established
//! connections are untouched — only new handshakes see the swapped
//! certificate.
//!
//! A custom-domain slot deliberately requires the exact domain in
//! the SANs: a parent wildcard (`*.example.com` for
//! `shop.example.com`) is rejected even though TLS clients would
//! accept it. The exact-name check is the only mechanism proving the
//! installed key is scoped to that one tenant — accepting a wildcard
//! would let a shared parent key (broader than any single tenant,
//! and for a parent zone whose ownership the broker never verified:
//! domain verification proves the exact domain only) be installed
//! into one tenant's slot, and a compromise of that slot would then
//! endanger every sibling. SNI selection itself is exact-match, so
//! the wildcard would not be *presented* cross-tenant today, but
//! scoping is not traded for that convenience without evidence of
//! operator need (lab.14 lane B decision; per-slot independence and
//! cross-tenant rejection are proven in `tests/cert_reload.rs`).
//!
//! Startup is deliberately more forgiving than reload, matching the
//! pre-lab.13 behaviour operators may rely on: an expired or
//! SAN-incomplete pair still starts (clients reject it, doctor/health
//! say so loudly), while a pair that does not parse or whose key does
//! not match refuses startup. Renewal candidates get the strict rules,
//! so a bad renewal can never replace a working certificate.
//!
//! Expiry warning tiers are 45 / 14 / 3 days (doctor Warn / Fail /
//! Fail-critical, Prometheus alerts, log line once per tier crossing).
//! The watcher also logs each tier crossing for the serving
//! certificate, so a broker nobody scrapes still says something.

use std::fs;
use std::sync::{Arc, RwLock};

use sha2::{Digest, Sha256};
use tunnello_obs::CertWindow;

use crate::{now_unix_secs, BrokerError, TlsConfig};

/// Days-remaining tiers for expiry warnings, shared by the log
/// watcher, doctor thresholds and Prometheus alerts.
pub const CERT_WARN_DAYS: i64 = 45;
pub const CERT_FAIL_DAYS: i64 = 14;
pub const CERT_CRITICAL_DAYS: i64 = 3;

const DAY_SECONDS: i64 = 86_400;

/// Which warning tier a serving certificate is in at `now_unix`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ExpiryTier {
    Ok,
    Warn,
    Fail,
    Critical,
    Expired,
    NotYetValid,
}

pub(crate) fn expiry_tier(window: CertWindow, now_unix: i64) -> ExpiryTier {
    if now_unix < window.not_before_unix {
        return ExpiryTier::NotYetValid;
    }
    let remaining = window.not_after_unix - now_unix;
    if remaining <= 0 {
        ExpiryTier::Expired
    } else if remaining < CERT_CRITICAL_DAYS * DAY_SECONDS {
        ExpiryTier::Critical
    } else if remaining < CERT_FAIL_DAYS * DAY_SECONDS {
        ExpiryTier::Fail
    } else if remaining < CERT_WARN_DAYS * DAY_SECONDS {
        ExpiryTier::Warn
    } else {
        ExpiryTier::Ok
    }
}

/// Operator-facing snapshot of one serving certificate. Label is a
/// fixed slot name (`ws`, `https-default`, `https-custom`, `admin`) —
/// never a hostname — so this is safe for dashboard/metrics surfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertStatusInfo {
    pub label: &'static str,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub reloads_ok: u64,
    pub reloads_failed: u64,
    /// Why the last reload candidate was rejected, if it was. Cleared
    /// by the next successful reload.
    pub last_reload_error: Option<String>,
}

struct SlotState {
    key: Arc<rustls::sign::CertifiedKey>,
    window: CertWindow,
    /// SHA-256 of the cert+key file bytes currently serving.
    source_hash: [u8; 32],
    /// Last rejected candidate: its hash and error, so the same bad
    /// files are not re-logged/re-counted every poll. A not-yet-valid
    /// candidate is retried silently (it may become valid untouched).
    last_rejected: Option<([u8; 32], String, bool)>,
    /// Candidate hash seen on the previous poll, awaiting a second
    /// identical sighting before the reload attempt (stable pair).
    pending: Option<[u8; 32]>,
    reloads_ok: u64,
    reloads_failed: u64,
    last_error: Option<String>,
    /// Tier last logged for the serving certificate (per fingerprint
    /// implicitly: a swap resets it, so the new cert is assessed).
    logged_tier: ExpiryTier,
}

/// One reloadable serving certificate.
pub(crate) struct CertSlot {
    label: &'static str,
    tls: TlsConfig,
    expected_names: Vec<String>,
    state: RwLock<SlotState>,
}

impl std::fmt::Debug for CertSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertSlot")
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

struct LoadedPair {
    key: Arc<rustls::sign::CertifiedKey>,
    window: CertWindow,
    dns_names: Vec<String>,
    source_hash: [u8; 32],
}

fn hash_pair(cert_pem: &[u8], key_pem: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update((cert_pem.len() as u64).to_le_bytes());
    hasher.update(cert_pem);
    hasher.update(key_pem);
    hasher.finalize().into()
}

/// Read + parse + key-match a cert/key pair from disk. Validity and
/// SAN rules are the caller's (startup forgiving, reload strict).
///
/// Error strings are fixed categories prefixed with the slot label:
/// they must never contain the operator's file paths, hostnames or
/// any file content, because the same string reaches the broker log,
/// `cert_status()` and the dashboard (lab.14 lane B). The I/O error
/// kind (`NotFound`, `PermissionDenied`, …) is kept so the operator
/// can still tell a missing file from an unreadable one.
fn load_pair(label: &str, tls: &TlsConfig) -> Result<LoadedPair, BrokerError> {
    use rustls::pki_types::pem::PemObject as _;
    let cert_pem = fs::read(&tls.cert_pem).map_err(|e| {
        BrokerError::Tls(format!("{label}: cannot read cert file ({:?})", e.kind()))
    })?;
    let key_pem = fs::read(&tls.key_pem)
        .map_err(|e| BrokerError::Tls(format!("{label}: cannot read key file ({:?})", e.kind())))?;
    let source_hash = hash_pair(&cert_pem, &key_pem);
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<Result<_, _>>()
            .map_err(|_| BrokerError::Tls(format!("{label}: cannot parse cert PEM")))?;
    if certs.is_empty() {
        return Err(BrokerError::Tls(format!(
            "{label}: no certificates in cert PEM"
        )));
    }
    // Every certificate in the chain must parse as X.509, not just the
    // leaf: a garbage intermediate would fail every client handshake.
    let mut window = None;
    let mut dns_names = Vec::new();
    for (idx, cert) in certs.iter().enumerate() {
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|_| {
            BrokerError::Tls(format!("{label}: cannot parse certificate #{idx} as X.509"))
        })?;
        if idx == 0 {
            window = Some(CertWindow {
                not_before_unix: parsed.validity().not_before.timestamp(),
                not_after_unix: parsed.validity().not_after.timestamp(),
            });
            if let Ok(Some(san)) = parsed.subject_alternative_name() {
                for name in &san.value.general_names {
                    if let x509_parser::extensions::GeneralName::DNSName(dns) = name {
                        dns_names.push(dns.to_ascii_lowercase());
                    }
                }
            }
        }
    }
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|_| BrokerError::Tls(format!("{label}: cannot parse key PEM")))?;
    // from_der verifies the key matches the end-entity certificate.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certified = rustls::sign::CertifiedKey::from_der(certs, key, &provider)
        .map_err(|_| BrokerError::Tls(format!("{label}: tls cert/key mismatch")))?;
    Ok(LoadedPair {
        key: Arc::new(certified),
        window: window.expect("non-empty chain sets the leaf window"),
        dns_names,
        source_hash,
    })
}

impl CertSlot {
    /// Initial load at startup. Parse/key-match failures refuse
    /// startup; validity/SAN problems only warn (see module docs).
    pub(crate) fn load(
        label: &'static str,
        tls: &TlsConfig,
        expected_names: Vec<String>,
    ) -> Result<Arc<Self>, BrokerError> {
        let loaded = load_pair(label, tls)?;
        let now = now_unix_secs();
        let tier = expiry_tier(loaded.window, now);
        if tier != ExpiryTier::Ok {
            eprintln!(
                "tunnello-broker: WARNING {label} certificate {}",
                tier_detail(loaded.window, now)
            );
        }
        let missing = missing_names(&expected_names, &loaded.dns_names);
        if !missing.is_empty() {
            eprintln!(
                "tunnello-broker: WARNING {label} certificate SANs do not cover {} \
                 expected name(s); clients will reject it for those names",
                missing.len()
            );
        }
        Ok(Arc::new(Self {
            label,
            tls: tls.clone(),
            expected_names,
            state: RwLock::new(SlotState {
                key: loaded.key,
                window: loaded.window,
                source_hash: loaded.source_hash,
                last_rejected: None,
                pending: None,
                reloads_ok: 0,
                reloads_failed: 0,
                last_error: None,
                logged_tier: tier,
            }),
        }))
    }

    pub(crate) fn certified_key(&self) -> Arc<rustls::sign::CertifiedKey> {
        self.state.read().unwrap().key.clone()
    }

    pub(crate) fn window(&self) -> CertWindow {
        self.state.read().unwrap().window
    }

    pub(crate) fn status(&self) -> CertStatusInfo {
        let state = self.state.read().unwrap();
        CertStatusInfo {
            label: self.label,
            not_before_unix: state.window.not_before_unix,
            not_after_unix: state.window.not_after_unix,
            reloads_ok: state.reloads_ok,
            reloads_failed: state.reloads_failed,
            last_reload_error: state.last_error.clone(),
        }
    }

    /// One watcher tick: reload if the files changed, warn on expiry
    /// tier crossings. Returns `Some(ok)` when a reload attempt was
    /// counted (for the metrics counter), `None` when nothing changed.
    pub(crate) fn poll(&self, now_unix: i64) -> Option<bool> {
        let outcome = self.try_reload(now_unix);
        self.warn_on_tier_crossing(now_unix);
        outcome
    }

    fn try_reload(&self, now_unix: i64) -> Option<bool> {
        // Cheap change check first: hash the raw files. A read error
        // (files briefly missing mid-rotation) is a rejected
        // candidate, counted/logged once per distinct error.
        let raw = match (fs::read(&self.tls.cert_pem), fs::read(&self.tls.key_pem)) {
            (Ok(cert), Ok(key)) => Ok(hash_pair(&cert, &key)),
            // Kind only, never the path (see `load_pair`).
            (Err(e), _) => Err(format!("cannot read cert file ({:?})", e.kind())),
            (_, Err(e)) => Err(format!("cannot read key file ({:?})", e.kind())),
        };
        let candidate_hash = match raw {
            Ok(hash) => hash,
            Err(error) => return self.reject([0u8; 32], error, false),
        };
        {
            let mut state = self.state.write().unwrap();
            if candidate_hash == state.source_hash {
                // Files are back to exactly what is serving (e.g. a
                // bad rotation was rolled back): clear the error.
                state.last_rejected = None;
                state.last_error = None;
                state.pending = None;
                return None;
            }
            if let Some((hash, _, retryable)) = &state.last_rejected {
                if *hash == candidate_hash && !retryable {
                    state.pending = None;
                    return None;
                }
            }
            if state.pending != Some(candidate_hash) {
                state.pending = Some(candidate_hash);
                return None;
            }
            state.pending = None;
        }
        let loaded = match load_pair(self.label, &self.tls) {
            Ok(loaded) => loaded,
            Err(e) => return self.reject(candidate_hash, e.to_string(), false),
        };
        // Files may have changed again between the hash read and the
        // load; only install exactly the bytes we hashed, otherwise
        // wait for the next tick to see a stable pair.
        if loaded.source_hash != candidate_hash {
            return None;
        }
        if now_unix < loaded.window.not_before_unix {
            return self.reject(
                candidate_hash,
                "candidate certificate is not yet valid; keeping previous certificate".to_string(),
                true,
            );
        }
        if now_unix >= loaded.window.not_after_unix {
            return self.reject(
                candidate_hash,
                "candidate certificate is expired; keeping previous certificate".to_string(),
                false,
            );
        }
        let missing = missing_names(&self.expected_names, &loaded.dns_names);
        if !missing.is_empty() {
            return self.reject(
                candidate_hash,
                format!(
                    "candidate certificate SANs do not cover {} expected name(s); \
                     keeping previous certificate",
                    missing.len()
                ),
                false,
            );
        }
        let days = (loaded.window.not_after_unix - now_unix).div_euclid(DAY_SECONDS);
        let mut state = self.state.write().unwrap();
        // Another tick cannot race (single watcher), but a swap must
        // never install over a newer serving hash blindly.
        if state.source_hash == candidate_hash {
            return None;
        }
        state.key = loaded.key;
        state.window = loaded.window;
        state.source_hash = loaded.source_hash;
        state.last_rejected = None;
        state.last_error = None;
        state.reloads_ok += 1;
        state.logged_tier = expiry_tier(loaded.window, now_unix);
        eprintln!(
            "tunnello-broker: {} certificate hot-reloaded (valid {days} more day(s)); \
             new handshakes use it, open connections are untouched",
            self.label
        );
        Some(true)
    }

    /// Record a rejected candidate: keep serving, count + log once
    /// per distinct (hash, error).
    fn reject(&self, hash: [u8; 32], error: String, retryable: bool) -> Option<bool> {
        let mut state = self.state.write().unwrap();
        if let Some((prev_hash, prev_error, _)) = &state.last_rejected {
            if *prev_hash == hash && *prev_error == error {
                return None;
            }
        }
        state.last_rejected = Some((hash, error.clone(), retryable));
        state.last_error = Some(error.clone());
        state.reloads_failed += 1;
        eprintln!(
            "tunnello-broker: WARNING {} certificate reload rejected, \
             previous certificate still serving: {error}",
            self.label
        );
        Some(false)
    }

    fn warn_on_tier_crossing(&self, now_unix: i64) {
        let mut state = self.state.write().unwrap();
        let tier = expiry_tier(state.window, now_unix);
        if tier != state.logged_tier {
            if tier != ExpiryTier::Ok {
                eprintln!(
                    "tunnello-broker: WARNING {} certificate {}",
                    self.label,
                    tier_detail(state.window, now_unix)
                );
            }
            state.logged_tier = tier;
        }
    }
}

fn missing_names<'a>(expected: &'a [String], dns_names: &[String]) -> Vec<&'a str> {
    expected
        .iter()
        .filter(|name| !dns_names.iter().any(|dns| dns == *name))
        .map(|name| name.as_str())
        .collect()
}

fn tier_detail(window: CertWindow, now_unix: i64) -> String {
    let days = (window.not_after_unix - now_unix).div_euclid(DAY_SECONDS);
    match expiry_tier(window, now_unix) {
        ExpiryTier::Ok => format!("valid for {days} more day(s)"),
        ExpiryTier::Warn => {
            format!("expires in {days} day(s) (under {CERT_WARN_DAYS}); schedule renewal")
        }
        ExpiryTier::Fail => {
            format!("expires in {days} day(s) (under {CERT_FAIL_DAYS}); renewal is overdue")
        }
        ExpiryTier::Critical => {
            format!("expires in {days} day(s) (under {CERT_CRITICAL_DAYS}); renewal is critical")
        }
        ExpiryTier::Expired => format!("expired {} day(s) ago", -days),
        ExpiryTier::NotYetValid => "is not yet valid (check clock and issuance)".to_string(),
    }
}

/// All serving certificate slots of one broker, for doctor/metrics/
/// health aggregation and the watcher task.
#[derive(Default)]
pub(crate) struct CertWatch {
    slots: Vec<Arc<CertSlot>>,
}

impl CertWatch {
    pub(crate) fn new(slots: Vec<Arc<CertSlot>>) -> Self {
        Self { slots }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub(crate) fn slots(&self) -> &[Arc<CertSlot>] {
        &self.slots
    }

    /// Soonest-expiring serving window: doctor/metrics report the
    /// worst certificate, never an average that hides a dying one.
    pub(crate) fn worst_window(&self) -> Option<CertWindow> {
        self.slots
            .iter()
            .map(|slot| slot.window())
            .min_by_key(|w| (w.not_after_unix, w.not_before_unix))
    }

    pub(crate) fn any_reload_error(&self) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.status().last_reload_error.is_some())
    }

    pub(crate) fn statuses(&self) -> Vec<CertStatusInfo> {
        self.slots.iter().map(|slot| slot.status()).collect()
    }
}

/// `ResolvesServerCert` for the single-certificate listeners (tunnel
/// WS, admin): always the slot's current certificate, so a hot reload
/// applies to the next handshake without rebuilding the acceptor.
pub(crate) struct ReloadableCertResolver {
    slot: Arc<CertSlot>,
}

impl ReloadableCertResolver {
    pub(crate) fn new(slot: Arc<CertSlot>) -> Self {
        Self { slot }
    }
}

impl std::fmt::Debug for ReloadableCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadableCertResolver")
            .field("label", &self.slot.label)
            .finish()
    }
}

impl rustls::server::ResolvesServerCert for ReloadableCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.slot.certified_key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window(not_before: i64, not_after: i64) -> CertWindow {
        CertWindow {
            not_before_unix: not_before,
            not_after_unix: not_after,
        }
    }

    #[test]
    fn expiry_tier_boundaries() {
        let now = 1_800_000_000;
        for (days, expected) in [
            (90, ExpiryTier::Ok),
            (45, ExpiryTier::Ok),
            (44, ExpiryTier::Warn),
            (14, ExpiryTier::Warn),
            (13, ExpiryTier::Fail),
            (3, ExpiryTier::Fail),
            (2, ExpiryTier::Critical),
            (0, ExpiryTier::Expired),
            (-1, ExpiryTier::Expired),
        ] {
            let w = window(now - DAY_SECONDS, now + days * DAY_SECONDS);
            assert_eq!(expiry_tier(w, now), expected, "days={days}");
        }
        let future = window(now + DAY_SECONDS, now + 90 * DAY_SECONDS);
        assert_eq!(expiry_tier(future, now), ExpiryTier::NotYetValid);
    }

    /// Lab.14 lane B: load errors reach the log, `cert_status()` and
    /// the dashboard, so they must be fixed categories — never the
    /// operator's paths or any file content (a marker planted in the
    /// directory name and in the broken key file must not surface).
    #[test]
    fn load_pair_errors_never_contain_paths_or_file_content() {
        let marker = "OPERATOR-SECRET-MARKER";
        let dir = std::env::temp_dir().join(format!(
            "tunnello-cert-watch-{marker}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let tls = TlsConfig {
            cert_pem: dir.join("fullchain.pem"),
            key_pem: dir.join("privkey.pem"),
        };

        // Missing files: kind only, no path.
        let err = match load_pair("ws", &tls) {
            Ok(_) => panic!("missing files must refuse"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("ws: cannot read cert file"), "{err}");
        assert!(!err.contains(marker), "path leaked: {err}");
        assert!(!err.contains("fullchain"), "path leaked: {err}");

        // Broken cert PEM whose content carries the marker.
        std::fs::write(
            &tls.cert_pem,
            format!("-----BEGIN CERTIFICATE-----\n{marker}\n-----END CERTIFICATE-----\n"),
        )
        .unwrap();
        std::fs::write(&tls.key_pem, "not a key").unwrap();
        let err = match load_pair("admin", &tls) {
            Ok(_) => panic!("broken PEM must refuse"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("cannot parse cert PEM"), "{err}");
        assert!(!err.contains(marker), "file content leaked: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Lab.14 lane B decision, pinned: a custom slot requires the
    /// exact domain — a parent wildcard does not cover it (see the
    /// module docs for the tenant-scoping reasoning), while the
    /// HTTPS default still requires base + its own wildcard exactly.
    #[test]
    fn missing_names_rejects_parent_wildcard_for_custom_domain() {
        let custom = vec!["shop-a.example.com".to_string()];
        assert_eq!(
            missing_names(&custom, &["*.example.com".to_string()]),
            vec!["shop-a.example.com"],
            "parent wildcard must not cover a custom domain"
        );
        assert_eq!(
            missing_names(&custom, &["shop-b.example.com".to_string()]),
            vec!["shop-a.example.com"],
            "a sibling tenant's exact name must not cover this domain"
        );
        assert!(missing_names(&custom, &["shop-a.example.com".to_string()]).is_empty());

        let default = vec!["tunnels.test".to_string(), "*.tunnels.test".to_string()];
        assert!(missing_names(
            &default,
            &["tunnels.test".to_string(), "*.tunnels.test".to_string()]
        )
        .is_empty());
        assert_eq!(
            missing_names(&default, &["*.tunnels.test".to_string()]),
            vec!["tunnels.test"],
            "wildcard alone does not cover the apex"
        );
    }
}
