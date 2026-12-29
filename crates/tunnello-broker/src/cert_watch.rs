//! Certificate hot reload + expiry watch (lab.13 lane A).
//!
//! Every TLS listener (tunnel WebSocket, public HTTPS SNI default +
//! per-custom-domain, admin dashboard) serves from a [`CertSlot`]: an
//! in-memory `Arc<CertifiedKey>` behind a lock, plus the validity
//! window parsed from the leaf. A background watcher polls the
//! operator-supplied PEM files (hash of cert+key bytes; a candidate
//! must be sighted unchanged on at least two polls spanning
//! [`MIN_CANDIDATE_STABLE`] before it is attempted, so the export
//! hook replacing cert and key in two renames is not read as a
//! mismatched pair — lab.23: two polls alone were not enough when
//! the poll interval was compressed far below the production 30 s,
//! because a scheduling stall between the two renames could make
//! the intermediate cert-new/key-old pair look "stable" and count
//! a spurious rejection) and validates the candidate *before*
//! swapping:
//!
//! - PEM parses, chain is non-empty, every certificate parses as X.509;
//! - the private key matches the leaf (rustls `CertifiedKey::from_der`);
//! - the leaf is inside its validity window right now (an expired or
//!   not-yet-valid candidate is never installed);
//! - the leaf SANs cover every expected name for the slot (base +
//!   wildcard for the HTTPS default, the domain for a custom slot;
//!   the ws/admin slots check the operator-configured expected
//!   names when set — lab.17 lane B — and skip the check when the
//!   operator configured none, exactly as before).
//!
//! Both PEM files are read under a hard size cap (cert chain
//! 256 KiB, private key 64 KiB — see `MAX_CERT_PEM_BYTES` /
//! `MAX_KEY_PEM_BYTES`): the read itself is bounded, so an oversized
//! file is rejected fail-closed without ever being loaded whole
//! into memory, at startup and on every reload/hash poll, for every
//! slot (lab.15 lane A, closing the lab.14 residual).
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
//!
//! Lab.14 lane A adds the operator trigger the lab.13 residual left
//! open: SIGHUP (wired in the `serve` loop) reloads every slot
//! immediately instead of waiting for the poll, and the attempt is
//! acknowledged observably — per-slot generation counter (starts at
//! 1, +1 per successful swap), reload counters, last-attempt time
//! and last error in [`CertStatusInfo`], the
//! `tunnello_cert_generation` gauge + `tunnello_cert_reloads_total`
//! counter in metrics, and one ack log line per signal. The signal
//! is the operator asserting the export hook finished both renames,
//! so an immediate attempt skips the stability wait; every
//! other validation is identical and fail-closed. An explicit signal
//! always gets a terminal outcome per slot (unchanged / reloaded /
//! rejected) and a rejected candidate is counted per signal, while
//! the poll watcher still de-duplicates the same bad files between
//! signals. Poll and signal attempts are serialised per slot, so
//! they can never race a swap.
//!
//! Lab.17 lane B closes two residuals of that ack. First, the
//! generation gauge is now also per slot
//! (`tunnello_cert_slot_generation{slot}`): fixed slots by name,
//! custom slots as `https-custom-<index>` in operator configuration
//! order — told apart without ever putting a customer domain in a
//! label, and hard-capped in `tunnello-obs` so cardinality cannot
//! grow past the custom-certificate configuration cap. The
//! aggregate gauge stays for the export hook that scrapes it, and
//! `cert_status()`/the SIGHUP ack line use the same distinguishing
//! slot ids. Second, the ws and admin slots — previously the only
//! slots with no SAN expectation — accept operator-configured
//! expected names (`--tls-expected-name` /
//! `--admin-tls-expected-name`): when set, a renewal candidate whose
//! SANs do not cover them (exact name, or a single-label wildcard
//! covering it, as TLS clients validate) is rejected fail-closed
//! and the previous certificate keeps serving, on both the poll and
//! SIGHUP paths. Startup stays forgiving (warn only), matching the
//! other slots. The custom slot's exact-name-only rule above is
//! unchanged: wildcard coverage is a ws/admin policy, never a
//! tenant-scoping relaxation.

use crate::capped_file::{read_capped, CappedReadError};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tunnello_obs::{CertSlotLabel, CertWindow};

use crate::{now_unix_secs, BrokerError, TlsConfig};

/// Days-remaining tiers for expiry warnings, shared by the log
/// watcher, doctor thresholds and Prometheus alerts.
pub const CERT_WARN_DAYS: i64 = 45;
pub const CERT_FAIL_DAYS: i64 = 14;
pub const CERT_CRITICAL_DAYS: i64 = 3;

const DAY_SECONDS: i64 = 86_400;

/// Minimum wall-clock span a poll-path candidate (a changed pair, or
/// a read error such as a file briefly missing mid-rotation) must be
/// sighted unchanged — on at least two polls — before the watcher
/// attempts it and counts the outcome. Two polls alone only prove
/// stability for one poll interval: at the production 30 s interval
/// that already exceeds this floor (so production reload latency is
/// unchanged), but a fast poll interval must not shrink the proof
/// below the time an export hook can plausibly stall between its
/// two renames. The SIGHUP path is exempt: the signal asserts the
/// hook finished.
const MIN_CANDIDATE_STABLE: Duration = Duration::from_secs(2);

/// A changed candidate awaiting its stability proof (see
/// [`MIN_CANDIDATE_STABLE`]). `key` is the pair hash, or a hash of
/// the read-error category when the files cannot be read at all.
struct PendingCandidate {
    key: [u8; 32],
    first_seen: Instant,
    sightings: u32,
}

impl PendingCandidate {
    /// Record one poll sighting of `key`; true once the same key has
    /// been sighted at least twice spanning [`MIN_CANDIDATE_STABLE`].
    /// A different key restarts the proof from this sighting.
    fn observe(pending: &mut Option<Self>, key: [u8; 32], now: Instant) -> bool {
        match pending {
            Some(candidate) if candidate.key == key => {
                candidate.sightings += 1;
                candidate.sightings >= 2
                    && now.saturating_duration_since(candidate.first_seen) >= MIN_CANDIDATE_STABLE
            }
            _ => {
                *pending = Some(Self {
                    key,
                    first_seen: now,
                    sightings: 1,
                });
                false
            }
        }
    }
}

/// Candidate key for a read error, domain-separated from pair hashes
/// so a missing-file sighting can never alias a real pair.
fn read_error_key(error: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"tunnello-cert-read-error\0");
    hasher.update(error.as_bytes());
    hasher.finalize().into()
}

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
/// slot id (`ws`, `https-default`, `https-custom-<index>` in
/// configuration order, `admin`) — never a hostname — so this is
/// safe for dashboard/metrics surfaces, and two custom slots are
/// still told apart (lab.17 lane B).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertStatusInfo {
    pub label: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    /// Serving generation: 1 for the certificate loaded at startup,
    /// +1 per successful hot-reload swap. This is the ack a reload
    /// hook watches (via metrics/log/status) after sending SIGHUP:
    /// generation moved = the new pair is serving.
    pub generation: u64,
    pub reloads_ok: u64,
    pub reloads_failed: u64,
    /// When the last reload attempt finished (swap, rejection, or an
    /// explicit SIGHUP that found the files unchanged). `None` until
    /// the first attempt after startup.
    pub last_reload_attempt_unix: Option<i64>,
    /// Why the last reload candidate was rejected, if it was. Cleared
    /// by the next successful reload.
    pub last_reload_error: Option<String>,
}

/// Terminal outcome of one explicit (SIGHUP) reload attempt for one
/// slot. Every signal produces exactly one outcome per slot, so the
/// hook/operator ack is never ambiguous.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertReloadOutcome {
    /// Files on disk are exactly the pair already serving.
    Unchanged,
    /// A validated new pair was swapped in for new handshakes.
    Reloaded,
    /// Candidate failed validation; previous certificate kept.
    Rejected,
}

impl CertReloadOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Reloaded => "reloaded",
            Self::Rejected => "rejected",
        }
    }
}

/// Per-slot ack of an explicit reload attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertReloadSlotReport {
    /// Slot id, same distinguishing form as [`CertStatusInfo::label`].
    pub label: String,
    pub outcome: CertReloadOutcome,
    /// Serving generation after the attempt.
    pub generation: u64,
    /// Rejection reason when `outcome == Rejected` (fixed slot label
    /// context only; never hostname/key material).
    pub error: Option<String>,
}

/// Ack of one explicit reload of every slot (one SIGHUP).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertReloadReport {
    pub slots: Vec<CertReloadSlotReport>,
}

impl CertReloadReport {
    pub fn count(&self, outcome: CertReloadOutcome) -> usize {
        self.slots.iter().filter(|s| s.outcome == outcome).count()
    }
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
    /// Changed candidate awaiting its stability proof (two sightings
    /// spanning `MIN_CANDIDATE_STABLE`) before the reload attempt.
    pending: Option<PendingCandidate>,
    generation: u64,
    reloads_ok: u64,
    reloads_failed: u64,
    last_attempt_unix: Option<i64>,
    last_error: Option<String>,
    /// Tier last logged for the serving certificate (per fingerprint
    /// implicitly: a swap resets it, so the new cert is assessed).
    logged_tier: ExpiryTier,
}

/// How a slot's expected names must be covered by the leaf SANs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SanPolicy {
    /// Exact SAN match only. Custom slots (tenant scoping: a parent
    /// wildcard must not cover the domain — see module docs) and
    /// the HTTPS default (base + its own wildcard, both exact).
    Exact,
    /// Exact match, or a single-label wildcard SAN covering the
    /// expected name, as TLS clients validate. ws/admin only: the
    /// operator names the concrete host clients dial, and a
    /// wildcard certificate for that host is a legitimate renewal.
    ExactOrWildcard,
}

/// One reloadable serving certificate.
pub(crate) struct CertSlot {
    /// Distinguishing slot id (`https-custom-<index>` for custom
    /// slots); never a hostname.
    label: String,
    metrics_label: CertSlotLabel,
    tls: TlsConfig,
    expected_names: Vec<String>,
    san_policy: SanPolicy,
    state: RwLock<SlotState>,
    /// Serialises reload attempts (poll watcher vs SIGHUP) so two
    /// triggers can never interleave hash/load/swap on one slot.
    reload_lock: Mutex<()>,
}

/// Internal attempt result: the poll watcher additionally has
/// non-terminal states (candidate still stabilising, same bad files
/// already counted) that an explicit signal never reports.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Attempt {
    Pending,
    Duplicate,
    Unchanged,
    Reloaded,
    Rejected,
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

/// Hard cap on the cert-chain PEM file, enforced while reading.
///
/// Sizing (measured with openssl on the build host, 2026-12-28):
/// a self-signed RSA-4096 leaf PEM is 1,826 B, so a 3-certificate
/// RSA-4096 chain (leaf + intermediate + root, larger than a
/// typical public-CA fullchain) is 5,478 B. 256 KiB is ~47x that
/// chain — room for ~140 RSA-4096 certificates, far beyond any
/// real chain — while bounding one slot's read to a quarter
/// megabyte no matter what the operator (or a broken export hook)
/// leaves on disk.
pub(crate) const MAX_CERT_PEM_BYTES: u64 = 256 * 1024;

/// Hard cap on the private-key PEM file, enforced while reading.
/// Measured RSA-4096 key PEM is 3,268 B (EC P-256: 241 B), so
/// 64 KiB is ~20x the largest key type in normal use.
pub(crate) const MAX_KEY_PEM_BYTES: u64 = 64 * 1024;

/// Fixed-category message for a capped-read failure of one file
/// kind (`cert` / `key`), optionally prefixed with the slot label.
/// Never contains the path or any file content. The bounded
/// chunked reader itself lives in `crate::capped_file`
/// (lab.17 lane A generalised the lab.15 reader to every
/// operator file; behaviour here is unchanged).
fn capped_read_error(label: Option<&str>, kind: &str, cap: u64, err: &CappedReadError) -> String {
    let detail = crate::capped_file::capped_error_message(kind, cap, err);
    match label {
        Some(label) => format!("{label}: {detail}"),
        None => detail,
    }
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
    let cert_pem = read_capped(&tls.cert_pem, MAX_CERT_PEM_BYTES).map_err(|e| {
        BrokerError::Tls(capped_read_error(
            Some(label),
            "cert",
            MAX_CERT_PEM_BYTES,
            &e,
        ))
    })?;
    let key_pem = read_capped(&tls.key_pem, MAX_KEY_PEM_BYTES).map_err(|e| {
        BrokerError::Tls(capped_read_error(Some(label), "key", MAX_KEY_PEM_BYTES, &e))
    })?;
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
        metrics_label: CertSlotLabel,
        tls: &TlsConfig,
        expected_names: Vec<String>,
        san_policy: SanPolicy,
    ) -> Result<Arc<Self>, BrokerError> {
        let label = metrics_label.label();
        let loaded = load_pair(&label, tls)?;
        let now = now_unix_secs();
        let tier = expiry_tier(loaded.window, now);
        if tier != ExpiryTier::Ok {
            eprintln!(
                "tunnello-broker: WARNING {label} certificate {}",
                tier_detail(loaded.window, now)
            );
        }
        let missing = missing_names(&expected_names, &loaded.dns_names, san_policy);
        if !missing.is_empty() {
            eprintln!(
                "tunnello-broker: WARNING {label} certificate SANs do not cover {} \
                 expected name(s); clients will reject it for those names",
                missing.len()
            );
        }
        Ok(Arc::new(Self {
            label,
            metrics_label,
            tls: tls.clone(),
            expected_names,
            san_policy,
            reload_lock: Mutex::new(()),
            state: RwLock::new(SlotState {
                key: loaded.key,
                window: loaded.window,
                source_hash: loaded.source_hash,
                last_rejected: None,
                pending: None,
                generation: 1,
                reloads_ok: 0,
                reloads_failed: 0,
                last_attempt_unix: None,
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
            label: self.label.clone(),
            not_before_unix: state.window.not_before_unix,
            not_after_unix: state.window.not_after_unix,
            generation: state.generation,
            reloads_ok: state.reloads_ok,
            reloads_failed: state.reloads_failed,
            last_reload_attempt_unix: state.last_attempt_unix,
            last_reload_error: state.last_error.clone(),
        }
    }

    /// One watcher tick: reload if the files changed, warn on expiry
    /// tier crossings. Returns `Some(ok)` when a reload attempt was
    /// counted (for the metrics counter), `None` when nothing changed.
    pub(crate) fn poll(&self, now_unix: i64) -> Option<bool> {
        let outcome = match self.try_reload(now_unix, false) {
            Attempt::Reloaded => Some(true),
            Attempt::Rejected => Some(false),
            Attempt::Pending | Attempt::Duplicate | Attempt::Unchanged => None,
        };
        self.warn_on_tier_crossing(now_unix);
        outcome
    }

    /// Explicit reload now (SIGHUP): terminal outcome for the ack,
    /// no stability wait — the signal means the export hook
    /// finished. Validation and fail-closed behaviour are identical
    /// to the poll path.
    pub(crate) fn reload_now(&self, now_unix: i64) -> CertReloadSlotReport {
        let outcome = match self.try_reload(now_unix, true) {
            Attempt::Reloaded => CertReloadOutcome::Reloaded,
            Attempt::Rejected => CertReloadOutcome::Rejected,
            // Immediate attempts are always terminal: Pending and
            // Duplicate only exist on the poll path.
            Attempt::Unchanged | Attempt::Pending | Attempt::Duplicate => {
                CertReloadOutcome::Unchanged
            }
        };
        self.warn_on_tier_crossing(now_unix);
        let status = self.status();
        CertReloadSlotReport {
            label: self.label.clone(),
            outcome,
            generation: status.generation,
            error: if outcome == CertReloadOutcome::Rejected {
                status.last_reload_error
            } else {
                None
            },
        }
    }

    fn try_reload(&self, now_unix: i64, immediate: bool) -> Attempt {
        // One attempt at a time per slot: the poll watcher and a
        // SIGHUP can arrive together and must not interleave.
        let _guard = self.reload_lock.lock().unwrap();
        // An immediate attempt re-reads a bounded number of times if
        // the files change mid-read, then fails closed with a counted
        // rejection instead of acking nothing. The poll path simply
        // waits for the next tick.
        for read_attempt in 0..3 {
            match self.try_reload_once(now_unix, immediate) {
                Attempt::Pending if immediate && read_attempt < 2 => continue,
                Attempt::Pending if immediate => {
                    return self.reject(
                        [0u8; 32],
                        "certificate files changed during reload; \
                         keeping previous certificate"
                            .to_string(),
                        false,
                        true,
                        now_unix,
                    );
                }
                other => return other,
            }
        }
        unreachable!("bounded loop returns on the last attempt")
    }

    fn try_reload_once(&self, now_unix: i64, immediate: bool) -> Attempt {
        // Cheap change check first: hash the raw files. A read error
        // (files missing mid-rotation) is a candidate like any other:
        // counted/logged once per distinct error on the poll path
        // (after the stability proof below) and once per explicit
        // signal.
        // Capped reads here too: this hash check runs every poll, so
        // an oversized file must be rejected from the bounded read
        // alone, never hashed whole. Kind/limit only, never the
        // path or content (see `load_pair`).
        let raw = match read_capped(&self.tls.cert_pem, MAX_CERT_PEM_BYTES) {
            Err(e) => Err(capped_read_error(None, "cert", MAX_CERT_PEM_BYTES, &e)),
            Ok(cert) => match read_capped(&self.tls.key_pem, MAX_KEY_PEM_BYTES) {
                Err(e) => Err(capped_read_error(None, "key", MAX_KEY_PEM_BYTES, &e)),
                Ok(key) => Ok(hash_pair(&cert, &key)),
            },
        };
        // A read error is a candidate too, keyed by its category: it
        // goes through the same stability proof on the poll path, so
        // a file briefly missing mid-rotation is not counted as a
        // rejection, while a persistently missing file still is
        // (once). The immediate path counts it at once, as before.
        let candidate_key = match &raw {
            Ok(hash) => *hash,
            Err(error) => read_error_key(error),
        };
        {
            let mut state = self.state.write().unwrap();
            if raw.as_ref().is_ok_and(|hash| *hash == state.source_hash) {
                // Files are back to exactly what is serving (e.g. a
                // bad rotation was rolled back): clear the error.
                state.last_rejected = None;
                state.last_error = None;
                state.pending = None;
                if immediate {
                    state.last_attempt_unix = Some(now_unix);
                }
                return Attempt::Unchanged;
            }
            if !immediate {
                if let Some((hash, _, retryable)) = &state.last_rejected {
                    if *hash == candidate_key && !retryable {
                        state.pending = None;
                        return Attempt::Duplicate;
                    }
                }
                if !PendingCandidate::observe(&mut state.pending, candidate_key, Instant::now()) {
                    return Attempt::Pending;
                }
            }
            state.pending = None;
        }
        let candidate_hash = match raw {
            Ok(hash) => hash,
            Err(error) => return self.reject(candidate_key, error, false, immediate, now_unix),
        };
        let loaded = match load_pair(&self.label, &self.tls) {
            Ok(loaded) => loaded,
            Err(e) => {
                return self.reject(candidate_hash, e.to_string(), false, immediate, now_unix)
            }
        };
        // Files may have changed again between the hash read and the
        // load; only install exactly the bytes we hashed.
        if loaded.source_hash != candidate_hash {
            return Attempt::Pending;
        }
        if now_unix < loaded.window.not_before_unix {
            return self.reject(
                candidate_hash,
                "candidate certificate is not yet valid; keeping previous certificate".to_string(),
                true,
                immediate,
                now_unix,
            );
        }
        if now_unix >= loaded.window.not_after_unix {
            return self.reject(
                candidate_hash,
                "candidate certificate is expired; keeping previous certificate".to_string(),
                false,
                immediate,
                now_unix,
            );
        }
        let missing = missing_names(&self.expected_names, &loaded.dns_names, self.san_policy);
        if !missing.is_empty() {
            return self.reject(
                candidate_hash,
                format!(
                    "candidate certificate SANs do not cover {} expected name(s); \
                     keeping previous certificate",
                    missing.len()
                ),
                false,
                immediate,
                now_unix,
            );
        }
        let days = (loaded.window.not_after_unix - now_unix).div_euclid(DAY_SECONDS);
        let mut state = self.state.write().unwrap();
        if state.source_hash == candidate_hash {
            if immediate {
                state.last_attempt_unix = Some(now_unix);
            }
            return Attempt::Unchanged;
        }
        state.key = loaded.key;
        state.window = loaded.window;
        state.source_hash = loaded.source_hash;
        state.last_rejected = None;
        state.last_error = None;
        state.generation += 1;
        state.reloads_ok += 1;
        state.last_attempt_unix = Some(now_unix);
        state.logged_tier = expiry_tier(loaded.window, now_unix);
        let generation = state.generation;
        drop(state);
        eprintln!(
            "tunnello-broker: {} certificate hot-reloaded (generation {generation}, \
             valid {days} more day(s)); new handshakes use it, open connections \
             are untouched",
            self.label
        );
        Attempt::Reloaded
    }

    /// Record a rejected candidate: keep serving, count + log once
    /// per distinct (hash, error) on the poll path; an explicit
    /// signal (`force`) is always counted so its ack is unambiguous.
    fn reject(
        &self,
        hash: [u8; 32],
        error: String,
        retryable: bool,
        force: bool,
        now_unix: i64,
    ) -> Attempt {
        let mut state = self.state.write().unwrap();
        if !force {
            if let Some((prev_hash, prev_error, _)) = &state.last_rejected {
                if *prev_hash == hash && *prev_error == error {
                    return Attempt::Duplicate;
                }
            }
        }
        state.last_rejected = Some((hash, error.clone(), retryable));
        state.last_error = Some(error.clone());
        state.reloads_failed += 1;
        state.last_attempt_unix = Some(now_unix);
        drop(state);
        eprintln!(
            "tunnello-broker: WARNING {} certificate reload rejected, \
             previous certificate still serving: {error}",
            self.label
        );
        Attempt::Rejected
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

fn missing_names<'a>(
    expected: &'a [String],
    dns_names: &[String],
    policy: SanPolicy,
) -> Vec<&'a str> {
    expected
        .iter()
        .filter(|name| {
            !dns_names.iter().any(|dns| {
                dns == *name || (policy == SanPolicy::ExactOrWildcard && wildcard_covers(dns, name))
            })
        })
        .map(|name| name.as_str())
        .collect()
}

/// True when wildcard SAN `*.example.com` covers `host.example.com`
/// under TLS client rules: exactly one label in front of the suffix,
/// never the apex and never two labels. An expected name that is
/// itself a wildcard is only covered by an exact match (handled by
/// the caller), never by another wildcard here.
fn wildcard_covers(san: &str, expected: &str) -> bool {
    let Some(suffix) = san.strip_prefix("*.") else {
        return false;
    };
    if expected.starts_with("*.") {
        return false;
    }
    match expected.strip_suffix(suffix) {
        Some(head) => {
            head.len() > 1
                && head.ends_with('.')
                && !head[..head.len() - 1].contains('.')
                && !head.starts_with('.')
        }
        None => false,
    }
}

/// Hard cap on operator-configured expected names per ws/admin slot,
/// so a configuration mistake cannot make every reload check an
/// unbounded name list. Eight covers a host plus its aliases with
/// room to spare.
pub(crate) const MAX_EXPECTED_NAMES: usize = 8;

/// Normalise + validate operator-configured expected names for a
/// ws/admin slot (lab.17 lane B). Names are concrete hostnames
/// clients dial: lowercased, one trailing dot stripped, duplicates
/// removed. Anything else — empty, a wildcard, a scheme/port/path,
/// an IP literal shape with underscores or spaces, an overlong
/// label/name, more than [`MAX_EXPECTED_NAMES`] names — refuses
/// startup instead of silently never matching a SAN (which would
/// reject every renewal) or silently matching nothing. The error
/// names the slot and the rule, never echoes the configured value
/// back into a log/dashboard surface.
pub(crate) fn normalize_expected_names(
    label: &str,
    names: &[String],
) -> Result<Vec<String>, BrokerError> {
    if names.len() > MAX_EXPECTED_NAMES {
        return Err(BrokerError::Config(format!(
            "{label} expected names exceed {MAX_EXPECTED_NAMES} entries"
        )));
    }
    let mut out: Vec<String> = Vec::new();
    for raw in names {
        let name = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        // An IPv4-shaped value is refused too: IP SANs are a
        // different general-name type than the DNS names checked
        // here, so it could never match and would reject every
        // renewal. Name the host clients dial instead.
        let ipv4_shaped = name
            .split('.')
            .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()));
        let valid = !name.is_empty()
            && name.len() <= 253
            && !ipv4_shaped
            && !name.contains('*')
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            });
        if !valid {
            return Err(BrokerError::Config(format!(
                "{label} expected name is not a concrete hostname \
                 (lowercase labels, no wildcard/scheme/port)"
            )));
        }
        if !out.contains(&name) {
            out.push(name);
        }
    }
    Ok(out)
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

    /// Explicit reload of every slot (one SIGHUP): terminal ack per
    /// slot, in slot order.
    pub(crate) fn reload_now(&self, now_unix: i64) -> CertReloadReport {
        CertReloadReport {
            slots: self
                .slots
                .iter()
                .map(|slot| slot.reload_now(now_unix))
                .collect(),
        }
    }

    /// Sum of per-slot generations: the aggregate ack gauge. It
    /// moves by exactly one per successful slot swap and never
    /// decreases, so a hook can record it before SIGHUP and wait for
    /// it to move (or for the failed counter to move instead).
    pub(crate) fn generation_total(&self) -> u64 {
        self.slots.iter().map(|slot| slot.status().generation).sum()
    }

    /// Per-slot serving generations for the metrics gauge, in slot
    /// load order (lab.17 lane B). Custom slots carry only their
    /// configuration-order index; the metrics module enforces the
    /// cardinality cap on top of the configuration cap.
    pub(crate) fn slot_generations(&self) -> Vec<(CertSlotLabel, u64)> {
        self.slots
            .iter()
            .map(|slot| (slot.metrics_label, slot.status().generation))
            .collect()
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
            missing_names(&custom, &["*.example.com".to_string()], SanPolicy::Exact),
            vec!["shop-a.example.com"],
            "parent wildcard must not cover a custom domain"
        );
        assert_eq!(
            missing_names(
                &custom,
                &["shop-b.example.com".to_string()],
                SanPolicy::Exact
            ),
            vec!["shop-a.example.com"],
            "a sibling tenant's exact name must not cover this domain"
        );
        assert!(missing_names(
            &custom,
            &["shop-a.example.com".to_string()],
            SanPolicy::Exact
        )
        .is_empty());

        let default = vec!["tunnels.test".to_string(), "*.tunnels.test".to_string()];
        assert!(missing_names(
            &default,
            &["tunnels.test".to_string(), "*.tunnels.test".to_string()],
            SanPolicy::Exact
        )
        .is_empty());
        assert_eq!(
            missing_names(&default, &["*.tunnels.test".to_string()], SanPolicy::Exact),
            vec!["tunnels.test"],
            "wildcard alone does not cover the apex"
        );
    }

    /// Lab.17 lane B: ws/admin expected names accept exact or
    /// single-label-wildcard SAN coverage (TLS client rules), and
    /// nothing wider: not the apex, not two labels, not a sibling.
    #[test]
    fn missing_names_wildcard_policy_is_single_label_only() {
        let expected = vec!["broker.tunnels.test".to_string()];
        let policy = SanPolicy::ExactOrWildcard;
        assert!(missing_names(&expected, &["broker.tunnels.test".into()], policy).is_empty());
        assert!(missing_names(&expected, &["*.tunnels.test".into()], policy).is_empty());
        for san in [
            "*.test",             // would need two labels covered
            "other.tunnels.test", // sibling exact name
            "*.other.test",       // foreign wildcard
            "tunnels.test",       // parent exact name
            "*.*.tunnels.test",   // malformed wildcard shape
        ] {
            assert_eq!(
                missing_names(&expected, &[san.to_string()], policy),
                vec!["broker.tunnels.test"],
                "SAN {san} must not cover the expected name"
            );
        }
        // Apex expected name: a wildcard never covers it.
        let apex = vec!["tunnels.test".to_string()];
        assert_eq!(
            missing_names(&apex, &["*.tunnels.test".into()], policy),
            vec!["tunnels.test"]
        );
        // Two-label expected name: single-label wildcard is not enough.
        let deep = vec!["a.b.tunnels.test".to_string()];
        assert_eq!(
            missing_names(&deep, &["*.tunnels.test".into()], policy),
            vec!["a.b.tunnels.test"]
        );
        assert!(missing_names(&deep, &["*.b.tunnels.test".into()], policy).is_empty());
    }

    /// Lab.17 lane B: expected-name configuration is normalised
    /// (case, trailing dot, duplicates) and anything that could
    /// never match a SAN refuses instead of silently rejecting
    /// every renewal; errors never echo the configured value.
    #[test]
    fn normalize_expected_names_validates_and_dedupes() {
        let ok = normalize_expected_names(
            "ws",
            &[
                "Broker.Tunnels.Test.".to_string(),
                "broker.tunnels.test".to_string(),
                "ws-2.tunnels.test".to_string(),
            ],
        )
        .unwrap();
        assert_eq!(ok, ["broker.tunnels.test", "ws-2.tunnels.test"]);
        assert!(normalize_expected_names("admin", &[]).unwrap().is_empty());
        assert_eq!(
            normalize_expected_names("admin", &["localhost".to_string()]).unwrap(),
            ["localhost"]
        );

        for bad in [
            "",
            "*.tunnels.test",
            "https://broker.tunnels.test",
            "broker.tunnels.test:8443",
            "broker_tunnels.test",
            "127.0.0.1",
            "-broker.tunnels.test",
            "broker..tunnels.test",
            "broker.tunnels.test/path",
        ] {
            let err = normalize_expected_names("ws", &[bad.to_string()])
                .expect_err("invalid expected name must refuse");
            let msg = err.to_string();
            assert!(msg.contains("ws expected name"), "{msg}");
            if !bad.is_empty() {
                assert!(!msg.contains(bad), "value echoed: {msg}");
            }
        }
        let many: Vec<String> = (0..=MAX_EXPECTED_NAMES)
            .map(|i| format!("host-{i}.tunnels.test"))
            .collect();
        assert!(normalize_expected_names("admin", &many).is_err());
    }

    /// Lab.15 lane A: the capped reader accepts exactly the cap,
    /// rejects cap+1, and reports a missing file by kind only.
    #[test]
    fn read_capped_boundary_and_missing() {
        let dir = std::env::temp_dir().join(format!(
            "tunnello-cert-cap-{}-{}",
            std::process::id(),
            MAX_CERT_PEM_BYTES
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fullchain.pem");

        std::fs::write(&path, vec![b'a'; MAX_CERT_PEM_BYTES as usize]).unwrap();
        let buf = match read_capped(&path, MAX_CERT_PEM_BYTES) {
            Ok(buf) => buf,
            Err(_) => panic!("exactly-at-cap file must read"),
        };
        assert_eq!(buf.len() as u64, MAX_CERT_PEM_BYTES);

        std::fs::write(&path, vec![b'a'; MAX_CERT_PEM_BYTES as usize + 1]).unwrap();
        assert!(matches!(
            read_capped(&path, MAX_CERT_PEM_BYTES),
            Err(CappedReadError::TooLarge)
        ));

        // Far over the cap: still TooLarge (bounded read, the rest
        // is never consumed into memory).
        std::fs::write(&path, vec![b'a'; MAX_CERT_PEM_BYTES as usize * 8]).unwrap();
        assert!(matches!(
            read_capped(&path, MAX_CERT_PEM_BYTES),
            Err(CappedReadError::TooLarge)
        ));

        assert!(matches!(
            read_capped(&dir.join("absent.pem"), MAX_KEY_PEM_BYTES),
            Err(CappedReadError::Io(std::io::ErrorKind::NotFound))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Lab.15 lane A: oversized cert and oversized key are each
    /// rejected by `load_pair` (startup + reload share it, every
    /// slot) with a fixed-category error — marker planted in the
    /// directory name and file content must not surface.
    #[test]
    fn load_pair_rejects_oversized_cert_and_key_cleanly() {
        let marker = "OVERSIZE-SECRET-MARKER";
        let dir = std::env::temp_dir().join(format!(
            "tunnello-cert-oversize-{marker}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let tls = TlsConfig {
            cert_pem: dir.join("fullchain.pem"),
            key_pem: dir.join("privkey.pem"),
        };

        // Oversized cert (marker repeated past the cap), small key.
        let big_cert = marker.repeat(MAX_CERT_PEM_BYTES as usize / marker.len() + 1);
        assert!(big_cert.len() as u64 > MAX_CERT_PEM_BYTES);
        std::fs::write(&tls.cert_pem, &big_cert).unwrap();
        std::fs::write(&tls.key_pem, "not a key").unwrap();
        let err = match load_pair("ws", &tls) {
            Ok(_) => panic!("oversized cert must refuse"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("ws: cert file exceeds size limit (262144 bytes)"),
            "{err}"
        );
        assert!(!err.contains(marker), "content leaked: {err}");
        assert!(!err.contains("fullchain"), "path leaked: {err}");

        // Small cert, oversized key: key cap is its own, tighter.
        std::fs::write(&tls.cert_pem, "not a cert").unwrap();
        let big_key = marker.repeat(MAX_KEY_PEM_BYTES as usize / marker.len() + 1);
        assert!(big_key.len() as u64 > MAX_KEY_PEM_BYTES);
        std::fs::write(&tls.key_pem, &big_key).unwrap();
        let err = match load_pair("admin", &tls) {
            Ok(_) => panic!("oversized key must refuse"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("admin: key file exceeds size limit (65536 bytes)"),
            "{err}"
        );
        assert!(!err.contains(marker), "content leaked: {err}");
        assert!(!err.contains("privkey"), "path leaked: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Lab.23: the poll-path stability proof is two sightings
    /// spanning `MIN_CANDIDATE_STABLE`, not merely two polls — with a
    /// compressed poll interval a stall between the export hook's
    /// two renames must not make the intermediate pair attemptable.
    #[test]
    fn pending_candidate_requires_two_sightings_spanning_min_stable() {
        let t0 = Instant::now();
        let key = [7u8; 32];
        let mut pending = None;
        assert!(!PendingCandidate::observe(&mut pending, key, t0));
        // Second sighting one fast poll later: not yet stable.
        assert!(!PendingCandidate::observe(
            &mut pending,
            key,
            t0 + Duration::from_millis(50)
        ));
        assert!(!PendingCandidate::observe(
            &mut pending,
            key,
            t0 + MIN_CANDIDATE_STABLE - Duration::from_millis(1)
        ));
        assert!(PendingCandidate::observe(
            &mut pending,
            key,
            t0 + MIN_CANDIDATE_STABLE
        ));
        // A different candidate restarts the proof, however late.
        let other = [9u8; 32];
        assert!(!PendingCandidate::observe(
            &mut pending,
            other,
            t0 + Duration::from_secs(3600)
        ));
        assert!(!PendingCandidate::observe(
            &mut pending,
            other,
            t0 + Duration::from_secs(3600) + Duration::from_millis(50)
        ));
        assert!(PendingCandidate::observe(
            &mut pending,
            other,
            t0 + Duration::from_secs(3600) + MIN_CANDIDATE_STABLE
        ));
    }

    #[test]
    fn read_error_keys_are_stable_and_distinct() {
        assert_eq!(
            read_error_key("cannot read cert file"),
            read_error_key("cannot read cert file")
        );
        assert_ne!(
            read_error_key("cannot read cert file"),
            read_error_key("cannot read key file")
        );
    }
}
