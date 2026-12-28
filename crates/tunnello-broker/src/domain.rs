//! Customer custom domains: ownership proof, anti-takeover rules and
//! the (mock) ACME challenge machinery.
//!
//! Security posture (fail-closed):
//! - A custom domain is an exact hostname, never a wildcard. Routing
//!   matches the normalised `Host` header exactly; subdomains of a
//!   verified domain do **not** inherit routing.
//! - Ownership is proven with a 128-bit challenge published by the
//!   customer either as a TXT record (`_tunnello-verify.<domain>`) or
//!   as a CNAME at the same name pointing at
//!   `<challenge>.verify.<base-domain>`. The challenge is not a
//!   credential (it is published in DNS by design), but it is still
//!   kept out of audit details and logs.
//! - Reserved/internal names are refused at registration: the broker's
//!   own base domain (and its subdomains and ancestors), `localhost`,
//!   and the special-use suffixes (`.local`, `.internal`, `.onion`,
//!   `.example`, `.test`, `.invalid`, `.arpa`, …). IP literals,
//!   wildcards, underscores and non-ASCII (un-punycoded) names are
//!   refused too.
//! - DNS lookups go through the [`DnsResolver`] trait. Tests inject
//!   [`StaticResolver`]; production uses [`SystemDnsResolver`], a
//!   minimal UDP stub resolver that validates transaction id, question
//!   and compression pointers and asks for DNSSEC validation
//!   (EDNS0 DO=1, CD=0): an AD-bit answer is `authenticated`, a
//!   successful answer without AD is `insecure` (unsigned zone or a
//!   resolver that does not validate — indistinguishable from here),
//!   and SERVFAIL that disappears with CD=1 is `bogus` and fails
//!   closed. This trusts the configured recursive resolver and the
//!   path to it; it is not local chain-of-trust validation and does
//!   not use DoH/DoT, which is one reason custom domains are not
//!   production-ready yet (see `docs/custom-domain.md`).
//! - Verified domains are re-verified automatically on a schedule
//!   (see [`reverify_delay_secs`]): proof loss starts a grace period
//!   with backoff retries, then routing freezes; a bogus answer
//!   freezes routing immediately. Recovery needs a fresh successful
//!   proof — a frozen domain is never silently un-frozen.
//! - ACME here is a **mock issuer** only: HTTP-01/DNS-01 challenge
//!   shapes are real (the broker serves
//!   `/.well-known/acme-challenge/<token>` for the exact bound host,
//!   DNS-01 checks the `_acme-challenge` TXT), but no certificate is
//!   ever issued, no CA is contacted and the resulting status is
//!   `issued_mock`, never `issued`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Mutex;
use std::time::Duration;

use rand::rngs::OsRng;
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{now_unix_secs, BrokerError};

/// Maximum active (non-revoked) custom domains per token.
pub const MAX_DOMAINS_PER_TOKEN: usize = 10;
/// A pending/failed claim that nobody verified for this long may be
/// claimed by a different token (anti-squatting). A *verified* domain
/// is never claimable by another token while it stands.
pub const PENDING_CLAIM_TTL_SECS: i64 = 7 * 24 * 60 * 60;
/// After a domain is revoked, a different token cannot re-register it
/// for this long (anti-takeover freeze, mirroring the slug freeze).
/// The same token may re-register immediately (and must re-verify).
pub const DOMAIN_REVOKE_FREEZE_SECS: i64 = 30 * 24 * 60 * 60;
/// Lifetime of one mock ACME challenge.
pub const ACME_CHALLENGE_TTL_SECS: i64 = 60 * 60;
/// Lifetime stamped on a mock-issued certificate record. No real
/// certificate exists; this only exercises expiry handling.
pub const MOCK_CERT_TTL_SECS: i64 = 90 * 24 * 60 * 60;
/// Automatic re-verification interval after a successful proof.
pub const REVERIFY_INTERVAL_SECS: i64 = 24 * 60 * 60;
/// Grace period after proof is first lost during re-verification:
/// routing stays open while retries run, then freezes. Long enough
/// for a DNS-provider outage or a record-edit mistake to be fixed,
/// short enough that a transferred domain does not route to the old
/// owner indefinitely.
pub const REVERIFY_GRACE_SECS: i64 = 72 * 60 * 60;
/// First retry delay after a failed re-verification; doubles per
/// consecutive failure up to [`REVERIFY_BACKOFF_MAX_SECS`], with
/// deterministic per-domain jitter (see [`reverify_delay_secs`]).
pub const REVERIFY_BACKOFF_BASE_SECS: i64 = 60 * 60;
pub const REVERIFY_BACKOFF_MAX_SECS: i64 = 12 * 60 * 60;
/// How long one worker may hold the re-verification claim on a
/// domain. A crashed worker's claim expires and another worker (or
/// the next tick) retries; a live claim makes concurrent workers
/// skip the domain instead of double-checking it.
pub const REVERIFY_LEASE_SECS: i64 = 10 * 60;
/// Domains claimed per re-verification sweep.
pub const REVERIFY_BATCH: usize = 32;

/// Special-use suffixes that must never be registered as a customer
/// domain (internal names, documentation names, onion services, …).
const RESERVED_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "intranet",
    "corp",
    "home",
    "lan",
    "onion",
    "example",
    "test",
    "invalid",
    "alt",
    "arpa",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainStatus {
    Pending,
    Verified,
    Failed,
}

impl DomainStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            DomainStatus::Pending => "pending",
            DomainStatus::Verified => "verified",
            DomainStatus::Failed => "failed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(DomainStatus::Pending),
            "verified" => Some(DomainStatus::Verified),
            "failed" => Some(DomainStatus::Failed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMethod {
    Txt,
    Cname,
}

impl VerificationMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            VerificationMethod::Txt => "txt",
            VerificationMethod::Cname => "cname",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "txt" => Some(VerificationMethod::Txt),
            "cname" => Some(VerificationMethod::Cname),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AcmeChallengeType {
    Http01,
    Dns01,
}

impl AcmeChallengeType {
    pub fn as_str(&self) -> &'static str {
        match self {
            AcmeChallengeType::Http01 => "http-01",
            AcmeChallengeType::Dns01 => "dns-01",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "http-01" | "http01" => Some(AcmeChallengeType::Http01),
            "dns-01" | "dns01" => Some(AcmeChallengeType::Dns01),
            _ => None,
        }
    }
}

/// DNSSEC validation state of the last ownership answer, as
/// reported by the recursive resolver (stub-resolver model):
/// - `Authenticated`: AD bit set — the resolver validated the chain.
/// - `Insecure`: answer accepted without AD — unsigned zone, or a
///   resolver that does not validate. Proof still counts (most
///   customer zones are unsigned) but is never labelled authenticated.
/// - `Bogus`: validation failed (SERVFAIL with CD=0 that succeeds
///   with CD=1). Always fail-closed: never proof, routing freezes.
/// - `Unknown`: no check has run yet (or a pre-DNSSEC row).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnssecStatus {
    Authenticated,
    Insecure,
    Bogus,
    #[default]
    Unknown,
}

impl DnssecStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            DnssecStatus::Authenticated => "authenticated",
            DnssecStatus::Insecure => "insecure",
            DnssecStatus::Bogus => "bogus",
            DnssecStatus::Unknown => "unknown",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "authenticated" => Some(DnssecStatus::Authenticated),
            "insecure" => Some(DnssecStatus::Insecure),
            "bogus" => Some(DnssecStatus::Bogus),
            "unknown" => Some(DnssecStatus::Unknown),
            _ => None,
        }
    }

    /// Weakest of two hops (CNAME chain): authenticated only when
    /// every hop authenticated.
    fn weakest(self, other: DnssecStatus) -> DnssecStatus {
        match (self, other) {
            (DnssecStatus::Bogus, _) | (_, DnssecStatus::Bogus) => DnssecStatus::Bogus,
            (DnssecStatus::Authenticated, DnssecStatus::Authenticated) => {
                DnssecStatus::Authenticated
            }
            _ => DnssecStatus::Insecure,
        }
    }
}

/// Certificate state for a custom domain. `IssuedMock` is deliberately
/// distinct from any real issuance: this build never obtains a real
/// certificate for a custom domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertStatus {
    None,
    ChallengePending,
    IssuedMock,
    Failed,
}

impl CertStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CertStatus::None => "none",
            CertStatus::ChallengePending => "challenge_pending",
            CertStatus::IssuedMock => "issued_mock",
            CertStatus::Failed => "failed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "none" => Some(CertStatus::None),
            "challenge_pending" => Some(CertStatus::ChallengePending),
            "issued_mock" => Some(CertStatus::IssuedMock),
            "failed" => Some(CertStatus::Failed),
            _ => None,
        }
    }
}

/// One custom-domain row. `challenge` is the ownership-proof value the
/// customer publishes in DNS; it is shown to the operator/customer so
/// they can create the record, and redacted from audit details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CustomDomain {
    pub domain: String,
    pub token_id: String,
    pub status: DomainStatus,
    pub method: VerificationMethod,
    pub challenge: String,
    pub verified_at: Option<i64>,
    pub last_checked_at: Option<i64>,
    /// Generic failure code (`dns_mismatch`, `dns_not_found`, …),
    /// never resolver internals or customer data.
    pub last_error: Option<String>,
    pub cert_status: CertStatus,
    pub cert_challenge_type: Option<AcmeChallengeType>,
    pub cert_not_after: Option<i64>,
    /// DNSSEC state of the last ownership answer.
    pub dnssec_status: DnssecStatus,
    /// Next automatic re-verification time (verified domains only).
    pub next_reverify_at: Option<i64>,
    /// Consecutive failed automatic re-verifications.
    pub reverify_failures: i64,
    /// Proof was lost; routing freezes at this time if proof does
    /// not return first.
    pub grace_until: Option<i64>,
    /// Routing frozen by re-verification (grace expired or bogus).
    /// Status stays `verified` — the claim is still the owner's and
    /// another token still cannot take it — but nothing routes
    /// until a fresh proof succeeds.
    pub routing_frozen_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub revoked_at: Option<i64>,
}

impl CustomDomain {
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    /// Routing is open only for a verified, non-revoked domain
    /// whose routing is not frozen by re-verification.
    pub fn routes(&self) -> bool {
        self.status == DomainStatus::Verified
            && !self.is_revoked()
            && self.routing_frozen_at.is_none()
    }

    /// Proof lost but still inside the grace period (routing open,
    /// alert state). `now` is unix seconds.
    pub fn in_grace(&self, now: i64) -> bool {
        self.status == DomainStatus::Verified
            && self.routing_frozen_at.is_none()
            && matches!(self.grace_until, Some(until) if now < until)
    }

    /// DNS record the customer must publish to prove ownership:
    /// `(record name, record type, record value)`.
    pub fn verification_record(&self, base_domain: &str) -> (String, &'static str, String) {
        match self.method {
            VerificationMethod::Txt => (
                txt_record_name(&self.domain),
                "TXT",
                txt_record_value(&self.challenge),
            ),
            VerificationMethod::Cname => (
                txt_record_name(&self.domain),
                "CNAME",
                cname_target(&self.challenge, base_domain),
            ),
        }
    }
}

pub fn txt_record_name(domain: &str) -> String {
    format!("_tunnello-verify.{domain}")
}

pub fn txt_record_value(challenge: &str) -> String {
    format!("tunnello-verify={challenge}")
}

pub fn cname_target(challenge: &str, base_domain: &str) -> String {
    format!("{challenge}.verify.{}", base_domain.trim_end_matches('.'))
}

pub fn acme_txt_record_name(domain: &str) -> String {
    format!("_acme-challenge.{domain}")
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Fresh 128-bit ownership challenge (hex). Rotated on every
/// (re-)registration so a previous owner's published record can never
/// verify a new claim.
pub fn generate_challenge() -> String {
    random_hex(16)
}

fn domain_err(msg: impl Into<String>) -> BrokerError {
    BrokerError::Store(format!("custom domain: {}", msg.into()))
}

/// Validate and normalise a customer hostname for registration.
/// `base_domain` is the broker's own tunnel base domain; the base
/// itself, its subdomains and its ancestors are all refused.
pub fn validate_custom_domain(raw: &str, base_domain: &str) -> Result<String, BrokerError> {
    let domain = normalize_hostname(raw)
        .ok_or_else(|| domain_err(format!("{raw:?} is not a valid hostname")))?;
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(domain_err(format!(
            "{domain:?} must be a full domain with at least two labels"
        )));
    }
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || tld.bytes().all(|b| b.is_ascii_digit()) {
        return Err(domain_err(format!("{domain:?} has no valid public suffix")));
    }
    if RESERVED_SUFFIXES.contains(&tld) || domain == "localhost" {
        return Err(domain_err(format!(
            "{domain:?} is a reserved/internal name and cannot be registered"
        )));
    }
    let base = base_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !base.is_empty()
        && (domain == base
            || domain.ends_with(&format!(".{base}"))
            || base.ends_with(&format!(".{domain}")))
    {
        return Err(domain_err(format!(
            "{domain:?} overlaps the broker base domain and cannot be registered"
        )));
    }
    Ok(domain)
}

/// Normalise a hostname (registration input or `Host` header value
/// without port): lowercase, one trailing dot stripped, strict label
/// rules. Returns `None` for anything malformed — wildcards, IP
/// literals, underscores, empty/overlong labels, non-ASCII (customers
/// must register the punycode `xn--` form), userinfo, paths, ports.
pub fn normalize_hostname(raw: &str) -> Option<String> {
    let host = raw.trim().to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return None;
    }
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return None;
        }
    }
    // All-numeric final label is an IP-ish literal, never a domain.
    let last = host.rsplit('.').next().unwrap_or("");
    if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(host.to_string())
}

/// Normalise a raw `Host` header value for routing: strips a valid
/// numeric port, then applies [`normalize_hostname`]. IPv6 literals,
/// userinfo (`@`), garbage ports and embedded whitespace are refused
/// (`None` → the caller answers the same generic 404 as an unknown
/// host, so probing learns nothing).
pub fn normalize_host_header(raw: &str) -> Option<String> {
    let host = raw.trim();
    if host.is_empty()
        || host.contains(['@', '/', '\\', ' ', '\t', '[', ']', '_', '*'])
        || host.chars().any(|c| c.is_control())
    {
        return None;
    }
    let host = match host.rsplit_once(':') {
        Some((name, port)) => {
            if name.contains(':') || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let port: u32 = port.parse().ok()?;
            if port == 0 || port > 65_535 {
                return None;
            }
            name
        }
        None => host,
    };
    normalize_hostname(host)
}

// ---------------------------------------------------------------------------
// DNS resolver abstraction
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    /// NXDOMAIN or no records of the asked type.
    NotFound,
    /// DNSSEC validation failed at the resolver (bogus). Distinct
    /// from a generic server failure and always fail-closed.
    Bogus,
    Timeout,
    /// Server failure / refused / malformed answer. The string is a
    /// generic code for operators, never customer data.
    Server(String),
}

impl DnsError {
    pub fn code(&self) -> &'static str {
        match self {
            DnsError::NotFound => "dns_not_found",
            DnsError::Bogus => "dnssec_bogus",
            DnsError::Timeout => "dns_timeout",
            DnsError::Server(_) => "dns_error",
        }
    }
}

impl std::fmt::Display for DnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsError::NotFound => write!(f, "no such DNS record"),
            DnsError::Bogus => write!(f, "DNSSEC validation failed (bogus)"),
            DnsError::Timeout => write!(f, "DNS lookup timed out"),
            DnsError::Server(msg) => write!(f, "DNS lookup failed: {msg}"),
        }
    }
}

/// Synchronous DNS lookups for ownership/ACME proof. Implementations
/// must be safe to call from a blocking thread; the dashboard runs
/// verification on `spawn_blocking`, never on async workers.
pub trait DnsResolver: Send + Sync {
    /// TXT record values at `name` (character-strings concatenated).
    fn txt(&self, name: &str) -> Result<Vec<String>, DnsError>;
    /// CNAME targets at `name`, normalised (lowercase, no trailing dot).
    fn cname(&self, name: &str) -> Result<Vec<String>, DnsError>;

    /// TXT values plus the DNSSEC state of the answer. The default
    /// (a resolver with no DNSSEC awareness) reports `Insecure` —
    /// never `Authenticated` — and cannot report `Bogus`.
    fn txt_dnssec(&self, name: &str) -> Result<(Vec<String>, DnssecStatus), DnsError> {
        self.txt(name).map(|v| (v, DnssecStatus::Insecure))
    }

    /// CNAME targets plus the DNSSEC state of the answer.
    fn cname_dnssec(&self, name: &str) -> Result<(Vec<String>, DnssecStatus), DnsError> {
        self.cname(name).map(|v| (v, DnssecStatus::Insecure))
    }
}

/// In-memory resolver for tests and staging. No network at all.
#[derive(Debug, Default)]
pub struct StaticResolver {
    txt: Mutex<HashMap<String, Vec<String>>>,
    cname: Mutex<HashMap<String, Vec<String>>>,
    dnssec: Mutex<HashMap<String, DnssecStatus>>,
    errors: Mutex<HashMap<String, DnsError>>,
}

fn resolver_key(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl StaticResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_txt(&self, name: &str, values: Vec<String>) {
        self.txt.lock().unwrap().insert(resolver_key(name), values);
    }

    pub fn set_cname(&self, name: &str, targets: Vec<String>) {
        self.cname.lock().unwrap().insert(
            resolver_key(name),
            targets.iter().map(|t| resolver_key(t)).collect(),
        );
    }

    /// Mock the DNSSEC state answers at `name` carry. `Bogus`
    /// makes every lookup there fail closed with
    /// [`DnsError::Bogus`], records present or not.
    pub fn set_dnssec(&self, name: &str, status: DnssecStatus) {
        self.dnssec
            .lock()
            .unwrap()
            .insert(resolver_key(name), status);
    }

    /// Mock a resolver failure at `name` (timeout, server error…)
    /// until cleared — for grace/backoff tests.
    pub fn set_error(&self, name: &str, error: DnsError) {
        self.errors
            .lock()
            .unwrap()
            .insert(resolver_key(name), error);
    }

    pub fn clear(&self, name: &str) {
        self.txt.lock().unwrap().remove(&resolver_key(name));
        self.cname.lock().unwrap().remove(&resolver_key(name));
        self.dnssec.lock().unwrap().remove(&resolver_key(name));
        self.errors.lock().unwrap().remove(&resolver_key(name));
    }

    fn gate(&self, name: &str) -> Result<DnssecStatus, DnsError> {
        if let Some(error) = self.errors.lock().unwrap().get(&resolver_key(name)) {
            return Err(error.clone());
        }
        let status = self
            .dnssec
            .lock()
            .unwrap()
            .get(&resolver_key(name))
            .copied()
            .unwrap_or(DnssecStatus::Insecure);
        if status == DnssecStatus::Bogus {
            return Err(DnsError::Bogus);
        }
        Ok(status)
    }
}

impl DnsResolver for StaticResolver {
    fn txt(&self, name: &str) -> Result<Vec<String>, DnsError> {
        self.txt_dnssec(name).map(|(values, _)| values)
    }

    fn cname(&self, name: &str) -> Result<Vec<String>, DnsError> {
        self.cname_dnssec(name).map(|(values, _)| values)
    }

    fn txt_dnssec(&self, name: &str) -> Result<(Vec<String>, DnssecStatus), DnsError> {
        let status = self.gate(name)?;
        match self.txt.lock().unwrap().get(&resolver_key(name)) {
            Some(values) if !values.is_empty() => Ok((values.clone(), status)),
            _ => Err(DnsError::NotFound),
        }
    }

    fn cname_dnssec(&self, name: &str) -> Result<(Vec<String>, DnssecStatus), DnsError> {
        let status = self.gate(name)?;
        match self.cname.lock().unwrap().get(&resolver_key(name)) {
            Some(values) if !values.is_empty() => Ok((values.clone(), status)),
            _ => Err(DnsError::NotFound),
        }
    }
}

/// Why an ownership check failed: a generic code for `last_error`
/// plus the DNSSEC state when the answer carried one (mismatch on
/// an authenticated answer is strong proof-loss evidence; bogus is
/// its own state). Never resolver internals or customer data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnershipFailure {
    pub code: &'static str,
    pub dnssec: Option<DnssecStatus>,
}

impl OwnershipFailure {
    fn from_dns(error: &DnsError) -> Self {
        OwnershipFailure {
            code: error.code(),
            dnssec: if *error == DnsError::Bogus {
                Some(DnssecStatus::Bogus)
            } else {
                None
            },
        }
    }

    /// Proof is gone or wrong (record removed / domain transferred),
    /// as opposed to a transient resolver failure where proof state
    /// is simply unknown.
    pub fn is_proof_loss(&self) -> bool {
        matches!(self.code, "dns_mismatch" | "dns_not_found")
    }

    pub fn is_bogus(&self) -> bool {
        self.code == "dnssec_bogus"
    }
}

/// Check the ownership proof for one domain record. `Ok(status)`
/// only on an exact match, carrying the answer's DNSSEC state;
/// every other outcome is a generic failure the store persists.
/// A bogus answer is never proof, even if the record would match.
pub fn check_ownership(
    resolver: &dyn DnsResolver,
    domain: &CustomDomain,
    base_domain: &str,
) -> Result<DnssecStatus, OwnershipFailure> {
    let name = txt_record_name(&domain.domain);
    match domain.method {
        VerificationMethod::Txt => {
            let expected = txt_record_value(&domain.challenge);
            match resolver.txt_dnssec(&name) {
                Ok((values, status)) => {
                    if values
                        .iter()
                        .any(|v| v.trim().trim_matches('"') == expected)
                    {
                        Ok(status)
                    } else {
                        Err(OwnershipFailure {
                            code: "dns_mismatch",
                            dnssec: Some(status),
                        })
                    }
                }
                Err(e) => Err(OwnershipFailure::from_dns(&e)),
            }
        }
        VerificationMethod::Cname => {
            let expected = cname_target(&domain.challenge, base_domain);
            match resolver.cname_dnssec(&name) {
                Ok((targets, status)) => {
                    if targets.iter().any(|t| resolver_key(t) == expected) {
                        Ok(status)
                    } else {
                        Err(OwnershipFailure {
                            code: "dns_mismatch",
                            dnssec: Some(status),
                        })
                    }
                }
                Err(e) => Err(OwnershipFailure::from_dns(&e)),
            }
        }
    }
}

/// Delay before the next automatic re-verification. After success
/// (`failures == 0`): [`REVERIFY_INTERVAL_SECS`]. After failures:
/// exponential backoff from [`REVERIFY_BACKOFF_BASE_SECS`], capped
/// at [`REVERIFY_BACKOFF_MAX_SECS`]. Both get deterministic jitter
/// of ±10% derived from the domain and failure count, so a fleet of
/// domains verified together does not stampede the resolver on the
/// same second, and the schedule is reproducible in tests (no RNG
/// state to seed or lose across restarts).
pub fn reverify_delay_secs(domain: &str, failures: i64) -> i64 {
    let base = if failures <= 0 {
        REVERIFY_INTERVAL_SECS
    } else {
        let shift = (failures - 1).clamp(0, 4) as u32;
        (REVERIFY_BACKOFF_BASE_SECS << shift).min(REVERIFY_BACKOFF_MAX_SECS)
    };
    let range = base / 10;
    let digest = Sha256::digest(format!("{domain}|{failures}").as_bytes());
    let mut seed = [0u8; 8];
    seed.copy_from_slice(&digest[..8]);
    let span = (2 * range + 1) as u64;
    let jitter = (u64::from_be_bytes(seed) % span) as i64 - range;
    base + jitter
}

// ---------------------------------------------------------------------------
// Minimal system DNS resolver (UDP stub, DNSSEC-aware — see module docs)
// ---------------------------------------------------------------------------

const DNS_TYPE_CNAME: u16 = 5;
/// Parsed answer records: (owner, type, rdata).
type DnsAnswers = Vec<(String, u16, Vec<u8>)>;
const DNS_TYPE_TXT: u16 = 16;

/// UDP stub resolver talking to one recursive server (from
/// `/etc/resolv.conf` by default). Answers are accepted only when the
/// transaction id, QR bit and question section match the query;
/// compression pointers are bounds- and loop-checked. Truncated
/// (TC) answers are an error, never silently partial (no TCP
/// fallback yet — a documented BLOCK, not a silent partial read).
///
/// DNSSEC: queries carry EDNS0 with DO=1 and CD=0, asking the
/// recursive resolver to validate. AD=1 in the answer maps to
/// [`DnssecStatus::Authenticated`]; a successful answer without AD
/// maps to [`DnssecStatus::Insecure`]. SERVFAIL is ambiguous
/// (validation failure vs. plain server failure), so it is retried
/// once with CD=1 (checking disabled): if that succeeds, validation
/// was the failure — [`DnsError::Bogus`], fail-closed, and the CD=1
/// answer itself is discarded, never used as proof. If CD=1 also
/// fails, it is a generic server error. This trusts the configured
/// resolver and the network path to it (no DoH/DoT, no local
/// chain-of-trust validation).
#[derive(Debug, Clone)]
pub struct SystemDnsResolver {
    server: SocketAddr,
    timeout: Duration,
}

impl SystemDnsResolver {
    pub fn new(server: SocketAddr) -> Self {
        Self {
            server,
            timeout: Duration::from_secs(5),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// First `nameserver` from `/etc/resolv.conf`. Errors (never a
    /// guessed public resolver) when the file has none.
    pub fn from_resolv_conf() -> Result<Self, DnsError> {
        let text = crate::capped_file::read_capped_string(
            std::path::Path::new("/etc/resolv.conf"),
            crate::capped_file::MAX_RESOLV_CONF_BYTES,
        )
        .map_err(|e| {
            DnsError::Server(crate::capped_file::capped_error_message(
                "resolv.conf",
                crate::capped_file::MAX_RESOLV_CONF_BYTES,
                &e,
            ))
        })?;
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            if parts.next() == Some("nameserver") {
                if let Some(ip) = parts.next().and_then(|v| v.parse::<IpAddr>().ok()) {
                    return Ok(Self::new(SocketAddr::new(ip, 53)));
                }
            }
        }
        Err(DnsError::Server("no nameserver in resolv.conf".to_string()))
    }

    /// One DNSSEC-aware query: DO=1/CD=0 first; SERVFAIL is
    /// disambiguated with a CD=1 retry (see type docs). Returns
    /// answers plus the validation state.
    fn query(&self, name: &str, qtype: u16) -> Result<(DnsAnswers, DnssecStatus), DnsError> {
        match self.query_once(name, qtype, false) {
            Ok((answers, authenticated)) => Ok((
                answers,
                if authenticated {
                    DnssecStatus::Authenticated
                } else {
                    DnssecStatus::Insecure
                },
            )),
            Err(QueryFailure::ServFail) => match self.query_once(name, qtype, true) {
                // Checking disabled succeeds where validation
                // failed: bogus. The CD=1 answer is proof of
                // nothing and is dropped here.
                Ok(_) | Err(QueryFailure::NotFound) => Err(DnsError::Bogus),
                Err(_) => Err(DnsError::Server("DNS server returned SERVFAIL".to_string())),
            },
            Err(QueryFailure::NotFound) => Err(DnsError::NotFound),
            Err(QueryFailure::Dns(e)) => Err(e),
        }
    }

    fn query_once(
        &self,
        name: &str,
        qtype: u16,
        checking_disabled: bool,
    ) -> Result<(DnsAnswers, bool), QueryFailure> {
        let name = resolver_key(name);
        let mut id_bytes = [0u8; 2];
        OsRng.fill_bytes(&mut id_bytes);
        let id = u16::from_be_bytes(id_bytes);
        let packet = build_dns_query(id, &name, qtype, checking_disabled)
            .ok_or_else(|| QueryFailure::Dns(DnsError::Server("invalid query name".to_string())))?;
        let bind: SocketAddr = if self.server.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "127.0.0.1:0".parse().unwrap()
        };
        let socket = UdpSocket::bind(bind).map_err(|e| {
            QueryFailure::Dns(DnsError::Server(format!("cannot open UDP socket: {e}")))
        })?;
        socket.connect(self.server).map_err(|e| {
            QueryFailure::Dns(DnsError::Server(format!("cannot reach DNS server: {e}")))
        })?;
        socket.set_read_timeout(Some(self.timeout)).map_err(|e| {
            QueryFailure::Dns(DnsError::Server(format!("cannot set DNS timeout: {e}")))
        })?;
        socket.send(&packet).map_err(|e| {
            QueryFailure::Dns(DnsError::Server(format!("cannot send DNS query: {e}")))
        })?;
        // Ignore stray/spoofed packets (wrong id or question) until
        // the deadline; only a matching answer is ever parsed.
        let deadline = std::time::Instant::now() + self.timeout;
        // DNSSEC answers carry RRSIGs; size for the EDNS buffer we
        // advertise (4096) with headroom.
        let mut buf = [0u8; 8192];
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(QueryFailure::Dns(DnsError::Timeout));
            }
            let _ = socket.set_read_timeout(Some(remaining));
            match socket.recv(&mut buf) {
                Ok(n) => match parse_dns_answers(&buf[..n], id, &name, qtype) {
                    Ok(parsed) => return Ok(parsed),
                    Err(ParseOutcome::Ignore) => continue,
                    Err(ParseOutcome::ServFail) => return Err(QueryFailure::ServFail),
                    Err(ParseOutcome::NotFound) => return Err(QueryFailure::NotFound),
                    Err(ParseOutcome::Fail(e)) => return Err(QueryFailure::Dns(e)),
                },
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err(QueryFailure::Dns(DnsError::Timeout))
                }
                Err(e) => {
                    return Err(QueryFailure::Dns(DnsError::Server(format!(
                        "cannot read DNS answer: {e}"
                    ))))
                }
            }
        }
    }
}

enum QueryFailure {
    ServFail,
    NotFound,
    Dns(DnsError),
}

impl DnsResolver for SystemDnsResolver {
    fn txt(&self, name: &str) -> Result<Vec<String>, DnsError> {
        self.txt_dnssec(name).map(|(values, _)| values)
    }

    fn cname(&self, name: &str) -> Result<Vec<String>, DnsError> {
        self.cname_dnssec(name).map(|(values, _)| values)
    }

    fn txt_dnssec(&self, name: &str) -> Result<(Vec<String>, DnssecStatus), DnsError> {
        // Follow a CNAME alias at the queried name (max 3 hops), the
        // way a recursive resolver would surface the TXT set. The
        // reported DNSSEC state is the weakest hop.
        let mut current = resolver_key(name);
        let mut status = DnssecStatus::Authenticated;
        for _ in 0..=3 {
            let (answers, hop) = self.query(&current, DNS_TYPE_TXT)?;
            status = status.weakest(hop);
            let mut values = Vec::new();
            let mut alias: Option<String> = None;
            for (owner, rtype, rdata) in &answers {
                if *rtype == DNS_TYPE_TXT && *owner == current {
                    if let Some(value) = decode_txt_rdata(rdata) {
                        values.push(value);
                    }
                } else if *rtype == DNS_TYPE_CNAME && *owner == current {
                    alias = decode_name_rdata(rdata);
                }
            }
            if !values.is_empty() {
                return Ok((values, status));
            }
            match alias {
                Some(target) if target != current => current = target,
                _ => return Err(DnsError::NotFound),
            }
        }
        Err(DnsError::Server("CNAME chain too long".to_string()))
    }

    fn cname_dnssec(&self, name: &str) -> Result<(Vec<String>, DnssecStatus), DnsError> {
        let current = resolver_key(name);
        let (answers, status) = self.query(&current, DNS_TYPE_CNAME)?;
        let targets: Vec<String> = answers
            .iter()
            .filter(|(owner, rtype, _)| *rtype == DNS_TYPE_CNAME && *owner == current)
            .filter_map(|(_, _, rdata)| decode_name_rdata(rdata))
            .collect();
        if targets.is_empty() {
            Err(DnsError::NotFound)
        } else {
            Ok((targets, status))
        }
    }
}

fn build_dns_query(id: u16, name: &str, qtype: u16, checking_disabled: bool) -> Option<Vec<u8>> {
    let mut packet = Vec::with_capacity(80);
    packet.extend_from_slice(&id.to_be_bytes());
    // RD=1 always; CD=1 only for the bogus-disambiguation retry.
    let flags: u16 = if checking_disabled { 0x0110 } else { 0x0100 };
    packet.extend_from_slice(&flags.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    packet.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT (EDNS OPT)
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // IN
                                                   // EDNS0 OPT: root name, type 41, UDP size 4096, TTL carries the
                                                   // DO bit (DNSSEC OK) so the resolver validates and sets AD.
    packet.push(0);
    packet.extend_from_slice(&41u16.to_be_bytes());
    packet.extend_from_slice(&4096u16.to_be_bytes());
    packet.extend_from_slice(&0x0000_8000u32.to_be_bytes()); // DO=1
    packet.extend_from_slice(&0u16.to_be_bytes()); // RDLEN
    Some(packet)
}

enum ParseOutcome {
    /// Not our answer (wrong id/question): keep waiting.
    Ignore,
    ServFail,
    NotFound,
    Fail(DnsError),
}

/// Parse the answer section, returning `(owner, type, rdata)` with
/// rdata names pre-decoded for CNAME (stored as label bytes) — TXT
/// rdata is returned raw for [`decode_txt_rdata`].
/// Returns answers plus the AD (authenticated data) bit.
fn parse_dns_answers(
    packet: &[u8],
    expect_id: u16,
    expect_name: &str,
    expect_qtype: u16,
) -> Result<(DnsAnswers, bool), ParseOutcome> {
    let fail = |msg: &str| ParseOutcome::Fail(DnsError::Server(msg.to_string()));
    if packet.len() < 12 {
        return Err(ParseOutcome::Ignore);
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    if id != expect_id {
        return Err(ParseOutcome::Ignore);
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err(ParseOutcome::Ignore); // not a response
    }
    if flags & 0x0200 != 0 {
        return Err(fail("DNS answer truncated (TC); refusing partial answer"));
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let nscount = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    let mut offset = 12usize;
    // Question section must echo our query exactly.
    if qdcount != 1 {
        return Err(ParseOutcome::Ignore);
    }
    let (qname, next) = read_dns_name(packet, offset).ok_or_else(|| fail("malformed question"))?;
    offset = next;
    if offset + 4 > packet.len() {
        return Err(fail("malformed question"));
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    offset += 4;
    if qname != expect_name || qtype != expect_qtype {
        return Err(ParseOutcome::Ignore);
    }
    let rcode = flags & 0x000f;
    if rcode == 3 {
        return Err(ParseOutcome::NotFound);
    }
    if rcode == 2 {
        return Err(ParseOutcome::ServFail);
    }
    if rcode != 0 {
        return Err(fail(&format!("DNS server returned rcode {rcode}")));
    }
    let authenticated = flags & 0x0020 != 0; // AD bit
    let mut answers = Vec::new();
    for _ in 0..ancount {
        let (owner, next) =
            read_dns_name(packet, offset).ok_or_else(|| fail("malformed answer name"))?;
        offset = next;
        if offset + 10 > packet.len() {
            return Err(fail("malformed answer header"));
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rdlen = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlen > packet.len() {
            return Err(fail("malformed answer rdata"));
        }
        let rdata = &packet[offset..offset + rdlen];
        let stored = if rtype == DNS_TYPE_CNAME {
            // Decode now, while compression pointers still resolve.
            match read_dns_name(packet, offset) {
                Some((target, _)) => target.into_bytes(),
                None => return Err(fail("malformed CNAME target")),
            }
        } else {
            rdata.to_vec()
        };
        answers.push((owner, rtype, stored));
        offset += rdlen;
    }
    // Extended rcode lives in the OPT record's TTL (RFC 6891): a
    // BADVERS-style answer has header rcode 0 and must not be read
    // as an empty/proof-loss answer — it is a resolver failure
    // (transient), never evidence about the domain (lab.5 pentest).
    for section in 0..2 {
        let count = if section == 0 { nscount } else { arcount };
        for _ in 0..count {
            let (_owner, next) =
                read_dns_name(packet, offset).ok_or_else(|| fail("malformed extra name"))?;
            offset = next;
            if offset + 10 > packet.len() {
                return Err(fail("malformed extra header"));
            }
            let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
            let ttl = u32::from_be_bytes([
                packet[offset + 4],
                packet[offset + 5],
                packet[offset + 6],
                packet[offset + 7],
            ]);
            let rdlen = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
            offset += 10;
            if offset + rdlen > packet.len() {
                return Err(fail("malformed extra rdata"));
            }
            if rtype == 41 && ttl >> 24 != 0 {
                return Err(fail("DNS server returned extended rcode (e.g. BADVERS)"));
            }
            offset += rdlen;
        }
    }
    Ok((answers, authenticated))
}

/// Read a (possibly compressed) DNS name at `offset`. Returns the
/// normalised name and the offset just past the name in the original
/// stream (past the first pointer, if any). Pointer loops and
/// out-of-bounds jumps are refused.
fn read_dns_name(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut end: Option<usize> = None;
    let mut jumps = 0usize;
    loop {
        let len = *packet.get(offset)? as usize;
        if len == 0 {
            if end.is_none() {
                end = Some(offset + 1);
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            let second = *packet.get(offset + 1)? as usize;
            let pointer = ((len & 0x3f) << 8) | second;
            if pointer >= packet.len() {
                return None;
            }
            if end.is_none() {
                end = Some(offset + 2);
            }
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            offset = pointer;
            continue;
        }
        if len > 63 {
            return None;
        }
        let start = offset + 1;
        let stop = start.checked_add(len)?;
        let label = packet.get(start..stop)?;
        if !label.iter().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        if labels.iter().map(|l| l.len() + 1).sum::<usize>() > 255 {
            return None;
        }
        offset = stop;
    }
    Some((labels.join("."), end.unwrap_or(offset)))
}

fn decode_txt_rdata(rdata: &[u8]) -> Option<String> {
    let mut out = String::new();
    let mut offset = 0usize;
    while offset < rdata.len() {
        let len = rdata[offset] as usize;
        offset += 1;
        let chunk = rdata.get(offset..offset + len)?;
        out.push_str(&String::from_utf8_lossy(chunk));
        offset += len;
    }
    Some(out)
}

fn decode_name_rdata(rdata: &[u8]) -> Option<String> {
    // CNAME rdata was pre-decoded to plain text by the parser.
    let text = String::from_utf8(rdata.to_vec()).ok()?;
    Some(resolver_key(&text))
}

// ---------------------------------------------------------------------------
// Mock ACME issuer (challenge shapes real, issuance fake — see docs)
// ---------------------------------------------------------------------------

/// One in-flight mock ACME challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AcmeChallenge {
    pub domain: String,
    pub challenge_type: AcmeChallengeType,
    pub token: String,
    pub key_authorization: String,
    /// For DNS-01: TXT record name/value the customer publishes.
    pub txt_name: String,
    pub txt_value: String,
    pub expires_at: i64,
}

fn base64url(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Mint a mock challenge. The key authorization follows the RFC 8555
/// shape (`token.thumbprint`) but the thumbprint is a fixed mock
/// account value — no real ACME account exists in this build.
pub fn new_acme_challenge(domain: &str, challenge_type: AcmeChallengeType) -> AcmeChallenge {
    let token = base64url(&{
        let mut buf = [0u8; 32];
        OsRng.fill_bytes(&mut buf);
        buf
    });
    let thumbprint = base64url(&Sha256::digest(b"tunnello-mock-acme-account"));
    let key_authorization = format!("{token}.{thumbprint}");
    let txt_value = base64url(&Sha256::digest(key_authorization.as_bytes()));
    AcmeChallenge {
        domain: domain.to_string(),
        challenge_type,
        token,
        key_authorization,
        txt_name: acme_txt_record_name(domain),
        txt_value,
        expires_at: now_unix_secs() + ACME_CHALLENGE_TTL_SECS,
    }
}

/// Fetches an HTTP-01 challenge response for validation. The mock
/// issuer only ever calls an injected fetcher — this build contains
/// no code path that fetches a real customer domain for ACME.
pub trait AcmeHttpFetcher: Send + Sync {
    /// GET `http://<domain><path>` semantics, returning the body.
    /// Implementations decide the actual transport (tests point it at
    /// the broker's loopback HTTP listener with the bound `Host`).
    fn fetch(&self, domain: &str, path: &str) -> Result<String, String>;
}

/// Validate a mock challenge: DNS-01 via the resolver, HTTP-01 via
/// the injected fetcher (absent fetcher = honest failure, never a
/// silent pass).
pub fn check_acme_challenge(
    challenge: &AcmeChallenge,
    resolver: &dyn DnsResolver,
    fetcher: Option<&dyn AcmeHttpFetcher>,
) -> Result<(), &'static str> {
    if now_unix_secs() >= challenge.expires_at {
        return Err("acme_challenge_expired");
    }
    match challenge.challenge_type {
        // DNS-01 goes through the DNSSEC-aware path: a bogus answer
        // fails closed (`dnssec_bogus`) instead of counting as proof.
        AcmeChallengeType::Dns01 => match resolver.txt_dnssec(&challenge.txt_name) {
            Ok((values, _status)) => {
                if values
                    .iter()
                    .any(|v| v.trim().trim_matches('"') == challenge.txt_value)
                {
                    Ok(())
                } else {
                    Err("acme_dns_mismatch")
                }
            }
            Err(e) => Err(e.code()),
        },
        AcmeChallengeType::Http01 => {
            let Some(fetcher) = fetcher else {
                return Err("acme_http_fetcher_not_configured");
            };
            let path = format!("/.well-known/acme-challenge/{}", challenge.token);
            match fetcher.fetch(&challenge.domain, &path) {
                Ok(body) if body.trim() == challenge.key_authorization => Ok(()),
                Ok(_) => Err("acme_http_mismatch"),
                Err(_) => Err("acme_http_fetch_failed"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_normalises_and_accepts_customer_domains() {
        assert_eq!(
            validate_custom_domain("Shop.Example.COM.", "tunnels.example.net").unwrap(),
            "shop.example.com"
        );
        assert_eq!(
            validate_custom_domain("xn--bcher-kva.com", "tunnels.example.net").unwrap(),
            "xn--bcher-kva.com"
        );
        assert_eq!(
            validate_custom_domain("a.b.c.example.co.uk", "tunnels.example.net").unwrap(),
            "a.b.c.example.co.uk"
        );
    }

    #[test]
    fn validate_refuses_reserved_internal_and_base_overlap() {
        for bad in [
            "localhost",
            "foo.localhost",
            "printer.local",
            "db.internal",
            "host.corp",
            "x.onion",
            "shop.example",
            "shop.test",
            "shop.invalid",
            "1.2.3.4.in-addr.arpa",
            "tunnels.example.net",
            "shop.tunnels.example.net",
            "example.net", // ancestor of the base domain
        ] {
            assert!(
                validate_custom_domain(bad, "tunnels.example.net").is_err(),
                "{bad} must be refused"
            );
        }
    }

    #[test]
    fn validate_refuses_malformed_names() {
        for bad in [
            "*.example.com",
            "shop_example.com",
            "192.168.0.1",
            "example",
            "-shop.example.com",
            "shop-.example.com",
            "shop..example.com",
            "https://shop.example.com",
            "shop.example.com:8080",
            "shop.example.com/path",
            "user@shop.example.com",
            "bücher.example.com",
            "shop.123",
            "",
            "a".repeat(64).as_str(),
        ] {
            let candidate = if bad.len() == 64 {
                format!("{bad}.example.com")
            } else {
                bad.to_string()
            };
            assert!(
                validate_custom_domain(&candidate, "tunnels.example.net").is_err(),
                "{candidate:?} must be refused"
            );
        }
    }

    #[test]
    fn host_header_normalisation_blocks_spoof_shapes() {
        assert_eq!(
            normalize_host_header("Shop.Example.com:8080").as_deref(),
            Some("shop.example.com")
        );
        assert_eq!(
            normalize_host_header("shop.example.com.").as_deref(),
            Some("shop.example.com")
        );
        for bad in [
            "shop.example.com@evil.example",
            "evil.example@shop.example.com",
            "shop_example.com",
            "shop.example.com:abc",
            "shop.example.com:0",
            "shop.example.com:99999",
            "shop.example.com:",
            "[::1]:8080",
            "shop.example.com/path",
            "shop .example.com",
            "*.example.com",
            "",
        ] {
            assert_eq!(normalize_host_header(bad), None, "{bad:?} must be refused");
        }
    }

    #[test]
    fn static_resolver_ownership_txt_and_cname() {
        let resolver = StaticResolver::new();
        let mut record = CustomDomain {
            domain: "shop.example.com".into(),
            token_id: "tok-a".into(),
            status: DomainStatus::Pending,
            method: VerificationMethod::Txt,
            challenge: "abc123".into(),
            verified_at: None,
            last_checked_at: None,
            last_error: None,
            cert_status: CertStatus::None,
            cert_challenge_type: None,
            cert_not_after: None,
            dnssec_status: DnssecStatus::Unknown,
            next_reverify_at: None,
            reverify_failures: 0,
            grace_until: None,
            routing_frozen_at: None,
            created_at: 0,
            updated_at: 0,
            revoked_at: None,
        };
        let failure = check_ownership(&resolver, &record, "tunnels.example.net").unwrap_err();
        assert_eq!(failure.code, "dns_not_found");
        assert!(failure.is_proof_loss());
        resolver.set_txt(
            "_tunnello-verify.shop.example.com",
            vec!["tunnello-verify=wrong".into()],
        );
        let failure = check_ownership(&resolver, &record, "tunnels.example.net").unwrap_err();
        assert_eq!(failure.code, "dns_mismatch");
        assert_eq!(failure.dnssec, Some(DnssecStatus::Insecure));
        resolver.set_txt(
            "_tunnello-verify.shop.example.com",
            vec!["some-other-txt".into(), "tunnello-verify=abc123".into()],
        );
        assert_eq!(
            check_ownership(&resolver, &record, "tunnels.example.net"),
            Ok(DnssecStatus::Insecure)
        );
        // Authenticated answer is reported as such…
        resolver.set_dnssec(
            "_tunnello-verify.shop.example.com",
            DnssecStatus::Authenticated,
        );
        assert_eq!(
            check_ownership(&resolver, &record, "tunnels.example.net"),
            Ok(DnssecStatus::Authenticated)
        );
        // …and bogus fails closed even though the record matches.
        resolver.set_dnssec("_tunnello-verify.shop.example.com", DnssecStatus::Bogus);
        let failure = check_ownership(&resolver, &record, "tunnels.example.net").unwrap_err();
        assert_eq!(failure.code, "dnssec_bogus");
        assert!(failure.is_bogus());
        assert!(!failure.is_proof_loss());
        resolver.set_dnssec("_tunnello-verify.shop.example.com", DnssecStatus::Insecure);
        record.method = VerificationMethod::Cname;
        resolver.set_cname(
            "_tunnello-verify.shop.example.com",
            vec!["ABC123.verify.tunnels.example.net.".into()],
        );
        assert_eq!(
            check_ownership(&resolver, &record, "tunnels.example.net"),
            Ok(DnssecStatus::Insecure)
        );
        // Transient resolver failure is not proof loss.
        resolver.set_error("_tunnello-verify.shop.example.com", DnsError::Timeout);
        let failure = check_ownership(&resolver, &record, "tunnels.example.net").unwrap_err();
        assert_eq!(failure.code, "dns_timeout");
        assert!(!failure.is_proof_loss());
    }

    #[test]
    fn reverify_schedule_backoff_jitter_bounds() {
        // Success interval ±10% jitter, deterministic per domain.
        for domain in ["a.example.com", "b.example.com", "shop.example.co.uk"] {
            let delay = reverify_delay_secs(domain, 0);
            assert!(
                (REVERIFY_INTERVAL_SECS * 9 / 10..=REVERIFY_INTERVAL_SECS * 11 / 10)
                    .contains(&delay),
                "{domain} delay {delay} outside jitter bounds"
            );
            assert_eq!(delay, reverify_delay_secs(domain, 0), "deterministic");
        }
        // Jitter actually spreads domains (not all the same second).
        let delays: std::collections::HashSet<i64> = (0..32)
            .map(|i| reverify_delay_secs(&format!("d{i}.example.com"), 0))
            .collect();
        assert!(delays.len() > 8, "jitter spread too narrow: {delays:?}");
        // Backoff doubles and caps.
        let base = |f: i64| reverify_delay_secs("a.example.com", f);
        assert!(
            (REVERIFY_BACKOFF_BASE_SECS * 9 / 10..=REVERIFY_BACKOFF_BASE_SECS * 11 / 10)
                .contains(&base(1))
        );
        assert!(base(2) > base(1) && base(3) > base(2) && base(4) > base(3));
        for f in [5, 6, 20, 1_000] {
            assert!(
                (REVERIFY_BACKOFF_MAX_SECS * 9 / 10..=REVERIFY_BACKOFF_MAX_SECS * 11 / 10)
                    .contains(&base(f)),
                "failure {f} must cap at backoff max"
            );
        }
    }

    #[test]
    fn acme_mock_challenge_shapes_and_dns01_check() {
        let challenge = new_acme_challenge("shop.example.com", AcmeChallengeType::Dns01);
        assert_eq!(challenge.txt_name, "_acme-challenge.shop.example.com");
        assert!(challenge.key_authorization.starts_with(&challenge.token));
        assert!(!challenge.txt_value.is_empty());
        let resolver = StaticResolver::new();
        assert!(check_acme_challenge(&challenge, &resolver, None).is_err());
        resolver.set_txt(&challenge.txt_name, vec![challenge.txt_value.clone()]);
        assert_eq!(check_acme_challenge(&challenge, &resolver, None), Ok(()));
        // Bogus DNS-01 answer fails closed even with the right TXT.
        resolver.set_dnssec(&challenge.txt_name, DnssecStatus::Bogus);
        assert_eq!(
            check_acme_challenge(&challenge, &resolver, None),
            Err("dnssec_bogus")
        );
        resolver.set_dnssec(&challenge.txt_name, DnssecStatus::Authenticated);
        assert_eq!(check_acme_challenge(&challenge, &resolver, None), Ok(()));
        // HTTP-01 without a fetcher is an honest failure, never a pass.
        let http = new_acme_challenge("shop.example.com", AcmeChallengeType::Http01);
        assert_eq!(
            check_acme_challenge(&http, &resolver, None),
            Err("acme_http_fetcher_not_configured")
        );
    }

    /// Fake UDP DNS server on loopback: answers TXT/CNAME queries
    /// for one name, NXDOMAIN otherwise, and first sends a spoofed
    /// packet with a wrong transaction id that the resolver must
    /// ignore. `mode` selects the DNSSEC behaviour:
    /// - "insecure": plain answer, AD=0.
    /// - "authenticated": answer with AD=1.
    /// - "bogus": SERVFAIL unless the query has CD=1, then answer.
    /// - "servfail": SERVFAIL always.
    ///   Records every query's (flags, EDNS DO bit) for assertions.
    type SeenQueries = std::sync::Arc<Mutex<Vec<(u16, bool)>>>;

    fn fake_dns_server(mode: &'static str) -> (SocketAddr, SeenQueries) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let seen_thread = seen.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf) else {
                    return;
                };
                let query = &buf[..n];
                if query.len() < 12 {
                    continue;
                }
                let id = u16::from_be_bytes([query[0], query[1]]);
                let qflags = u16::from_be_bytes([query[2], query[3]]);
                let (qname, qend) = match read_dns_name(query, 12) {
                    Some(v) => v,
                    None => continue,
                };
                let qtype = u16::from_be_bytes([query[qend], query[qend + 1]]);
                let question = &query[12..qend + 4];
                // EDNS OPT after the question: root(1)+type(2)+
                // class(2)+ttl(4); DO is TTL bit 15 (third TTL byte).
                let do_bit = query.len() >= qend + 4 + 9
                    && query[qend + 4] == 0
                    && u16::from_be_bytes([query[qend + 5], query[qend + 6]]) == 41
                    && query[qend + 11] & 0x80 != 0;
                seen_thread.lock().unwrap().push((qflags, do_bit));
                let known = qname == "_tunnello-verify.shop.example.com";
                let cd = qflags & 0x0010 != 0;
                let servfail = mode == "servfail" || (mode == "bogus" && !cd);
                let mut response = Vec::new();
                response.extend_from_slice(&id.to_be_bytes());
                let flags: u16 = if servfail {
                    0x8182 // SERVFAIL
                } else if !known {
                    0x8183 // NXDOMAIN
                } else if mode == "authenticated" {
                    0x81a0 // QR RD RA AD
                } else {
                    0x8180
                };
                response.extend_from_slice(&flags.to_be_bytes());
                response.extend_from_slice(&1u16.to_be_bytes());
                let answers = known && !servfail;
                response.extend_from_slice(&(answers as u16).to_be_bytes());
                response.extend_from_slice(&0u16.to_be_bytes());
                response.extend_from_slice(&0u16.to_be_bytes());
                response.extend_from_slice(question);
                if answers {
                    response.extend_from_slice(&[0xc0, 0x0c]); // name pointer
                    response.extend_from_slice(&qtype.to_be_bytes());
                    response.extend_from_slice(&1u16.to_be_bytes());
                    response.extend_from_slice(&60u32.to_be_bytes());
                    let rdata: Vec<u8> = match qtype {
                        DNS_TYPE_TXT => {
                            let value = b"tunnello-verify=abc123";
                            let mut r = vec![value.len() as u8];
                            r.extend_from_slice(value);
                            r
                        }
                        DNS_TYPE_CNAME => {
                            let mut r = Vec::new();
                            for label in "abc123.verify.tunnels.example.net".split('.') {
                                r.push(label.len() as u8);
                                r.extend_from_slice(label.as_bytes());
                            }
                            r.push(0);
                            r
                        }
                        _ => Vec::new(),
                    };
                    response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    response.extend_from_slice(&rdata);
                }
                // Spoof first: same shape, wrong transaction id.
                let mut spoof = response.clone();
                spoof[0] ^= 0xff;
                spoof[1] ^= 0xff;
                let _ = socket.send_to(&spoof, peer);
                let _ = socket.send_to(&response, peer);
            }
        });
        (addr, seen)
    }

    #[test]
    fn parse_rejects_extended_rcode_badvers() {
        // Header rcode 0 + OPT extended rcode 1 (BADVERS): must be a
        // resolver failure, not an empty answer read as proof loss.
        let name = "_tunnello-verify.shop.example.com";
        let mut packet = Vec::new();
        packet.extend_from_slice(&7u16.to_be_bytes()); // id
        packet.extend_from_slice(&0x8180u16.to_be_bytes()); // QR RD RA, rcode 0
        packet.extend_from_slice(&1u16.to_be_bytes()); // qd
        packet.extend_from_slice(&0u16.to_be_bytes()); // an
        packet.extend_from_slice(&0u16.to_be_bytes()); // ns
        packet.extend_from_slice(&1u16.to_be_bytes()); // ar (OPT)
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&DNS_TYPE_TXT.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.push(0); // OPT root name
        packet.extend_from_slice(&41u16.to_be_bytes());
        packet.extend_from_slice(&4096u16.to_be_bytes());
        packet.extend_from_slice(&0x0100_0000u32.to_be_bytes()); // ext rcode 1
        packet.extend_from_slice(&0u16.to_be_bytes());
        match parse_dns_answers(&packet, 7, name, DNS_TYPE_TXT) {
            Err(ParseOutcome::Fail(DnsError::Server(msg))) => {
                assert!(msg.contains("extended rcode"), "{msg}")
            }
            _ => panic!("BADVERS must fail as resolver error"),
        }
    }

    #[test]
    fn system_resolver_against_fake_dns_server() {
        let (server, seen) = fake_dns_server("insecure");
        let resolver = SystemDnsResolver::new(server).with_timeout(Duration::from_secs(3));
        assert_eq!(
            resolver
                .txt_dnssec("_tunnello-verify.shop.example.com")
                .unwrap(),
            (
                vec!["tunnello-verify=abc123".to_string()],
                DnssecStatus::Insecure
            )
        );
        assert_eq!(
            resolver.cname("_tunnello-verify.shop.example.com").unwrap(),
            vec!["abc123.verify.tunnels.example.net".to_string()]
        );
        assert_eq!(
            resolver.txt("_tunnello-verify.other.example.com"),
            Err(DnsError::NotFound)
        );
        // Every query asked for validation: RD=1, CD=0, EDNS DO=1.
        let seen = seen.lock().unwrap();
        assert!(!seen.is_empty());
        for (flags, do_bit) in seen.iter() {
            assert_eq!(flags & 0x0110, 0x0100, "RD set, CD clear: {flags:#x}");
            assert!(do_bit, "EDNS DO bit must be set");
        }
    }

    #[test]
    fn system_resolver_dnssec_authenticated_bogus_and_servfail() {
        // AD bit => authenticated.
        let (server, _) = fake_dns_server("authenticated");
        let resolver = SystemDnsResolver::new(server).with_timeout(Duration::from_secs(3));
        let (values, status) = resolver
            .txt_dnssec("_tunnello-verify.shop.example.com")
            .unwrap();
        assert_eq!(values, vec!["tunnello-verify=abc123".to_string()]);
        assert_eq!(status, DnssecStatus::Authenticated);

        // SERVFAIL with CD=0 that succeeds with CD=1 => bogus,
        // fail-closed; the CD=1 answer is never returned as proof.
        let (server, seen) = fake_dns_server("bogus");
        let resolver = SystemDnsResolver::new(server).with_timeout(Duration::from_secs(3));
        assert_eq!(
            resolver.txt_dnssec("_tunnello-verify.shop.example.com"),
            Err(DnsError::Bogus)
        );
        assert_eq!(
            resolver.txt("_tunnello-verify.shop.example.com"),
            Err(DnsError::Bogus)
        );
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter().any(|(flags, _)| flags & 0x0010 != 0),
            "bogus detection must retry with CD=1: {seen:?}"
        );

        // SERVFAIL even with CD=1 => generic server error, not bogus.
        let (server, _) = fake_dns_server("servfail");
        let resolver = SystemDnsResolver::new(server).with_timeout(Duration::from_secs(3));
        match resolver.txt_dnssec("_tunnello-verify.shop.example.com") {
            Err(DnsError::Server(_)) => {}
            other => panic!("expected generic server error, got {other:?}"),
        }
    }
}
