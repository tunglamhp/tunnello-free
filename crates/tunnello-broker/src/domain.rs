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
//!   minimal UDP resolver that validates transaction id, question and
//!   compression pointers. It does **not** validate DNSSEC and does
//!   not use DoH/DoT — a spoofed answer from the network path could
//!   fake ownership proof, which is one reason custom domains are not
//!   production-ready yet (see `docs/custom-domain.md`).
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
    pub created_at: i64,
    pub updated_at: i64,
    pub revoked_at: Option<i64>,
}

impl CustomDomain {
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    /// Routing is open only for a verified, non-revoked domain.
    pub fn routes(&self) -> bool {
        self.status == DomainStatus::Verified && !self.is_revoked()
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
    Timeout,
    /// Server failure / refused / malformed answer. The string is a
    /// generic code for operators, never customer data.
    Server(String),
}

impl DnsError {
    pub fn code(&self) -> &'static str {
        match self {
            DnsError::NotFound => "dns_not_found",
            DnsError::Timeout => "dns_timeout",
            DnsError::Server(_) => "dns_error",
        }
    }
}

impl std::fmt::Display for DnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsError::NotFound => write!(f, "no such DNS record"),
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
}

/// In-memory resolver for tests and staging. No network at all.
#[derive(Debug, Default)]
pub struct StaticResolver {
    txt: Mutex<HashMap<String, Vec<String>>>,
    cname: Mutex<HashMap<String, Vec<String>>>,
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

    pub fn clear(&self, name: &str) {
        self.txt.lock().unwrap().remove(&resolver_key(name));
        self.cname.lock().unwrap().remove(&resolver_key(name));
    }
}

impl DnsResolver for StaticResolver {
    fn txt(&self, name: &str) -> Result<Vec<String>, DnsError> {
        match self.txt.lock().unwrap().get(&resolver_key(name)) {
            Some(values) if !values.is_empty() => Ok(values.clone()),
            _ => Err(DnsError::NotFound),
        }
    }

    fn cname(&self, name: &str) -> Result<Vec<String>, DnsError> {
        match self.cname.lock().unwrap().get(&resolver_key(name)) {
            Some(values) if !values.is_empty() => Ok(values.clone()),
            _ => Err(DnsError::NotFound),
        }
    }
}

/// Check the ownership proof for one domain record. `Ok(())` only on
/// an exact match; every other outcome is a generic failure code the
/// store persists as `last_error`.
pub fn check_ownership(
    resolver: &dyn DnsResolver,
    domain: &CustomDomain,
    base_domain: &str,
) -> Result<(), &'static str> {
    let name = txt_record_name(&domain.domain);
    match domain.method {
        VerificationMethod::Txt => {
            let expected = txt_record_value(&domain.challenge);
            match resolver.txt(&name) {
                Ok(values) => {
                    if values
                        .iter()
                        .any(|v| v.trim().trim_matches('"') == expected)
                    {
                        Ok(())
                    } else {
                        Err("dns_mismatch")
                    }
                }
                Err(e) => Err(e.code()),
            }
        }
        VerificationMethod::Cname => {
            let expected = cname_target(&domain.challenge, base_domain);
            match resolver.cname(&name) {
                Ok(targets) => {
                    if targets.iter().any(|t| resolver_key(t) == expected) {
                        Ok(())
                    } else {
                        Err("dns_mismatch")
                    }
                }
                Err(e) => Err(e.code()),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal system DNS resolver (UDP, no DNSSEC — see module docs)
// ---------------------------------------------------------------------------

const DNS_TYPE_CNAME: u16 = 5;
const DNS_TYPE_TXT: u16 = 16;

/// UDP resolver talking to one recursive server (from
/// `/etc/resolv.conf` by default). Answers are accepted only when the
/// transaction id, QR bit and question section match the query;
/// compression pointers are bounds- and loop-checked. Truncated
/// (TC) answers are an error, never silently partial.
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
        let text = std::fs::read_to_string("/etc/resolv.conf")
            .map_err(|e| DnsError::Server(format!("cannot read resolv.conf: {e}")))?;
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

    fn query(&self, name: &str, qtype: u16) -> Result<Vec<(String, u16, Vec<u8>)>, DnsError> {
        let name = resolver_key(name);
        let mut id_bytes = [0u8; 2];
        OsRng.fill_bytes(&mut id_bytes);
        let id = u16::from_be_bytes(id_bytes);
        let packet = build_dns_query(id, &name, qtype)
            .ok_or_else(|| DnsError::Server("invalid query name".to_string()))?;
        let bind: SocketAddr = if self.server.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "127.0.0.1:0".parse().unwrap()
        };
        let socket = UdpSocket::bind(bind)
            .map_err(|e| DnsError::Server(format!("cannot open UDP socket: {e}")))?;
        socket
            .connect(self.server)
            .map_err(|e| DnsError::Server(format!("cannot reach DNS server: {e}")))?;
        socket
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| DnsError::Server(format!("cannot set DNS timeout: {e}")))?;
        socket
            .send(&packet)
            .map_err(|e| DnsError::Server(format!("cannot send DNS query: {e}")))?;
        // Ignore stray/spoofed packets (wrong id or question) until
        // the deadline; only a matching answer is ever parsed.
        let deadline = std::time::Instant::now() + self.timeout;
        let mut buf = [0u8; 4096];
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(DnsError::Timeout);
            }
            let _ = socket.set_read_timeout(Some(remaining));
            match socket.recv(&mut buf) {
                Ok(n) => match parse_dns_answers(&buf[..n], id, &name, qtype) {
                    Ok(answers) => return Ok(answers),
                    Err(ParseOutcome::Ignore) => continue,
                    Err(ParseOutcome::Fail(e)) => return Err(e),
                },
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err(DnsError::Timeout)
                }
                Err(e) => return Err(DnsError::Server(format!("cannot read DNS answer: {e}"))),
            }
        }
    }
}

impl DnsResolver for SystemDnsResolver {
    fn txt(&self, name: &str) -> Result<Vec<String>, DnsError> {
        // Follow a CNAME alias at the queried name (max 3 hops), the
        // way a recursive resolver would surface the TXT set.
        let mut current = resolver_key(name);
        for _ in 0..=3 {
            let answers = self.query(&current, DNS_TYPE_TXT)?;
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
                return Ok(values);
            }
            match alias {
                Some(target) if target != current => current = target,
                _ => return Err(DnsError::NotFound),
            }
        }
        Err(DnsError::Server("CNAME chain too long".to_string()))
    }

    fn cname(&self, name: &str) -> Result<Vec<String>, DnsError> {
        let current = resolver_key(name);
        let answers = self.query(&current, DNS_TYPE_CNAME)?;
        let targets: Vec<String> = answers
            .iter()
            .filter(|(owner, rtype, _)| *rtype == DNS_TYPE_CNAME && *owner == current)
            .filter_map(|(_, _, rdata)| decode_name_rdata(rdata))
            .collect();
        if targets.is_empty() {
            Err(DnsError::NotFound)
        } else {
            Ok(targets)
        }
    }
}

fn build_dns_query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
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
    Some(packet)
}

enum ParseOutcome {
    /// Not our answer (wrong id/question): keep waiting.
    Ignore,
    Fail(DnsError),
}

/// Parse the answer section, returning `(owner, type, rdata)` with
/// rdata names pre-decoded for CNAME (stored as label bytes) — TXT
/// rdata is returned raw for [`decode_txt_rdata`].
fn parse_dns_answers(
    packet: &[u8],
    expect_id: u16,
    expect_name: &str,
    expect_qtype: u16,
) -> Result<Vec<(String, u16, Vec<u8>)>, ParseOutcome> {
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
        return Err(ParseOutcome::Fail(DnsError::NotFound));
    }
    if rcode != 0 {
        return Err(fail(&format!("DNS server returned rcode {rcode}")));
    }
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
    Ok(answers)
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
        AcmeChallengeType::Dns01 => match resolver.txt(&challenge.txt_name) {
            Ok(values) => {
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
            created_at: 0,
            updated_at: 0,
            revoked_at: None,
        };
        assert_eq!(
            check_ownership(&resolver, &record, "tunnels.example.net"),
            Err("dns_not_found")
        );
        resolver.set_txt(
            "_tunnello-verify.shop.example.com",
            vec!["tunnello-verify=wrong".into()],
        );
        assert_eq!(
            check_ownership(&resolver, &record, "tunnels.example.net"),
            Err("dns_mismatch")
        );
        resolver.set_txt(
            "_tunnello-verify.shop.example.com",
            vec!["some-other-txt".into(), "tunnello-verify=abc123".into()],
        );
        assert_eq!(
            check_ownership(&resolver, &record, "tunnels.example.net"),
            Ok(())
        );
        record.method = VerificationMethod::Cname;
        resolver.set_cname(
            "_tunnello-verify.shop.example.com",
            vec!["ABC123.verify.tunnels.example.net.".into()],
        );
        assert_eq!(
            check_ownership(&resolver, &record, "tunnels.example.net"),
            Ok(())
        );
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
        // HTTP-01 without a fetcher is an honest failure, never a pass.
        let http = new_acme_challenge("shop.example.com", AcmeChallengeType::Http01);
        assert_eq!(
            check_acme_challenge(&http, &resolver, None),
            Err("acme_http_fetcher_not_configured")
        );
    }

    /// Fake UDP DNS server on loopback: answers TXT/CNAME queries for
    /// one name, NXDOMAIN otherwise, and first sends a spoofed packet
    /// with a wrong transaction id that the resolver must ignore.
    fn fake_dns_server() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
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
                let (qname, qend) = match read_dns_name(query, 12) {
                    Some(v) => v,
                    None => continue,
                };
                let qtype = u16::from_be_bytes([query[qend], query[qend + 1]]);
                let question = &query[12..qend + 4];
                let known = qname == "_tunnello-verify.shop.example.com";
                let mut response = Vec::new();
                response.extend_from_slice(&id.to_be_bytes());
                let flags: u16 = if known { 0x8180 } else { 0x8183 };
                response.extend_from_slice(&flags.to_be_bytes());
                response.extend_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&(known as u16).to_be_bytes());
                response.extend_from_slice(&0u16.to_be_bytes());
                response.extend_from_slice(&0u16.to_be_bytes());
                response.extend_from_slice(question);
                if known {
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
        addr
    }

    #[test]
    fn system_resolver_against_fake_dns_server() {
        let server = fake_dns_server();
        let resolver = SystemDnsResolver::new(server).with_timeout(Duration::from_secs(3));
        assert_eq!(
            resolver.txt("_tunnello-verify.shop.example.com").unwrap(),
            vec!["tunnello-verify=abc123".to_string()]
        );
        assert_eq!(
            resolver.cname("_tunnello-verify.shop.example.com").unwrap(),
            vec!["abc123.verify.tunnels.example.net".to_string()]
        );
        assert_eq!(
            resolver.txt("_tunnello-verify.other.example.com"),
            Err(DnsError::NotFound)
        );
    }
}
