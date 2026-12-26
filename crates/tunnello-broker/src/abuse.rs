//! Hosted anti-abuse core (Wave 5 Track A): bounded rate limiting,
//! slug impersonation blocklist, anomaly counters, and the account /
//! abuse-report vocabulary shared by store, dashboard and CLI.
//!
//! Design rules:
//! - Every limiter map has a **hard entry cap**. Under key churn the
//!   limiter first drops expired windows, then evicts the
//!   least-recently-seen entry; the map can never grow past its cap,
//!   so a flood of distinct source IPs (or token ids) cannot exhaust
//!   broker memory. Eviction can only *reset* the evicted key's
//!   window — a key that is actively flooding stays recent and stays
//!   limited, and token/account keys can only be minted by presenting
//!   a valid token, so one tenant cannot churn another tenant's key
//!   out of the map without already holding many valid tokens.
//! - The slug blocklist is **generic**: credential/money/authority
//!   impersonation words and their leetspeak/hyphenated variants. No
//!   third-party brand names are baked into this public core; an
//!   operator who needs brand-specific entries supplies them through
//!   a private blocklist file (`--blocked-slug-file`) that never
//!   enters the repository or the public snapshot.
//! - Anomaly counters are aggregate only: counts by kind, never a
//!   slug, token id, account label or source IP.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;
use tunnello_proto::is_reserved_slug;

/// Hard upper bound accepted for any limiter map, however configured.
/// 65_536 small entries is a few MiB worst case; the default is far
/// below this.
pub const MAX_LIMITER_ENTRIES: usize = 65_536;
/// Default hard cap per limiter map.
pub const DEFAULT_LIMITER_ENTRIES: usize = 4_096;

/// Hosted rate-limit policy. All windows are sliding; all limits are
/// per minute by default because the window is 60s unless changed.
#[derive(Debug, Clone, Copy)]
pub struct AbusePolicy {
    /// WebSocket upgrade attempts per source IP (pre-auth flood gate,
    /// in front of the auth brute-force guard in `quota`).
    pub ws_attempts_per_ip: u32,
    /// Successful-auth session admissions per token.
    pub sessions_per_token: u32,
    /// Successful-auth session admissions per account (aggregate over
    /// every token of the account; tokens without an account use
    /// their tenant label, then their token id, as the key).
    pub sessions_per_account: u32,
    /// Public HTTP requests / TCP connections per source IP.
    pub public_per_ip: u32,
    /// Public HTTP requests / TCP connections routed to one token.
    /// Bounds how much visitor flood one tenant can pull through the
    /// broker; other tenants keep their own allowance.
    pub public_per_token: u32,
    /// Sliding window for every limit above.
    pub window: Duration,
    /// Hard entry cap for each limiter map.
    pub max_entries: usize,
}

impl Default for AbusePolicy {
    fn default() -> Self {
        Self {
            // Generous on purpose: many legitimate clients can share
            // one NAT address. The auth guard still locks out actual
            // credential guessing far below this ceiling.
            ws_attempts_per_ip: 300,
            sessions_per_token: 60,
            sessions_per_account: 180,
            public_per_ip: 1_200,
            public_per_token: 600,
            window: Duration::from_secs(60),
            max_entries: DEFAULT_LIMITER_ENTRIES,
        }
    }
}

impl AbusePolicy {
    /// Fail-closed validation: a zero limit would either brick the
    /// broker or be read as "unlimited" somewhere; both are refused.
    pub fn validate(&self) -> Result<(), String> {
        for (name, value) in [
            ("ws_attempts_per_ip", self.ws_attempts_per_ip),
            ("sessions_per_token", self.sessions_per_token),
            ("sessions_per_account", self.sessions_per_account),
            ("public_per_ip", self.public_per_ip),
            ("public_per_token", self.public_per_token),
        ] {
            if value == 0 {
                return Err(format!("abuse policy {name} must be > 0"));
            }
        }
        if self.window.is_zero() || self.window > Duration::from_secs(3_600) {
            return Err("abuse policy window must be within 1s..=3600s".into());
        }
        if self.max_entries == 0 || self.max_entries > MAX_LIMITER_ENTRIES {
            return Err(format!(
                "abuse policy max_entries must be within 1..={MAX_LIMITER_ENTRIES}"
            ));
        }
        Ok(())
    }
}

/// Outcome of one limiter check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateDecision {
    Allowed,
    /// Refused; the oldest event in the window leaves after this
    /// long. Callers answer a uniform 429 and never reveal which
    /// limiter tripped beyond that.
    Limited {
        retry_after: Duration,
    },
}

impl RateDecision {
    pub fn is_allowed(self) -> bool {
        matches!(self, RateDecision::Allowed)
    }
}

struct Bucket {
    events: VecDeque<Instant>,
    last_seen: Instant,
}

/// Sliding-window limiter with a hard-capped key map.
pub struct BoundedRateLimiter<K: Eq + Hash> {
    max_events: u32,
    window: Duration,
    max_entries: usize,
    buckets: HashMap<K, Bucket>,
}

impl<K: Eq + Hash + Clone> BoundedRateLimiter<K> {
    pub fn new(max_events: u32, window: Duration, max_entries: usize) -> Self {
        Self {
            max_events: max_events.max(1),
            window,
            max_entries: max_entries.clamp(1, MAX_LIMITER_ENTRIES),
            buckets: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.max_entries
    }

    /// Record one event for `key` at `now` and decide. Limited
    /// attempts are **not** recorded, so a flooder cannot extend its
    /// own window forever by hammering (the window always drains
    /// `window` after the last admitted event).
    pub fn check_at(&mut self, key: K, now: Instant) -> RateDecision {
        let window = self.window;
        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.max_entries {
            self.evict_for_room(now);
        }
        let bucket = self.buckets.entry(key).or_insert_with(|| Bucket {
            events: VecDeque::new(),
            last_seen: now,
        });
        bucket.last_seen = now;
        while let Some(front) = bucket.events.front() {
            if now.duration_since(*front) >= window {
                bucket.events.pop_front();
            } else {
                break;
            }
        }
        if bucket.events.len() as u32 >= self.max_events {
            let oldest = *bucket.events.front().expect("full bucket has events");
            let retry_after = window
                .checked_sub(now.duration_since(oldest))
                .unwrap_or(Duration::ZERO);
            return RateDecision::Limited { retry_after };
        }
        bucket.events.push_back(now);
        RateDecision::Allowed
    }

    pub fn check(&mut self, key: K) -> RateDecision {
        self.check_at(key, Instant::now())
    }

    /// Make room for one new key: expired/idle buckets first, then
    /// least-recently-seen. Never lets the map exceed the hard cap.
    fn evict_for_room(&mut self, now: Instant) {
        let window = self.window;
        self.buckets.retain(|_, b| {
            while let Some(front) = b.events.front() {
                if now.duration_since(*front) >= window {
                    b.events.pop_front();
                } else {
                    break;
                }
            }
            !b.events.is_empty()
        });
        while self.buckets.len() >= self.max_entries {
            // Evict the least-active bucket first (fewest events in
            // window), then least-recently-seen: a key that is
            // actively flooding has a full bucket and is the last
            // candidate, so churn cannot reset its limit.
            let victim = self
                .buckets
                .iter()
                .min_by_key(|(_, b)| (b.events.len(), b.last_seen))
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    self.buckets.remove(&k);
                }
                None => break,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Slug impersonation blocklist (generic)
// ---------------------------------------------------------------------------

/// Hyphen-segment words that make a vanity slug an impersonation
/// risk wherever they appear (`secure-login`, `bank-verify`, …).
/// Deliberately narrower than the reserved list: ordinary words a
/// small shop might legitimately use (`app`, `shop`, `blog`,
/// `demo`, `help`) are **not** segment-blocked.
const BLOCKED_SEGMENTS: &[&str] = &[
    "login",
    "signin",
    "signup",
    "auth",
    "account",
    "accounts",
    "password",
    "passwd",
    "credential",
    "credentials",
    "verify",
    "verified",
    "official",
    "secure",
    "security",
    "admin",
    "support",
    "billing",
    "payment",
    "payments",
    "checkout",
    "bank",
    "banking",
    "wallet",
    "invoice",
    "gov",
    "government",
    "police",
    "tax",
    "customs",
    "court",
    "tunnello",
    "tunello",
];

/// Substrings blocked even without a hyphen boundary
/// (`securelogin`, `mybilling`, …). Kept to words with essentially
/// no innocent vanity-slug use.
const BLOCKED_SUBSTRINGS: &[&str] = &[
    "login",
    "signin",
    "signup",
    "billing",
    "payment",
    "checkout",
    "password",
    "credential",
    "official",
    "tunnello",
    "tunello",
];

/// Fold common leetspeak digits to letters so `l0gin`, `b4nk`,
/// `p4ssw0rd` cannot walk around the lists above. `1` is ambiguous
/// (it stands for both `i` and `l`: `log1n` and `1ogin`), so the
/// generic lists are matched per-character with `1` accepting
/// either letter; the operator extra list is compared against both
/// whole-string folds. Applied only for the blocklist comparison;
/// the slug itself is never rewritten.
fn fold_leet_one(raw: &str, one: char) -> String {
    raw.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => one,
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '8' => 'b',
            other => other,
        })
        .collect()
}

fn leet_char_matches(c: char, word_char: char) -> bool {
    c == word_char
        || fold_leet_one(&c.to_string(), 'i').starts_with(word_char)
        || (c == '1' && matches!(word_char, 'i' | 'l'))
}

/// True when `haystack` contains `needle` allowing leet digits in
/// the haystack (`1` matches `i` or `l`, so mixed forms like
/// `1og1n` are caught too).
fn contains_leet(haystack: &str, needle: &str) -> bool {
    let hay: Vec<char> = haystack.chars().collect();
    let need: Vec<char> = needle.chars().collect();
    !need.is_empty()
        && hay.len() >= need.len()
        && hay.windows(need.len()).any(|window| {
            window
                .iter()
                .zip(&need)
                .all(|(c, w)| leet_char_matches(*c, *w))
        })
}

fn segment_matches_leet(segment: &str, word: &str) -> bool {
    segment.chars().count() == word.chars().count() && contains_leet(segment, word)
}

/// True when `slug` is blocked for issuance: reserved name, generic
/// impersonation segment/substring (leet-folded), or present in the
/// operator's private extra list (exact, leet-folded, or as a hyphen
/// segment — the operator list is where brand-specific names live,
/// outside this public core).
pub fn is_blocked_slug(slug: &str, extra: &[String]) -> bool {
    is_blocked_slug_with_allowlist(slug, extra, &[])
}

/// As [`is_blocked_slug`], plus an operator allowlist for ordinary
/// slugs the generic heuristic would otherwise refuse (the appeal
/// path for a legitimate shop name). The allowlist is exact-match
/// only — it never unblocks a reserved name, an operator extra-list
/// entry, or any slug other than the one listed verbatim.
pub fn is_blocked_slug_with_allowlist(slug: &str, extra: &[String], allowed: &[String]) -> bool {
    let lower = slug.to_ascii_lowercase();
    if is_reserved_slug(&lower) {
        return true;
    }
    // Operator extra list first: an allowlist entry must not
    // override a name the operator explicitly blocked.
    let variants = [fold_leet_one(&lower, 'i'), fold_leet_one(&lower, 'l')];
    for entry in extra {
        let entry_lower = entry.trim().to_ascii_lowercase();
        if entry_lower.is_empty() {
            continue;
        }
        for entry_folded in [
            fold_leet_one(&entry_lower, 'i'),
            fold_leet_one(&entry_lower, 'l'),
        ] {
            let entry_joined: String = entry_folded.split('-').collect();
            for folded in &variants {
                let segments: Vec<&str> = folded.split('-').collect();
                if *folded == entry_folded || segments.iter().any(|seg| *seg == entry_folded) {
                    return true;
                }
                // Multi-word operator entries match on the joined
                // form so `brand-name` and `brandname` both catch.
                if entry_joined.len() >= 4 {
                    let joined: String = segments.concat();
                    if joined.contains(&entry_joined) {
                        return true;
                    }
                }
            }
        }
    }
    if allowed
        .iter()
        .any(|entry| entry.trim().eq_ignore_ascii_case(&lower))
    {
        return false;
    }
    let segments: Vec<&str> = lower.split('-').collect();
    if segments.iter().any(|seg| {
        BLOCKED_SEGMENTS
            .iter()
            .any(|w| segment_matches_leet(seg, w))
    }) {
        return true;
    }
    let joined: String = segments.concat();
    if BLOCKED_SUBSTRINGS.iter().any(|w| contains_leet(&joined, w)) {
        return true;
    }
    false
}

/// Parse an operator blocklist file: one slug/word per line, `#`
/// comments and blank lines ignored, entries lowercased and capped
/// (a runaway file must not become a memory problem).
pub fn parse_blocklist_file(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| {
            l.split('#')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .filter(|l| !l.is_empty() && l.len() <= 63)
        .take(10_000)
        .collect()
}

// ---------------------------------------------------------------------------
// Accounts + abuse reports (vocabulary; persistence in store)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountStatus {
    Active,
    Suspended,
}

impl AccountStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AccountStatus::Active => "active",
            AccountStatus::Suspended => "suspended",
        }
    }
    /// Unknown stored values fail closed: treated as suspended,
    /// never as active.
    pub fn parse(raw: &str) -> AccountStatus {
        match raw {
            "active" => AccountStatus::Active,
            _ => AccountStatus::Suspended,
        }
    }
}

/// One hosted account: the quota/isolation unit above tokens. An
/// account owns many tokens; its caps are aggregate across all of
/// them, so minting more tokens cannot multiply an allowance.
/// There is deliberately no credential on the account itself in
/// this core — tokens remain the only secret, issued/revoked by the
/// operator. Self-service signup/login is out of scope (BLOCK).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Account {
    pub id: String,
    pub label: String,
    pub status: AccountStatus,
    /// Aggregate UTC-month byte cap across all tokens, if set.
    pub monthly_bytes: Option<u64>,
    /// Aggregate concurrent-session cap across all tokens, if set.
    pub max_sessions: Option<u32>,
    pub created_at: i64,
    pub suspended_at: Option<i64>,
    /// Allowlisted reason code only (`abuse`, `phishing`, …), never
    /// free text.
    pub suspend_reason: Option<String>,
}

/// Allowlisted suspension / report reason codes. Free-text reasons
/// are refused so operator notes (which can contain personal data)
/// never land in the store or audit log through this path.
pub const REASON_CODES: &[&str] = &[
    "abuse",
    "phishing",
    "spam",
    "fraud",
    "malware",
    "impersonation",
    "other",
];

pub fn valid_reason_code(raw: &str) -> bool {
    REASON_CODES.contains(&raw)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportTargetKind {
    Slug,
    Token,
    Domain,
    Account,
}

impl ReportTargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ReportTargetKind::Slug => "slug",
            ReportTargetKind::Token => "token",
            ReportTargetKind::Domain => "domain",
            ReportTargetKind::Account => "account",
        }
    }
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "slug" => Some(Self::Slug),
            "token" => Some(Self::Token),
            "domain" => Some(Self::Domain),
            "account" => Some(Self::Account),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportStatus {
    Open,
    Actioned,
    Dismissed,
}

impl ReportStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ReportStatus::Open => "open",
            ReportStatus::Actioned => "actioned",
            ReportStatus::Dismissed => "dismissed",
        }
    }
    pub fn parse(raw: &str) -> ReportStatus {
        match raw {
            "actioned" => ReportStatus::Actioned,
            "dismissed" => ReportStatus::Dismissed,
            _ => ReportStatus::Open,
        }
    }
}

/// One abuse report. `detail` is redacted + truncated before it is
/// stored; no reporter IP or contact is kept in this core (the
/// operator's intake channel owns that, outside the broker).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AbuseReport {
    pub id: String,
    pub created_at: i64,
    pub target_kind: ReportTargetKind,
    pub target_ref: String,
    pub category: String,
    pub detail: String,
    pub status: ReportStatus,
    pub resolved_at: Option<i64>,
    /// `takedown` / `dismiss` once resolved.
    pub action: Option<String>,
}

/// What a takedown actually did, for CLI/dashboard confirmation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TakedownOutcome {
    pub revoked_token_ids: Vec<String>,
    pub suspended_account_id: Option<String>,
    pub report_id: Option<String>,
}

impl TakedownOutcome {
    pub fn did_anything(&self) -> bool {
        !self.revoked_token_ids.is_empty() || self.suspended_account_id.is_some()
    }
}

// ---------------------------------------------------------------------------
// Anomaly counters (aggregate only)
// ---------------------------------------------------------------------------

/// Kinds of abuse-relevant events counted for anomaly warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnomalyKind {
    WsRateLimited,
    SessionRateLimited,
    PublicRateLimited,
    AuthLockout,
    QuotaRefused,
    BlockedSlug,
    AbuseReportOpened,
    Takedown,
}

impl AnomalyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AnomalyKind::WsRateLimited => "ws_rate_limited",
            AnomalyKind::SessionRateLimited => "session_rate_limited",
            AnomalyKind::PublicRateLimited => "public_rate_limited",
            AnomalyKind::AuthLockout => "auth_lockout",
            AnomalyKind::QuotaRefused => "quota_refused",
            AnomalyKind::BlockedSlug => "blocked_slug",
            AnomalyKind::AbuseReportOpened => "abuse_report_opened",
            AnomalyKind::Takedown => "takedown",
        }
    }
    fn index(self) -> usize {
        self as usize
    }
}

const ANOMALY_KINDS: usize = 8;
/// Audit/log an anomaly warning once per this many events of a kind,
/// so an attacker cannot flood the audit log by tripping a limiter
/// (the counter itself is always exact on the dashboard).
pub const ANOMALY_AUDIT_EVERY: u64 = 100;

#[derive(Default)]
pub struct AnomalyCounters {
    counts: [AtomicU64; ANOMALY_KINDS],
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct AnomalySnapshot {
    pub ws_rate_limited: u64,
    pub session_rate_limited: u64,
    pub public_rate_limited: u64,
    pub auth_lockouts: u64,
    pub quota_refused: u64,
    pub blocked_slug_attempts: u64,
    pub abuse_reports_opened: u64,
    pub takedowns: u64,
}

impl AnomalyCounters {
    pub fn new() -> Self {
        Self::default()
    }

    /// Count one event; returns the new total when it crosses an
    /// audit threshold (caller writes one redacted audit/log line),
    /// else `None`.
    pub fn note(&self, kind: AnomalyKind) -> Option<u64> {
        let total = self.counts[kind.index()].fetch_add(1, Ordering::Relaxed) + 1;
        if total.is_multiple_of(ANOMALY_AUDIT_EVERY) {
            Some(total)
        } else {
            None
        }
    }

    pub fn count(&self, kind: AnomalyKind) -> u64 {
        self.counts[kind.index()].load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> AnomalySnapshot {
        AnomalySnapshot {
            ws_rate_limited: self.count(AnomalyKind::WsRateLimited),
            session_rate_limited: self.count(AnomalyKind::SessionRateLimited),
            public_rate_limited: self.count(AnomalyKind::PublicRateLimited),
            auth_lockouts: self.count(AnomalyKind::AuthLockout),
            quota_refused: self.count(AnomalyKind::QuotaRefused),
            blocked_slug_attempts: self.count(AnomalyKind::BlockedSlug),
            abuse_reports_opened: self.count(AnomalyKind::AbuseReportOpened),
            takedowns: self.count(AnomalyKind::Takedown),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, n])
    }

    #[test]
    fn limiter_allows_up_to_cap_then_limits_with_retry_after() {
        let mut lim = BoundedRateLimiter::new(3, Duration::from_secs(60), 16);
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(lim.check_at(ip(1), t0).is_allowed());
        }
        match lim.check_at(ip(1), t0 + Duration::from_secs(10)) {
            RateDecision::Limited { retry_after } => {
                assert!(retry_after > Duration::from_secs(49));
                assert!(retry_after <= Duration::from_secs(50));
            }
            other => panic!("expected limited, got {other:?}"),
        }
        // Another key is unaffected (tenant/IP isolation).
        assert!(lim.check_at(ip(2), t0).is_allowed());
        // Window drains: after 60s the first key may proceed again,
        // and hammering while limited did not extend the window.
        assert!(lim
            .check_at(ip(1), t0 + Duration::from_secs(61))
            .is_allowed());
    }

    #[test]
    fn limiter_map_is_hard_capped_under_key_churn() {
        let mut lim = BoundedRateLimiter::new(2, Duration::from_secs(60), 8);
        let t0 = Instant::now();
        for n in 0..500u16 {
            let key = IpAddr::from([198, 51, (n / 256) as u8, (n % 256) as u8]);
            let _ = lim.check_at(key, t0);
            assert!(lim.len() <= 8, "map exceeded hard cap: {}", lim.len());
        }
        assert_eq!(lim.len(), 8);
    }

    #[test]
    fn limiter_evicts_expired_before_live_keys() {
        let mut lim = BoundedRateLimiter::new(1, Duration::from_secs(60), 2);
        let t0 = Instant::now();
        assert!(lim.check_at(ip(1), t0).is_allowed());
        assert!(lim
            .check_at(ip(2), t0 + Duration::from_secs(50))
            .is_allowed());
        // ip(1)'s window expired by t0+61; a new key evicts it, not ip(2).
        assert!(lim
            .check_at(ip(3), t0 + Duration::from_secs(61))
            .is_allowed());
        assert!(
            !lim.check_at(ip(2), t0 + Duration::from_secs(61))
                .is_allowed(),
            "live key ip(2) must still be limited"
        );
    }

    #[test]
    fn limiter_active_flooder_stays_limited_despite_churn() {
        // Cap 4: flooder ip(9) hits its limit, then churn from other
        // keys must not evict the flooder (it is most-recently-seen
        // only if it keeps trying — each limited attempt refreshes
        // last_seen but does not extend the window).
        let mut lim = BoundedRateLimiter::new(2, Duration::from_secs(60), 4);
        let t0 = Instant::now();
        assert!(lim.check_at(ip(9), t0).is_allowed());
        assert!(lim.check_at(ip(9), t0).is_allowed());
        for n in 0..50u8 {
            let now = t0 + Duration::from_millis(n as u64);
            if n != 9 {
                let _ = lim.check_at(ip(n), now);
            }
            assert!(!lim.check_at(ip(9), now).is_allowed());
        }
        assert!(lim.len() <= 4);
    }

    #[test]
    fn policy_validation_fails_closed() {
        assert!(AbusePolicy::default().validate().is_ok());
        let p = AbusePolicy {
            public_per_token: 0,
            ..AbusePolicy::default()
        };
        assert!(p.validate().is_err());
        let p = AbusePolicy {
            max_entries: MAX_LIMITER_ENTRIES + 1,
            ..AbusePolicy::default()
        };
        assert!(p.validate().is_err());
        let p = AbusePolicy {
            window: Duration::ZERO,
            ..AbusePolicy::default()
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn blocklist_catches_impersonation_variants() {
        for slug in [
            "login",
            "secure-login",
            "login-secure",
            "bank-verify",
            "verify-account",
            "my-billing",
            "securelogin",
            "account-recovery-login",
            "official-support",
            "tunnello-help",
            "l0gin",
            "1ogin",
            "1og1n",
            "log1n",
            "credent1al-update",
            "credential-update",
            "b4nk-verify",
            "p4ssw0rd-reset",
            "checkout-now",
            "wallet-login",
        ] {
            assert!(is_blocked_slug(slug, &[]), "{slug} must be blocked");
        }
    }

    #[test]
    fn blocklist_allows_ordinary_shop_slugs() {
        for slug in [
            "demo-app",
            "demo-shop",
            "myapp",
            "shared-app",
            "riverbank-cafe",
            "helpdesk-team",
            "blog-demo",
            "shop-a",
            "taken-slug",
            "frozen-app",
            "open-app",
            "legacy-app",
            "persist-app",
        ] {
            assert!(!is_blocked_slug(slug, &[]), "{slug} must be allowed");
        }
    }

    #[test]
    fn blocklist_operator_extra_entries_match_variants() {
        let extra = vec!["acmebank".to_string(), "brand-name".to_string()];
        assert!(is_blocked_slug("acmebank", &extra));
        assert!(is_blocked_slug("acmebank-login", &extra));
        assert!(is_blocked_slug("myacmebank", &extra));
        assert!(is_blocked_slug("brandname", &extra));
        assert!(is_blocked_slug("brand-name-shop", &extra));
        assert!(!is_blocked_slug("acme-shop", &extra));
        assert!(!is_blocked_slug("brand-shop", &extra));
    }

    #[test]
    fn blocklist_allowlist_is_exact_match_only() {
        let allowed = vec![
            "loginpage-design".to_string(),
            "secure-storage-notes".to_string(),
            "verify-my-plant".to_string(),
        ];
        for slug in &allowed {
            assert!(
                is_blocked_slug(slug, &[]),
                "{slug} blocked without allowlist"
            );
            assert!(
                !is_blocked_slug_with_allowlist(slug, &[], &allowed),
                "{slug} allowed when listed verbatim"
            );
        }
        // Neighbours of an allowed slug stay blocked.
        assert!(is_blocked_slug_with_allowlist(
            "loginpage-design2",
            &[],
            &allowed
        ));
        assert!(is_blocked_slug_with_allowlist(
            "secure-storage",
            &[],
            &allowed
        ));
        // Reserved names and operator-blocked names cannot be
        // allowlisted back.
        assert!(is_blocked_slug_with_allowlist(
            "billing",
            &[],
            &["billing".to_string()]
        ));
        assert!(is_blocked_slug_with_allowlist(
            "acme-shop",
            &["acme".to_string()],
            &["acme-shop".to_string()]
        ));
    }

    #[test]
    fn blocklist_file_parsing_ignores_comments_and_caps() {
        let parsed = parse_blocklist_file("# comment\nFoo \n\nbar # trailing\n");
        assert_eq!(parsed, vec!["foo".to_string(), "bar".to_string()]);
    }

    #[test]
    fn anomaly_audit_threshold_and_snapshot() {
        let counters = AnomalyCounters::new();
        for i in 1..ANOMALY_AUDIT_EVERY {
            assert!(
                counters.note(AnomalyKind::PublicRateLimited).is_none(),
                "{i}"
            );
        }
        assert_eq!(
            counters.note(AnomalyKind::PublicRateLimited),
            Some(ANOMALY_AUDIT_EVERY)
        );
        let snap = counters.snapshot();
        assert_eq!(snap.public_rate_limited, ANOMALY_AUDIT_EVERY);
        assert_eq!(snap.takedowns, 0);
    }

    #[test]
    fn account_status_unknown_fails_closed() {
        assert_eq!(AccountStatus::parse("active"), AccountStatus::Active);
        assert_eq!(AccountStatus::parse("whatever"), AccountStatus::Suspended);
        assert!(valid_reason_code("phishing"));
        assert!(!valid_reason_code("free text with spaces"));
    }
}
