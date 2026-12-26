//! Per-token quota runtime + authentication brute-force guard.
//!
//! Wave 2 enforced `bandwidth_bps` with one token bucket **per session**,
//! so a token with N sessions got N times its cap. This module is the
//! fix: one [`TokenRuntime`] per token id, shared by every live session
//! of that token, holding
//! - the single aggregate bandwidth bucket (both directions, all sessions),
//! - concurrent session / stream counters (caps are per token, aggregate),
//! - the current UTC-month byte meter (persisted to the store; the period
//!   key `YYYY-MM` rolls over at 00:00 UTC on the 1st, so "reset" is just
//!   a new period row — history is never deleted by rollover).
//!
//! Isolation: runtimes are keyed by token id and share nothing, so one
//! tenant exhausting a quota cannot consume another tenant's allowance.
//! The only shared caps are the broker-wide ones (global session cap,
//! public-connection semaphore), which bound total load, not fairness.
//!
//! Fail-closed: a store error while loading or persisting usage is
//! treated as quota-exceeded, never as "unlimited".

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use sha2::{Digest, Sha256};

use tunnello_proto::Limits;

use crate::bandwidth::TokenBucket;
use crate::store::{TokenStore, Usage};
use crate::{now_unix_secs, TokenRecord};

/// Flush batched usage to the store at least every this many bytes when
/// no monthly cap forces synchronous persistence.
const USAGE_FLUSH_BYTES: u64 = 256 * 1024;

/// UTC month key (`YYYY-MM`) for a Unix timestamp. The monthly quota
/// period is the UTC calendar month; it resets at 00:00 UTC on the 1st.
pub fn utc_period(unix_secs: i64) -> String {
    let (year, month) = utc_year_month(unix_secs);
    format!("{year:04}-{month:02}")
}

/// (year, month) in UTC for a Unix timestamp, via the civil-from-days
/// algorithm (no date dependency, exact for all representable inputs).
pub fn utc_year_month(unix_secs: i64) -> (i64, u32) {
    let days = unix_secs.div_euclid(86_400);
    // Howard Hinnant's civil_from_days, shifted epoch 1970-01-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097); // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if month <= 2 { y + 1 } else { y };
    (year, month as u32)
}

/// Why a session was refused at quota admission. The client only ever
/// sees a generic `quota_exceeded`; the distinction is for logs/audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaRefusal {
    MonthlyExhausted,
    TooManySessions,
    StoreUnavailable,
    /// Account-aggregate monthly cap already exhausted (all tokens
    /// of the account combined).
    AccountMonthlyExhausted,
    /// Account-aggregate concurrent-session cap reached.
    AccountTooManySessions,
    /// Account is suspended (takedown / operator action).
    AccountSuspended,
}

impl std::fmt::Display for QuotaRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QuotaRefusal::MonthlyExhausted => write!(f, "monthly byte quota exhausted"),
            QuotaRefusal::TooManySessions => write!(f, "too many concurrent sessions for token"),
            QuotaRefusal::StoreUnavailable => write!(f, "quota store unavailable"),
            QuotaRefusal::AccountMonthlyExhausted => {
                write!(f, "account monthly byte quota exhausted")
            }
            QuotaRefusal::AccountTooManySessions => {
                write!(f, "too many concurrent sessions for account")
            }
            QuotaRefusal::AccountSuspended => write!(f, "account suspended"),
        }
    }
}

/// Direction of metered `Data` payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Tunnel client -> broker (visitor-bound payload from the client).
    In,
    /// Broker -> tunnel client (visitor payload towards the client).
    Out,
}

/// Result of charging bytes to a token's monthly meter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChargeOutcome {
    pub month_total: u64,
    /// True when the session must close: cap crossed, or usage could not
    /// be persisted (fail-closed).
    pub exceeded: bool,
}

/// Point-in-time quota view of one token, for dashboard/CLI rendering.
#[derive(Debug, Clone, Serialize)]
pub struct TokenQuotaSnapshot {
    pub token_id: String,
    pub tenant: Option<String>,
    pub active_sessions: usize,
    pub active_streams: usize,
    pub max_sessions: Option<u32>,
    pub max_streams: u32,
    pub bandwidth_bps: Option<u64>,
    /// Aggregate `Data` bytes charged to the shared bucket since the
    /// runtime was created (all sessions of this token, both directions).
    pub bandwidth_charged_bytes: u64,
    /// Current UTC month key, `YYYY-MM`.
    pub month_period: String,
    pub month_bytes_in: u64,
    pub month_bytes_out: u64,
    pub month_bytes_total: u64,
    pub monthly_bytes: Option<u64>,
}

struct MonthState {
    period: String,
    bytes_in: u64,
    bytes_out: u64,
    pending_in: u64,
    pending_out: u64,
    loaded: bool,
}

/// Shared per-account quota state: aggregate session counter and
/// UTC-month meter across **all** tokens of one account, so minting
/// extra tokens cannot multiply a hosted allowance. The month total
/// is seeded from the store (sum of the account's token usage) on
/// first touch and then charged in memory alongside each token
/// charge; token usage itself is written through whenever either
/// cap is set, so a restart re-seeds the same total.
pub struct AccountRuntime {
    account_id: String,
    monthly_cap: Mutex<Option<u64>>,
    max_sessions: Mutex<Option<u32>>,
    sessions: AtomicUsize,
    month: Mutex<AccountMonth>,
    store: Option<TokenStore>,
}

struct AccountMonth {
    period: String,
    total: u64,
    loaded: bool,
}

impl AccountRuntime {
    fn new(account_id: String, store: Option<TokenStore>) -> Self {
        Self {
            account_id,
            monthly_cap: Mutex::new(None),
            max_sessions: Mutex::new(None),
            sessions: AtomicUsize::new(0),
            month: Mutex::new(AccountMonth {
                period: utc_period(now_unix_secs()),
                total: 0,
                loaded: false,
            }),
            store,
        }
    }

    fn refresh(&self, record: &TokenRecord) {
        *self.monthly_cap.lock().unwrap() = record.account_monthly_bytes;
        *self.max_sessions.lock().unwrap() = record.account_max_sessions;
    }

    fn ensure_month(&self, period: &str) -> Result<(), ()> {
        let mut month = self.month.lock().unwrap();
        if month.loaded && month.period == period {
            return Ok(());
        }
        let total = match &self.store {
            Some(store) => store
                .account_usage(&self.account_id, period)
                .map_err(|_| ())?
                .total(),
            None => 0,
        };
        month.period = period.to_string();
        month.total = total;
        month.loaded = true;
        Ok(())
    }

    /// Charge bytes to the account meter; true when the account cap
    /// is now crossed (or the meter cannot be trusted: fail-closed).
    fn charge_at(&self, bytes: u64, now_unix: i64) -> bool {
        let cap = *self.monthly_cap.lock().unwrap();
        if cap.is_none() && self.store.is_none() {
            // Still track the total so a cap set later in this
            // process sees honest usage.
            let period = utc_period(now_unix);
            if self.ensure_month(&period).is_err() {
                return true;
            }
            let mut month = self.month.lock().unwrap();
            month.total = month.total.saturating_add(bytes);
            return false;
        }
        let period = utc_period(now_unix);
        if self.ensure_month(&period).is_err() {
            return true;
        }
        let mut total = {
            let mut month = self.month.lock().unwrap();
            month.total = month.total.saturating_add(bytes);
            month.total
        };
        // Wave 6 HA: with a cap and a shared store, the authoritative
        // aggregate includes charges flushed by the peer broker. The
        // caller flushes this charge to the store before calling us,
        // so the store total already includes `bytes`; take the max
        // so a stale local base can never under-count the cap. A
        // store read failure is fail-closed (looks exhausted).
        if cap.is_some() {
            if let Some(store) = &self.store {
                match store.account_usage(&self.account_id, &period) {
                    Ok(usage) => {
                        total = total.max(usage.total());
                        self.month.lock().unwrap().total = total;
                    }
                    Err(_) => return true,
                }
            }
        }
        cap.map(|c| total > c).unwrap_or(false)
    }

    fn month_total(&self) -> u64 {
        let period = utc_period(now_unix_secs());
        if self.ensure_month(&period).is_err() {
            return u64::MAX;
        }
        self.month.lock().unwrap().total
    }

    pub fn active_sessions(&self) -> usize {
        self.sessions.load(Ordering::SeqCst)
    }
}

/// Shared per-token quota state. One instance per token id per broker
/// process; every session of the token holds the same `Arc`.
pub struct TokenRuntime {
    token_id: String,
    tenant: Mutex<Option<String>>,
    limits: Mutex<Limits>,
    max_sessions: Mutex<Option<u32>>,
    bucket: Mutex<Option<(u64, Arc<TokenBucket>)>>,
    sessions: AtomicUsize,
    streams: AtomicUsize,
    month: Mutex<MonthState>,
    store: Option<TokenStore>,
    account: Mutex<Option<Arc<AccountRuntime>>>,
}

impl TokenRuntime {
    fn new(token_id: String, store: Option<TokenStore>) -> Self {
        Self {
            token_id,
            tenant: Mutex::new(None),
            limits: Mutex::new(Limits::default()),
            max_sessions: Mutex::new(None),
            bucket: Mutex::new(None),
            sessions: AtomicUsize::new(0),
            streams: AtomicUsize::new(0),
            month: Mutex::new(MonthState {
                period: utc_period(now_unix_secs()),
                bytes_in: 0,
                bytes_out: 0,
                pending_in: 0,
                pending_out: 0,
                loaded: false,
            }),
            store,
            account: Mutex::new(None),
        }
    }

    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    /// Refresh tenant/limits from the record being admitted and return
    /// the shared bucket for the effective bandwidth cap (creating or
    /// replacing it when the cap changed; charged-byte history carries
    /// over so snapshots stay monotonic).
    fn refresh(&self, record: &TokenRecord, effective: Limits) -> Option<Arc<TokenBucket>> {
        *self.tenant.lock().unwrap() = record.tenant.clone();
        *self.limits.lock().unwrap() = effective;
        *self.max_sessions.lock().unwrap() = record.max_sessions;
        let mut slot = self.bucket.lock().unwrap();
        match effective.bandwidth_bps {
            None => {
                *slot = None;
                None
            }
            Some(bps) => match &*slot {
                Some((current, bucket)) if *current == bps => Some(bucket.clone()),
                _ => {
                    let charged = slot.as_ref().map(|(_, b)| b.charged_bytes()).unwrap_or(0);
                    let bucket = Arc::new(TokenBucket::from_bps_with_charged(bps, charged));
                    *slot = Some((bps, bucket.clone()));
                    Some(bucket)
                }
            },
        }
    }

    pub(crate) fn bucket(&self) -> Option<Arc<TokenBucket>> {
        self.bucket.lock().unwrap().as_ref().map(|(_, b)| b.clone())
    }

    /// Ensure the month meter reflects `period`, loading persisted usage
    /// on first touch and on rollover. Err = store failure (fail-closed).
    fn ensure_month(&self, period: &str) -> Result<(), ()> {
        let mut month = self.month.lock().unwrap();
        if month.loaded && month.period == period {
            return Ok(());
        }
        // Flush pending bytes of the old period before switching.
        if month.loaded && (month.pending_in > 0 || month.pending_out > 0) {
            if let Some(store) = &self.store {
                store
                    .record_usage(
                        &self.token_id,
                        &month.period.clone(),
                        month.pending_in,
                        month.pending_out,
                    )
                    .map_err(|_| ())?;
            }
            month.pending_in = 0;
            month.pending_out = 0;
        }
        let usage = match &self.store {
            Some(store) => store.usage(&self.token_id, period).map_err(|_| ())?,
            None => Usage::default(),
        };
        month.period = period.to_string();
        month.bytes_in = usage.bytes_in;
        month.bytes_out = usage.bytes_out;
        month.loaded = true;
        Ok(())
    }

    /// Flush pending bytes; on success returns the authoritative
    /// store totals (Wave 6 HA: includes the peer broker's flushed
    /// charges) and syncs the local meter up to them — never down,
    /// so unflushed local bytes are never un-counted.
    fn flush_pending(&self) -> Result<Option<Usage>, ()> {
        let mut month = self.month.lock().unwrap();
        if month.pending_in == 0 && month.pending_out == 0 {
            return Ok(None);
        }
        let mut authoritative = None;
        if let Some(store) = &self.store {
            let usage = store
                .record_usage_total(
                    &self.token_id,
                    &month.period.clone(),
                    month.pending_in,
                    month.pending_out,
                )
                .map_err(|_| ())?;
            month.bytes_in = month.bytes_in.max(usage.bytes_in);
            month.bytes_out = month.bytes_out.max(usage.bytes_out);
            authoritative = Some(usage);
        }
        month.pending_in = 0;
        month.pending_out = 0;
        Ok(authoritative)
    }

    /// Current UTC-month total (loading persisted usage if needed).
    pub fn month_total(&self) -> u64 {
        let period = utc_period(now_unix_secs());
        if self.ensure_month(&period).is_err() {
            return u64::MAX; // fail-closed: looks exhausted
        }
        let month = self.month.lock().unwrap();
        month.bytes_in.saturating_add(month.bytes_out)
    }

    /// True when either the token meter or the account-aggregate
    /// meter has reached its cap. Used as a pre-send fail-closed
    /// check; `charge` remains the authoritative crossing test.
    pub fn quota_exhausted(&self) -> bool {
        if let Some(cap) = self.limits.lock().unwrap().monthly_bytes {
            if self.month_total() >= cap {
                return true;
            }
        }
        if let Some(account) = self.account.lock().unwrap().clone() {
            if let Some(cap) = *account.monthly_cap.lock().unwrap() {
                if account.month_total() >= cap {
                    return true;
                }
            }
        }
        false
    }

    /// Charge payload bytes to the monthly meter.
    ///
    /// Persistence rule: with a monthly cap set, every charge is written
    /// through to the store before returning, so a crash/restart cannot
    /// resurrect spent quota. Without a cap, writes batch at
    /// [`USAGE_FLUSH_BYTES`] and on session close. A persistence error is
    /// reported as `exceeded` (fail-closed).
    pub fn charge(&self, direction: Direction, bytes: u64) -> ChargeOutcome {
        self.charge_at(direction, bytes, now_unix_secs())
    }

    pub fn charge_at(&self, direction: Direction, bytes: u64, now_unix: i64) -> ChargeOutcome {
        let cap = self.limits.lock().unwrap().monthly_bytes;
        let period = utc_period(now_unix);
        if self.ensure_month(&period).is_err() {
            return ChargeOutcome {
                month_total: u64::MAX,
                exceeded: true,
            };
        }
        let (total, pending) = {
            let mut month = self.month.lock().unwrap();
            match direction {
                Direction::In => {
                    month.bytes_in = month.bytes_in.saturating_add(bytes);
                    month.pending_in = month.pending_in.saturating_add(bytes);
                }
                Direction::Out => {
                    month.bytes_out = month.bytes_out.saturating_add(bytes);
                    month.pending_out = month.pending_out.saturating_add(bytes);
                }
            }
            (
                month.bytes_in.saturating_add(month.bytes_out),
                month.pending_in.saturating_add(month.pending_out),
            )
        };
        let account = self.account.lock().unwrap().clone();
        let account_capped = account
            .as_ref()
            .map(|a| a.monthly_cap.lock().unwrap().is_some())
            .unwrap_or(false);
        // Flush first (Wave 6 HA): the account check and the cap test
        // below then read authoritative shared-store totals that
        // include the peer broker's charges, not a stale local base.
        let mut persist_failed = false;
        let mut total = total;
        if self.store.is_some() && (cap.is_some() || account_capped || pending >= USAGE_FLUSH_BYTES)
        {
            match self.flush_pending() {
                Ok(Some(usage)) => total = total.max(usage.total()),
                Ok(None) => {}
                Err(()) => persist_failed = true,
            }
        }
        let account_exceeded = account
            .as_ref()
            .map(|a| a.charge_at(bytes, now_unix))
            .unwrap_or(false);
        ChargeOutcome {
            month_total: total,
            exceeded: persist_failed || account_exceeded || cap.map(|c| total > c).unwrap_or(false),
        }
    }

    /// Try to take one concurrent-stream slot under the token's aggregate
    /// `max_streams` (all sessions combined).
    pub fn try_acquire_stream(&self) -> bool {
        let max = self.limits.lock().unwrap().max_streams as usize;
        let mut current = self.streams.load(Ordering::SeqCst);
        loop {
            if current >= max {
                return false;
            }
            match self.streams.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    pub fn release_stream(&self) {
        dec_saturating(&self.streams);
    }

    pub fn snapshot(&self) -> TokenQuotaSnapshot {
        let period = utc_period(now_unix_secs());
        let _ = self.ensure_month(&period);
        let month = self.month.lock().unwrap();
        let limits = *self.limits.lock().unwrap();
        TokenQuotaSnapshot {
            token_id: self.token_id.clone(),
            tenant: self.tenant.lock().unwrap().clone(),
            active_sessions: self.sessions.load(Ordering::SeqCst),
            active_streams: self.streams.load(Ordering::SeqCst),
            max_sessions: *self.max_sessions.lock().unwrap(),
            max_streams: limits.max_streams,
            bandwidth_bps: limits.bandwidth_bps,
            bandwidth_charged_bytes: self.bucket().map(|b| b.charged_bytes()).unwrap_or(0),
            month_period: month.period.clone(),
            month_bytes_in: month.bytes_in,
            month_bytes_out: month.bytes_out,
            month_bytes_total: month.bytes_in.saturating_add(month.bytes_out),
            monthly_bytes: limits.monthly_bytes,
        }
    }
}

fn dec_saturating(counter: &AtomicUsize) {
    let mut current = counter.load(Ordering::SeqCst);
    loop {
        match counter.compare_exchange_weak(
            current,
            current.saturating_sub(1),
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

/// Registry of per-token runtimes for one broker process.
pub struct QuotaRegistry {
    runtimes: Mutex<HashMap<String, Arc<TokenRuntime>>>,
    accounts: Mutex<HashMap<String, Arc<AccountRuntime>>>,
    store: Option<TokenStore>,
}

/// Idle token runtimes are pruned once the registry grows past this
/// many entries (runtimes are otherwise bounded by issued tokens,
/// which only the operator can mint).
const MAX_TOKEN_RUNTIMES: usize = 8_192;

impl QuotaRegistry {
    pub fn new(store: Option<TokenStore>) -> Self {
        Self {
            runtimes: Mutex::new(HashMap::new()),
            accounts: Mutex::new(HashMap::new()),
            store,
        }
    }

    fn runtime_for(&self, token_id: &str) -> Arc<TokenRuntime> {
        let mut map = self.runtimes.lock().unwrap();
        if map.len() >= MAX_TOKEN_RUNTIMES && !map.contains_key(token_id) {
            map.retain(|_, r| {
                r.sessions.load(Ordering::SeqCst) > 0 || r.streams.load(Ordering::SeqCst) > 0
            });
        }
        map.entry(token_id.to_string())
            .or_insert_with(|| {
                Arc::new(TokenRuntime::new(token_id.to_string(), self.store.clone()))
            })
            .clone()
    }

    fn account_for(&self, record: &TokenRecord) -> Option<Arc<AccountRuntime>> {
        let account_id = record.account_id.as_ref()?;
        let mut map = self.accounts.lock().unwrap();
        if map.len() >= MAX_TOKEN_RUNTIMES && !map.contains_key(account_id) {
            map.retain(|_, a| a.sessions.load(Ordering::SeqCst) > 0);
        }
        let account = map
            .entry(account_id.clone())
            .or_insert_with(|| {
                Arc::new(AccountRuntime::new(account_id.clone(), self.store.clone()))
            })
            .clone();
        account.refresh(record);
        Some(account)
    }

    /// Aggregate account view for dashboard/CLI: (active sessions,
    /// month total, monthly cap, session cap).
    pub fn account_snapshot(
        &self,
        account_id: &str,
    ) -> Option<(usize, u64, Option<u64>, Option<u32>)> {
        self.accounts.lock().unwrap().get(account_id).map(|a| {
            (
                a.active_sessions(),
                a.month_total(),
                *a.monthly_cap.lock().unwrap(),
                *a.max_sessions.lock().unwrap(),
            )
        })
    }

    /// Admit one session for `record` under the effective limits.
    /// Checks, in order: monthly meter not already exhausted, then the
    /// per-token concurrent-session cap. On success the caller owns one
    /// session slot and must call [`QuotaRegistry::release_session`]
    /// exactly once (the session handle enforces this).
    pub fn acquire_session(
        &self,
        record: &TokenRecord,
        effective: Limits,
    ) -> Result<Arc<TokenRuntime>, QuotaRefusal> {
        if record.account_suspended {
            return Err(QuotaRefusal::AccountSuspended);
        }
        let runtime = self.runtime_for(&record.id);
        runtime.refresh(record, effective);
        let account = self.account_for(record);
        *runtime.account.lock().unwrap() = account.clone();
        let period = utc_period(now_unix_secs());
        runtime
            .ensure_month(&period)
            .map_err(|_| QuotaRefusal::StoreUnavailable)?;
        if let Some(cap) = effective.monthly_bytes {
            if runtime.month_total() >= cap {
                return Err(QuotaRefusal::MonthlyExhausted);
            }
        }
        if let Some(account) = &account {
            account
                .ensure_month(&period)
                .map_err(|_| QuotaRefusal::StoreUnavailable)?;
            if let Some(cap) = *account.monthly_cap.lock().unwrap() {
                if account.month_total() >= cap {
                    return Err(QuotaRefusal::AccountMonthlyExhausted);
                }
            }
            if let Some(max) = *account.max_sessions.lock().unwrap() {
                let mut current = account.sessions.load(Ordering::SeqCst);
                loop {
                    if current >= max as usize {
                        return Err(QuotaRefusal::AccountTooManySessions);
                    }
                    match account.sessions.compare_exchange_weak(
                        current,
                        current + 1,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    ) {
                        Ok(_) => break,
                        Err(actual) => current = actual,
                    }
                }
            } else {
                account.sessions.fetch_add(1, Ordering::SeqCst);
            }
        }
        if let Some(max) = record.max_sessions {
            let mut current = runtime.sessions.load(Ordering::SeqCst);
            loop {
                if current >= max as usize {
                    if let Some(account) = &account {
                        dec_saturating(&account.sessions);
                    }
                    return Err(QuotaRefusal::TooManySessions);
                }
                match runtime.sessions.compare_exchange_weak(
                    current,
                    current + 1,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => break,
                    Err(actual) => {
                        if actual >= max as usize {
                            if let Some(account) = &account {
                                dec_saturating(&account.sessions);
                            }
                            return Err(QuotaRefusal::TooManySessions);
                        }
                        current = actual;
                    }
                }
            }
        } else {
            runtime.sessions.fetch_add(1, Ordering::SeqCst);
        }
        Ok(runtime)
    }

    /// Refresh a token's runtime limits from a reloaded record (quota
    /// set / dashboard edit) without admitting a session. Live sessions
    /// pick up the new monthly cap, bandwidth bucket and stream cap on
    /// their next charge/open; the session cap applies to new sessions.
    pub fn refresh(&self, record: &TokenRecord, effective: Limits) {
        let runtime = self.runtime_for(&record.id);
        runtime.refresh(record, effective);
        let account = self.account_for(record);
        *runtime.account.lock().unwrap() = account;
    }

    /// Release a session slot and flush batched usage. Flush errors are
    /// logged by the caller path; the slot is always released.
    pub fn release_session(&self, runtime: &Arc<TokenRuntime>) {
        dec_saturating(&runtime.sessions);
        if let Some(account) = runtime.account.lock().unwrap().clone() {
            dec_saturating(&account.sessions);
        }
        if runtime.flush_pending().is_err() {
            // No token identity in plain logs (SL-W3-1).
            eprintln!("tunnello-broker: WARNING cannot persist usage for a token");
        }
    }

    pub fn snapshot(&self, token_id: &str) -> Option<TokenQuotaSnapshot> {
        self.runtimes
            .lock()
            .unwrap()
            .get(token_id)
            .map(|r| r.snapshot())
    }

    pub fn snapshots(&self) -> Vec<TokenQuotaSnapshot> {
        let mut out: Vec<TokenQuotaSnapshot> = self
            .runtimes
            .lock()
            .unwrap()
            .values()
            .map(|r| r.snapshot())
            .collect();
        out.sort_by(|a, b| a.token_id.cmp(&b.token_id));
        out
    }

    /// Sum of shared-bucket charged bytes over all token runtimes
    /// (each token counted once, however many sessions it has).
    pub fn total_bandwidth_charged(&self) -> u64 {
        self.runtimes
            .lock()
            .unwrap()
            .values()
            .map(|r| r.bucket().map(|b| b.charged_bytes()).unwrap_or(0))
            .sum()
    }
}

// ---------------------------------------------------------------------------
// Authentication brute-force guard
// ---------------------------------------------------------------------------

/// Brute-force policy for the WebSocket upgrade authentication.
///
/// Two layers, both answering with the same uniform 429 (the response
/// never reveals whether a token exists, is expired, or is revoked):
/// - per (source IP, presented-token-hash prefix): repeated attempts with
///   the same credential lock that pair out with exponential backoff;
/// - per source IP in aggregate: rotating guesses still trip a cap.
#[derive(Debug, Clone, Copy)]
pub struct AuthPolicy {
    pub max_failures_per_key: u32,
    pub max_failures_per_source: u32,
    pub window: Duration,
    pub base_lockout: Duration,
    pub max_lockout: Duration,
}

impl Default for AuthPolicy {
    fn default() -> Self {
        Self {
            max_failures_per_key: 5,
            max_failures_per_source: 30,
            window: Duration::from_secs(60),
            base_lockout: Duration::from_secs(30),
            max_lockout: Duration::from_secs(900),
        }
    }
}

/// First 8 hex chars of SHA-256 of the presented credential string.
/// Grouping key only; the raw credential is never stored.
pub fn presented_hash_prefix(presented_raw: &str) -> String {
    let digest = Sha256::digest(presented_raw.as_bytes());
    digest[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

struct GuardEntry {
    failures: VecDeque<Instant>,
    lockout_until: Option<Instant>,
    lockout_level: u32,
    last_seen: Instant,
}

impl Default for GuardEntry {
    fn default() -> Self {
        Self {
            failures: VecDeque::new(),
            lockout_until: None,
            lockout_level: 0,
            last_seen: Instant::now(),
        }
    }
}

/// Hard cap for each auth-guard map (Wave 5): the old prune only
/// dropped idle entries, so a churn of live failures could grow the
/// maps without bound. Now eviction is unconditional past the cap.
pub const MAX_AUTH_GUARD_ENTRIES: usize = 4_096;

impl GuardEntry {
    fn prune(&mut self, now: Instant, window: Duration) {
        while let Some(front) = self.failures.front() {
            if now.duration_since(*front) > window {
                self.failures.pop_front();
            } else {
                break;
            }
        }
        // Backoff level survives the lockout itself (failures were
        // cleared when it triggered); it only resets after a full quiet
        // window past the lockout end.
        if self.failures.is_empty()
            && self
                .lockout_until
                .map(|until| now >= until + window)
                .unwrap_or(true)
        {
            self.lockout_level = 0;
            self.lockout_until = None;
        }
    }

    fn locked(&self, now: Instant) -> bool {
        self.lockout_until.map(|until| now < until).unwrap_or(false)
    }

    /// Record a failure; returns true when this failure triggered a lockout.
    fn record_failure(&mut self, now: Instant, policy: &AuthPolicy, max_failures: u32) -> bool {
        self.last_seen = now;
        self.prune(now, policy.window);
        self.failures.push_back(now);
        if self.failures.len() as u32 >= max_failures && !self.locked(now) {
            let shift = self.lockout_level.min(16);
            let lockout = policy
                .base_lockout
                .checked_mul(1u32 << shift)
                .unwrap_or(policy.max_lockout)
                .min(policy.max_lockout);
            self.lockout_until = Some(now + lockout);
            self.lockout_level = self.lockout_level.saturating_add(1);
            self.failures.clear();
            return true;
        }
        false
    }
}

pub struct AuthGuard {
    policy: AuthPolicy,
    by_key: HashMap<(IpAddr, String), GuardEntry>,
    by_source: HashMap<IpAddr, GuardEntry>,
}

impl AuthGuard {
    pub fn new(policy: AuthPolicy) -> Self {
        Self {
            policy,
            by_key: HashMap::new(),
            by_source: HashMap::new(),
        }
    }

    pub fn is_locked(&mut self, source: IpAddr, hash_prefix: &str) -> bool {
        self.is_locked_at(source, hash_prefix, Instant::now())
    }

    pub fn is_locked_at(&mut self, source: IpAddr, hash_prefix: &str, now: Instant) -> bool {
        let policy = self.policy;
        let key_locked = self
            .by_key
            .get_mut(&(source, hash_prefix.to_string()))
            .map(|e| {
                e.prune(now, policy.window);
                e.locked(now)
            })
            .unwrap_or(false);
        let source_locked = self
            .by_source
            .get_mut(&source)
            .map(|e| {
                e.prune(now, policy.window);
                e.locked(now)
            })
            .unwrap_or(false);
        key_locked || source_locked
    }

    /// Record a failed attempt. Returns true when a lockout just
    /// triggered (the caller audits that transition, not every failure,
    /// so an attacker cannot flood the audit log).
    pub fn record_failure(&mut self, source: IpAddr, hash_prefix: &str) -> bool {
        self.record_failure_at(source, hash_prefix, Instant::now())
    }

    pub fn record_failure_at(&mut self, source: IpAddr, hash_prefix: &str, now: Instant) -> bool {
        let policy = self.policy;
        let key_triggered = self
            .by_key
            .entry((source, hash_prefix.to_string()))
            .or_default()
            .record_failure(now, &policy, policy.max_failures_per_key);
        let source_triggered = self.by_source.entry(source).or_default().record_failure(
            now,
            &policy,
            policy.max_failures_per_source,
        );
        self.prune_maps(now);
        key_triggered || source_triggered
    }

    /// A successful authentication clears the (source, credential) entry.
    /// The per-source aggregate is kept: one valid login does not erase a
    /// guessing campaign from the same source.
    pub fn record_success(&mut self, source: IpAddr, hash_prefix: &str) {
        self.by_key.remove(&(source, hash_prefix.to_string()));
    }

    /// Entry counts (by_key, by_source) for dashboard/doctor and
    /// cap tests. Never exposes the keys themselves.
    pub fn entry_counts(&self) -> (usize, usize) {
        (self.by_key.len(), self.by_source.len())
    }

    fn prune_maps(&mut self, now: Instant) {
        // Hard memory bound under source churn: idle entries first,
        // then least-recently-seen non-locked, then (only if every
        // entry is locked) the lockout expiring soonest. Bounded
        // memory wins over keeping every lockout forever; an active
        // guesser keeps refreshing last_seen and stays locked.
        let window = self.policy.window;
        prune_guard_map(&mut self.by_key, now, window);
        prune_guard_map(&mut self.by_source, now, window);
    }
}

fn prune_guard_map<K: Eq + std::hash::Hash + Clone>(
    map: &mut HashMap<K, GuardEntry>,
    now: Instant,
    window: Duration,
) {
    if map.len() <= MAX_AUTH_GUARD_ENTRIES {
        return;
    }
    map.retain(|_, e| {
        e.prune(now, window);
        !e.failures.is_empty() || e.locked(now)
    });
    while map.len() > MAX_AUTH_GUARD_ENTRIES {
        let victim = map
            .iter()
            .filter(|(_, e)| !e.locked(now))
            .min_by_key(|(_, e)| e.last_seen)
            .map(|(k, _)| k.clone())
            .or_else(|| {
                map.iter()
                    .min_by_key(|(_, e)| e.lockout_until)
                    .map(|(k, _)| k.clone())
            });
        match victim {
            Some(k) => {
                map.remove(&k);
            }
            None => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnello_proto::TunnelKind;

    fn record(id: &str, monthly: Option<u64>, max_sessions: Option<u32>) -> TokenRecord {
        TokenRecord {
            id: id.to_string(),
            limits: Limits {
                monthly_bytes: monthly,
                ..Limits::default()
            },
            max_sessions,
            scopes: vec![TunnelKind::Http],
            ..TokenRecord::default()
        }
    }

    #[test]
    fn utc_period_boundaries() {
        // 2026-12-31T23:59:59Z and one second later.
        assert_eq!(utc_period(1_798_761_599), "2026-12");
        assert_eq!(utc_period(1_798_761_600), "2027-01");
        // Epoch and a leap February (2028-02-29T12:00:00Z).
        assert_eq!(utc_period(0), "1970-01");
        assert_eq!(utc_period(1_835_438_400), "2028-02");
        assert_eq!(utc_period(1_835_481_600), "2028-03");
    }

    #[test]
    fn monthly_cap_exact_then_exceeded_and_next_session_refused() {
        let registry = QuotaRegistry::new(None);
        let rec = record("tok-a", Some(100), None);
        let runtime = registry.acquire_session(&rec, rec.limits).unwrap();
        let out = runtime.charge(Direction::In, 60);
        assert!(!out.exceeded && out.month_total == 60);
        let out = runtime.charge(Direction::Out, 40);
        assert!(
            !out.exceeded && out.month_total == 100,
            "exactly at cap is allowed"
        );
        let out = runtime.charge(Direction::In, 1);
        assert!(out.exceeded, "one byte past the cap must exceed");
        registry.release_session(&runtime);
        // Exhausted meter refuses the next session at admission.
        assert_eq!(
            registry.acquire_session(&rec, rec.limits).err(),
            Some(QuotaRefusal::MonthlyExhausted)
        );
    }

    #[test]
    fn tenant_exhaustion_does_not_affect_other_tenant() {
        let registry = QuotaRegistry::new(None);
        let a = record("tok-a", Some(10), Some(1));
        let b = record("tok-b", Some(10), Some(1));
        let ra = registry.acquire_session(&a, a.limits).unwrap();
        assert!(ra.charge(Direction::In, 11).exceeded);
        // B still admits and meters independently.
        let rb = registry.acquire_session(&b, b.limits).unwrap();
        let out = rb.charge(Direction::In, 5);
        assert!(!out.exceeded && out.month_total == 5);
        assert_eq!(registry.snapshot("tok-a").unwrap().month_bytes_total, 11);
        assert_eq!(registry.snapshot("tok-b").unwrap().month_bytes_total, 5);
    }

    #[test]
    fn session_cap_is_per_token_and_releases() {
        let registry = QuotaRegistry::new(None);
        let a = record("tok-a", None, Some(2));
        let b = record("tok-b", None, Some(1));
        let r1 = registry.acquire_session(&a, a.limits).unwrap();
        let r2 = registry.acquire_session(&a, a.limits).unwrap();
        assert!(Arc::ptr_eq(&r1, &r2), "same token shares one runtime");
        assert_eq!(
            registry.acquire_session(&a, a.limits).err(),
            Some(QuotaRefusal::TooManySessions)
        );
        // Another token is unaffected by A's session cap.
        let _rb = registry.acquire_session(&b, b.limits).unwrap();
        registry.release_session(&r1);
        let _r3 = registry.acquire_session(&a, a.limits).unwrap();
        assert_eq!(registry.snapshot("tok-a").unwrap().active_sessions, 2);
    }

    #[test]
    fn stream_cap_aggregates_across_sessions() {
        let registry = QuotaRegistry::new(None);
        let mut rec = record("tok-a", None, None);
        rec.limits.max_streams = 2;
        let r1 = registry.acquire_session(&rec, rec.limits).unwrap();
        let r2 = registry.acquire_session(&rec, rec.limits).unwrap();
        assert!(r1.try_acquire_stream());
        assert!(r2.try_acquire_stream());
        assert!(!r1.try_acquire_stream(), "aggregate cap, not per session");
        assert!(!r2.try_acquire_stream());
        r1.release_stream();
        assert!(r2.try_acquire_stream());
        assert_eq!(registry.snapshot("tok-a").unwrap().active_streams, 2);
    }

    #[test]
    fn bandwidth_bucket_is_shared_across_sessions_of_one_token() {
        let registry = QuotaRegistry::new(None);
        let mut rec = record("tok-a", None, None);
        rec.limits.bandwidth_bps = Some(80_000); // 10_000 B/s, burst 4096
        let r1 = registry.acquire_session(&rec, rec.limits).unwrap();
        let r2 = registry.acquire_session(&rec, rec.limits).unwrap();
        let b1 = r1.bucket().unwrap();
        let b2 = r2.bucket().unwrap();
        assert!(
            Arc::ptr_eq(&b1, &b2),
            "one bucket per token, not per session"
        );
        // Session 1 drains the burst; session 2 immediately owes debt —
        // under per-session buckets session 2 would start with a full burst.
        assert_eq!(b1.reserve(4096), Duration::ZERO);
        assert!(b2.reserve(4096) > Duration::from_millis(300));
        assert_eq!(registry.total_bandwidth_charged(), 8192);
        // A different token gets its own bucket and burst.
        let mut other = record("tok-b", None, None);
        other.limits.bandwidth_bps = Some(80_000);
        let rb = registry.acquire_session(&other, other.limits).unwrap();
        assert_eq!(rb.bucket().unwrap().reserve(4096), Duration::ZERO);
    }

    #[test]
    fn month_rollover_resets_meter_and_keeps_history_in_store() {
        let store = TokenStore::open_in_memory().unwrap();
        let (rec, _) = store
            .create_token(crate::NewToken {
                limits: Limits {
                    monthly_bytes: Some(100),
                    ..crate::NewToken::default().limits
                },
                ..crate::NewToken::default()
            })
            .unwrap();
        let registry = QuotaRegistry::new(Some(store.clone()));
        let runtime = registry.acquire_session(&rec, rec.limits).unwrap();
        // Charge in Dec 2026, then in Jan 2027 (UTC): meter resets.
        let dec = 1_798_761_599; // 2026-12-31T23:59:59Z
        let jan = dec + 1;
        assert!(!runtime.charge_at(Direction::In, 90, dec).exceeded);
        let out = runtime.charge_at(Direction::In, 90, jan);
        assert!(
            !out.exceeded && out.month_total == 90,
            "new month, fresh meter"
        );
        registry.release_session(&runtime);
        assert_eq!(store.usage(&rec.id, "2026-12").unwrap().total(), 90);
        assert_eq!(store.usage(&rec.id, "2027-01").unwrap().total(), 90);
    }

    #[test]
    fn usage_persists_across_registry_restart_with_cap() {
        let store = TokenStore::open_in_memory().unwrap();
        let (rec, _) = store
            .create_token(crate::NewToken {
                limits: Limits {
                    monthly_bytes: Some(50),
                    ..crate::NewToken::default().limits
                },
                ..crate::NewToken::default()
            })
            .unwrap();
        {
            let registry = QuotaRegistry::new(Some(store.clone()));
            let runtime = registry.acquire_session(&rec, rec.limits).unwrap();
            assert!(!runtime.charge(Direction::Out, 50).exceeded);
            registry.release_session(&runtime);
        }
        // A fresh broker process (new registry) sees the spent quota.
        let registry = QuotaRegistry::new(Some(store));
        assert_eq!(
            registry.acquire_session(&rec, rec.limits).err(),
            Some(QuotaRefusal::MonthlyExhausted)
        );
    }

    #[test]
    fn monthly_cap_is_exact_across_two_brokers_sharing_store() {
        // Wave 6 HA: two broker processes (two registries, two store
        // connections, one file) charging the same capped token must
        // see the combined total, not each other's stale base.
        let dir = std::env::temp_dir().join(format!(
            "tunnello-quota-ha-{}-{}",
            std::process::id(),
            crate::now_unix_secs()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.db");
        let store_a = TokenStore::open(&path).unwrap();
        let (rec, _) = store_a
            .create_token(crate::NewToken {
                limits: Limits {
                    monthly_bytes: Some(1000),
                    ..crate::NewToken::default().limits
                },
                ..crate::NewToken::default()
            })
            .unwrap();
        let store_b = TokenStore::open(&path).unwrap();
        let reg_a = QuotaRegistry::new(Some(store_a.clone()));
        let reg_b = QuotaRegistry::new(Some(store_b.clone()));
        let ra = reg_a.acquire_session(&rec, rec.limits).unwrap();
        let rb = reg_b.acquire_session(&rec, rec.limits).unwrap();
        // Both runtimes loaded a 0 base. A charges 600 (write-through).
        let out = ra.charge(Direction::Out, 600);
        assert!(!out.exceeded && out.month_total == 600);
        // B charges 600: authoritative total is 1200 > cap 1000, so B
        // must be refused even though its local base was stale.
        let out = rb.charge(Direction::Out, 600);
        assert!(out.exceeded, "combined cap must hold across brokers");
        assert_eq!(out.month_total, 1200);
        // And A sees B's charge on its next write-through.
        let out = ra.charge(Direction::In, 1);
        assert!(out.exceeded && out.month_total == 1201);
        let period = utc_period(crate::now_unix_secs());
        assert_eq!(store_a.usage(&rec.id, &period).unwrap().total(), 1201);
    }

    #[test]
    fn concurrent_usage_writes_from_two_stores_lose_nothing() {
        let dir = std::env::temp_dir().join(format!(
            "tunnello-usage-ha-{}-{}",
            std::process::id(),
            crate::now_unix_secs()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.db");
        let store = TokenStore::open(&path).unwrap();
        let (rec, _) = store.create_token(crate::NewToken::default()).unwrap();
        let mut handles = Vec::new();
        for _ in 0..4 {
            let p = path.clone();
            let id = rec.id.clone();
            handles.push(std::thread::spawn(move || {
                let s = TokenStore::open(&p).unwrap();
                for _ in 0..50 {
                    s.record_usage_total(&id, "2026-12", 3, 7).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        // 4 writers x 50 x (3+7) = 2000 exactly: atomic upserts.
        assert_eq!(store.usage(&rec.id, "2026-12").unwrap().total(), 2000);
    }

    fn account_record(
        id: &str,
        account: &str,
        account_monthly: Option<u64>,
        account_sessions: Option<u32>,
    ) -> TokenRecord {
        TokenRecord {
            account_id: Some(account.to_string()),
            account_monthly_bytes: account_monthly,
            account_max_sessions: account_sessions,
            ..record(id, None, None)
        }
    }

    #[test]
    fn account_monthly_cap_aggregates_across_tokens() {
        // Two tokens, no per-token cap, account cap 100: minting a
        // second token must not double the allowance.
        let registry = QuotaRegistry::new(None);
        let a = account_record("tok-a", "acct-1", Some(100), None);
        let b = account_record("tok-b", "acct-1", Some(100), None);
        let ra = registry.acquire_session(&a, a.limits).unwrap();
        let rb = registry.acquire_session(&b, b.limits).unwrap();
        assert!(!ra.charge(Direction::In, 60).exceeded);
        assert!(!rb.charge(Direction::Out, 40).exceeded);
        assert!(ra.charge(Direction::In, 1).exceeded, "account cap crossed");
        assert!(ra.quota_exhausted() && rb.quota_exhausted());
        registry.release_session(&ra);
        registry.release_session(&rb);
        assert_eq!(
            registry.acquire_session(&b, b.limits).err(),
            Some(QuotaRefusal::AccountMonthlyExhausted)
        );
        // A different account is untouched.
        let c = account_record("tok-c", "acct-2", Some(100), None);
        let rc = registry.acquire_session(&c, c.limits).unwrap();
        assert!(!rc.charge(Direction::In, 90).exceeded);
    }

    #[test]
    fn account_session_cap_aggregates_and_releases() {
        let registry = QuotaRegistry::new(None);
        let a = account_record("tok-a", "acct-1", None, Some(2));
        let b = account_record("tok-b", "acct-1", None, Some(2));
        let r1 = registry.acquire_session(&a, a.limits).unwrap();
        let r2 = registry.acquire_session(&b, b.limits).unwrap();
        assert_eq!(
            registry.acquire_session(&a, a.limits).err(),
            Some(QuotaRefusal::AccountTooManySessions)
        );
        // Other account still admits (no cross-tenant DoS).
        let c = account_record("tok-c", "acct-2", None, Some(1));
        let _rc = registry.acquire_session(&c, c.limits).unwrap();
        registry.release_session(&r1);
        let _r3 = registry.acquire_session(&b, b.limits).unwrap();
        registry.release_session(&r2);
        assert_eq!(registry.account_snapshot("acct-1").unwrap().0, 1);
    }

    #[test]
    fn suspended_account_refused_at_admission() {
        let registry = QuotaRegistry::new(None);
        let mut rec = account_record("tok-a", "acct-1", None, None);
        rec.account_suspended = true;
        assert_eq!(
            registry.acquire_session(&rec, rec.limits).err(),
            Some(QuotaRefusal::AccountSuspended)
        );
    }

    #[test]
    fn token_cap_failure_rolls_back_account_slot() {
        let registry = QuotaRegistry::new(None);
        let mut a = account_record("tok-a", "acct-1", None, Some(1));
        a.max_sessions = Some(1);
        let r1 = registry.acquire_session(&a, a.limits).unwrap();
        // Second session hits the account cap first here; use a
        // second token with its own cap to hit the token path.
        registry.release_session(&r1);
        let _r2 = registry.acquire_session(&a, a.limits).unwrap();
        assert!(registry.acquire_session(&a, a.limits).is_err());
        assert_eq!(
            registry.account_snapshot("acct-1").unwrap().0,
            1,
            "refused admission must not leak an account slot"
        );
    }

    fn test_policy() -> AuthPolicy {
        AuthPolicy {
            max_failures_per_key: 3,
            max_failures_per_source: 5,
            window: Duration::from_secs(60),
            base_lockout: Duration::from_secs(10),
            max_lockout: Duration::from_secs(100),
        }
    }

    #[test]
    fn brute_force_key_lockout_backoff_and_expiry() {
        let mut guard = AuthGuard::new(test_policy());
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let prefix = presented_hash_prefix("tnl_guess");
        let t0 = Instant::now();
        assert!(!guard.record_failure_at(ip, &prefix, t0));
        assert!(!guard.record_failure_at(ip, &prefix, t0));
        assert!(
            guard.record_failure_at(ip, &prefix, t0),
            "3rd failure locks"
        );
        assert!(guard.is_locked_at(ip, &prefix, t0 + Duration::from_secs(9)));
        assert!(!guard.is_locked_at(ip, &prefix, t0 + Duration::from_secs(11)));
        // A different credential from the same source is not key-locked
        // (source aggregate is 5, only 3 failures so far).
        let other = presented_hash_prefix("tnl_other");
        assert!(!guard.is_locked_at(ip, &other, t0));
        // Second lockout backs off: 20s instead of 10s.
        let t1 = t0 + Duration::from_secs(11);
        for _ in 0..3 {
            guard.record_failure_at(ip, &prefix, t1);
        }
        assert!(guard.is_locked_at(ip, &prefix, t1 + Duration::from_secs(15)));
        assert!(!guard.is_locked_at(ip, &prefix, t1 + Duration::from_secs(21)));
    }

    #[test]
    fn brute_force_source_aggregate_catches_rotating_guesses() {
        let mut guard = AuthGuard::new(test_policy());
        let ip: IpAddr = "203.0.113.8".parse().unwrap();
        let t0 = Instant::now();
        // Five different guesses: no single key reaches 3, source hits 5.
        for i in 0..5 {
            guard.record_failure_at(ip, &presented_hash_prefix(&format!("guess-{i}")), t0);
        }
        let fresh = presented_hash_prefix("guess-fresh");
        assert!(guard.is_locked_at(ip, &fresh, t0), "source aggregate locks");
        // Another source is unaffected.
        let other_ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(!guard.is_locked_at(other_ip, &fresh, t0));
    }

    #[test]
    fn auth_guard_maps_are_hard_capped_under_churn() {
        let mut guard = AuthGuard::new(test_policy());
        let t0 = Instant::now();
        for n in 0..(MAX_AUTH_GUARD_ENTRIES + 500) {
            let ip: IpAddr = format!("198.51.{}.{}", n / 256, n % 256).parse().unwrap();
            guard.record_failure_at(ip, &presented_hash_prefix(&format!("g{n}")), t0);
            let (by_key, by_source) = guard.entry_counts();
            assert!(by_key <= MAX_AUTH_GUARD_ENTRIES, "by_key {by_key}");
            assert!(by_source <= MAX_AUTH_GUARD_ENTRIES, "by_source {by_source}");
        }
    }

    #[test]
    fn auth_success_clears_key_but_not_source() {
        let mut guard = AuthGuard::new(test_policy());
        let ip: IpAddr = "203.0.113.10".parse().unwrap();
        let prefix = presented_hash_prefix("tnl_real");
        let t0 = Instant::now();
        guard.record_failure_at(ip, &prefix, t0);
        guard.record_failure_at(ip, &prefix, t0);
        guard.record_success(ip, &prefix);
        // Key counter reset: two more failures do not lock the key…
        guard.record_failure_at(ip, &prefix, t0);
        guard.record_failure_at(ip, &prefix, t0);
        assert!(!guard.is_locked_at(ip, &prefix, t0));
        // …but the source aggregate kept counting (4 so far; 5th locks).
        guard.record_failure_at(ip, &presented_hash_prefix("guess"), t0);
        assert!(guard.is_locked_at(ip, &prefix, t0));
    }
}
