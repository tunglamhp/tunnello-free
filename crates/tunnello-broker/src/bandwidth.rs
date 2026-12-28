//! Per-token bandwidth token bucket (SEC-19): one bucket per token, shared
//! by every session of that token (Wave 3; Wave 2 was per-session),
//! charged for `Data` payload bytes in **both** directions combined, so
//! `bandwidth_bps` is an aggregate cap, not a per-direction allowance.
//! Control frames and TLS/WebSocket overhead are not counted.
//!
//! Mechanics, chosen so the session receive loop never blocks (SEC-15):
//! - Broker -> client: the relay task reserves tokens before sending and
//!   sleeps for the returned wait (throttle, never drop).
//! - Client -> broker: received `Data` is charged immediately, even into
//!   debt (the bytes already arrived; dropping them would corrupt the
//!   stream). The debt is repaid by delaying the next credit grant
//!   (`WindowUpdate`), which stalls the client's send window, and by
//!   delaying outbound sends that share the same bucket. Average rate is
//!   therefore enforced in both directions; the initial burst is bounded
//!   by the bucket burst plus the per-stream credit window (the broker
//!   shrinks `initial_window` when a cap is set — see `effective_limits`).
//!
//! Unlimited is represented by *no bucket at all* (`bandwidth_bps: None`,
//! spelled `--bandwidth-bps 0` on the CLI). A stored cap of 0 is rejected
//! by `Limits::validate` before a bucket is ever built (fail-closed).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Smallest burst: even a very slow cap may send one small chunk at once.
pub(crate) const MIN_BURST_BYTES: u64 = 4 * 1024;
/// Largest burst: a fast cap still smooths to at most one frame-ish chunk.
pub(crate) const MAX_BURST_BYTES: u64 = 64 * 1024;

/// Burst allowance for a cap: ~100 ms of traffic, clamped to
/// [`MIN_BURST_BYTES`]..=[`MAX_BURST_BYTES`].
pub(crate) fn burst_bytes(bandwidth_bps: u64) -> u64 {
    (bandwidth_bps / 8 / 10).clamp(MIN_BURST_BYTES, MAX_BURST_BYTES)
}

struct BucketState {
    /// Milli-bytes available; negative means debt owed by past bursts.
    tokens_milli: i128,
    last_refill: Instant,
}

pub(crate) struct TokenBucket {
    rate_bytes_per_sec: u64,
    burst_bytes: u64,
    state: Mutex<BucketState>,
    charged_bytes: AtomicU64,
}

impl TokenBucket {
    /// Build from a validated cap (`bandwidth_bps > 0`; `Limits::validate`
    /// rejects 0, and a 0 here is clamped to the slowest possible rate
    /// rather than treated as unlimited — fail-closed).
    #[cfg(test)]
    pub(crate) fn from_bps(bandwidth_bps: u64) -> Self {
        Self::from_bps_with_charged(bandwidth_bps, 0)
    }

    /// Like [`TokenBucket::from_bps`], carrying over the charged-byte
    /// total of a replaced bucket (cap changed) so per-token snapshots
    /// stay monotonic. The burst starts full at the new rate.
    pub(crate) fn from_bps_with_charged(bandwidth_bps: u64, charged_bytes: u64) -> Self {
        let rate = (bandwidth_bps / 8).max(1);
        let burst = burst_bytes(bandwidth_bps);
        Self {
            rate_bytes_per_sec: rate,
            burst_bytes: burst,
            state: Mutex::new(BucketState {
                tokens_milli: burst as i128 * 1000,
                last_refill: Instant::now(),
            }),
            charged_bytes: AtomicU64::new(charged_bytes),
        }
    }

    pub(crate) fn burst(&self) -> u64 {
        self.burst_bytes
    }

    /// Total payload bytes charged since the session started (both ways).
    pub(crate) fn charged_bytes(&self) -> u64 {
        self.charged_bytes.load(Ordering::Relaxed)
    }

    fn refill(&self, state: &mut BucketState, now: Instant) {
        let elapsed = now.saturating_duration_since(state.last_refill);
        if elapsed.is_zero() {
            return;
        }
        state.last_refill = now;
        let gained_milli = elapsed.as_millis() as i128 * self.rate_bytes_per_sec as i128;
        let cap_milli = self.burst_bytes as i128 * 1000;
        state.tokens_milli = (state.tokens_milli + gained_milli).min(cap_milli);
    }

    /// Reserve `bytes` at `now`, allowing debt. Returns how long the caller
    /// must wait before the reserved bytes are "paid for" (zero if the
    /// bucket covered them). Reservations are FIFO in effect: each caller
    /// that goes into debt queues behind earlier debt, so concurrent
    /// streams share the aggregate rate instead of each getting it.
    pub(crate) fn reserve_at(&self, now: Instant, bytes: u64) -> Duration {
        self.charged_bytes.fetch_add(bytes, Ordering::Relaxed);
        let mut state = self.state.lock().unwrap();
        self.refill(&mut state, now);
        state.tokens_milli -= bytes as i128 * 1000;
        if state.tokens_milli >= 0 {
            Duration::ZERO
        } else {
            let debt_milli = (-state.tokens_milli) as u128;
            let rate_milli_per_sec = self.rate_bytes_per_sec as u128 * 1000;
            // Ceil so the wait never under-charges.
            let wait_ms = debt_milli.div_ceil(rate_milli_per_sec / 1000);
            Duration::from_millis(wait_ms.min(u64::MAX as u128) as u64)
        }
    }

    /// Reserve `bytes` now; see [`TokenBucket::reserve_at`].
    pub(crate) fn reserve(&self, bytes: u64) -> Duration {
        self.reserve_at(Instant::now(), bytes)
    }

    /// Charge bytes that already arrived (client -> broker). The returned
    /// wait is intentionally discarded: repayment happens by delaying
    /// credit grants / outbound sends, never by dropping received data.
    pub(crate) fn charge_received(&self, bytes: u64) {
        let _ = self.reserve(bytes);
    }

    /// Try to charge `bytes` without going into debt (lab.18 UDP):
    /// datagrams are dropped, never delayed, so a charge that the
    /// bucket cannot cover right now is refused and **not** charged.
    /// Returns true when charged. A datagram larger than the whole
    /// burst can therefore never pass a capped bucket; that is
    /// fail-closed by design (the operator cap is below one
    /// datagram) and is documented in docs/protocol.md.
    pub(crate) fn try_charge_no_debt(&self, bytes: u64) -> bool {
        self.try_charge_no_debt_at(Instant::now(), bytes)
    }

    pub(crate) fn try_charge_no_debt_at(&self, now: Instant, bytes: u64) -> bool {
        let mut state = self.state.lock().unwrap();
        self.refill(&mut state, now);
        let cost_milli = bytes as i128 * 1000;
        if state.tokens_milli < cost_milli {
            return false;
        }
        state.tokens_milli -= cost_milli;
        drop(state);
        self.charged_bytes.fetch_add(bytes, Ordering::Relaxed);
        true
    }

    /// How long until the bucket is back to >= 0 tokens (debt repaid).
    /// Used before granting more inbound credit.
    pub(crate) fn debt_wait_at(&self, now: Instant) -> Duration {
        let mut state = self.state.lock().unwrap();
        self.refill(&mut state, now);
        if state.tokens_milli >= 0 {
            Duration::ZERO
        } else {
            let debt_milli = (-state.tokens_milli) as u128;
            let rate_milli_per_sec = self.rate_bytes_per_sec as u128 * 1000;
            let wait_ms = debt_milli.div_ceil(rate_milli_per_sec / 1000);
            Duration::from_millis(wait_ms.min(u64::MAX as u128) as u64)
        }
    }

    pub(crate) fn debt_wait(&self) -> Duration {
        self.debt_wait_at(Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_clamps_and_rate_floor() {
        // 800 kbit/s = 100_000 B/s -> 100 ms burst = 10_000 B.
        assert_eq!(burst_bytes(800_000), 10_000);
        // Very slow cap still gets the minimum burst; very fast is capped.
        assert_eq!(burst_bytes(8_000), MIN_BURST_BYTES);
        assert_eq!(burst_bytes(1_000_000_000), MAX_BURST_BYTES);
    }

    #[test]
    fn bucket_throttles_beyond_burst_and_refills() {
        // 80 kbit/s = 10_000 B/s, burst clamped to 4 KiB.
        let bucket = TokenBucket::from_bps(80_000);
        let t0 = Instant::now();
        // Burst is free.
        assert_eq!(bucket.reserve_at(t0, 4096), Duration::ZERO);
        // Next 10_000 B must wait ~1 s (debt 10_000 B at 10_000 B/s).
        let wait = bucket.reserve_at(t0, 10_000);
        assert!(
            wait >= Duration::from_millis(990) && wait <= Duration::from_millis(1010),
            "wait {wait:?}"
        );
        // Half a second later half the debt is repaid.
        let wait = bucket.debt_wait_at(t0 + Duration::from_millis(500));
        assert!(
            wait >= Duration::from_millis(490) && wait <= Duration::from_millis(510),
            "wait {wait:?}"
        );
        // After the full second the bucket is solvent again (but the burst
        // does not accumulate beyond the cap while idle).
        let later = t0 + Duration::from_secs(60);
        assert_eq!(bucket.debt_wait_at(later), Duration::ZERO);
        assert_eq!(bucket.reserve_at(later, 4096), Duration::ZERO);
        assert!(bucket.reserve_at(later, 1) > Duration::ZERO);
        assert_eq!(bucket.charged_bytes(), 4096 + 10_000 + 4096 + 1);
    }

    #[test]
    fn try_charge_no_debt_drops_instead_of_borrowing() {
        // 80 kbit/s = 10_000 B/s, burst clamped to 4 KiB.
        let bucket = TokenBucket::from_bps(80_000);
        let t0 = Instant::now();
        // A datagram larger than the whole burst never passes and
        // is not charged.
        assert!(!bucket.try_charge_no_debt_at(t0, 4097));
        assert_eq!(bucket.charged_bytes(), 0);
        // Exactly the burst passes; the next byte drops.
        assert!(bucket.try_charge_no_debt_at(t0, 4096));
        assert!(!bucket.try_charge_no_debt_at(t0, 1));
        assert_eq!(bucket.charged_bytes(), 4096);
        // Refill restores allowance without any debt to repay.
        let later = t0 + Duration::from_millis(500);
        assert!(bucket.try_charge_no_debt_at(later, 4096));
        assert_eq!(bucket.debt_wait_at(later), Duration::ZERO);
    }

    #[test]
    fn concurrent_reservations_share_one_rate() {
        // Two streams reserving at the same instant queue behind each
        // other: the second wait is roughly double the first.
        let bucket = TokenBucket::from_bps(80_000); // 10_000 B/s, burst 4096
        let t0 = Instant::now();
        assert_eq!(bucket.reserve_at(t0, 4096), Duration::ZERO);
        let first = bucket.reserve_at(t0, 5000);
        let second = bucket.reserve_at(t0, 5000);
        assert!(first >= Duration::from_millis(490), "first {first:?}");
        assert!(
            second >= first + Duration::from_millis(490),
            "second {second:?} must queue behind first {first:?}"
        );
    }
}
