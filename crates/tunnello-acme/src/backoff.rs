//! Exponential backoff with full jitter for renewal retries, so a fleet of
//! brokers (or repeated timer runs) never hammers the CA / DNS provider in
//! lockstep after an outage.

use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackoffPolicy {
    pub base: Duration,
    pub cap: Duration,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base: Duration::from_secs(5),
            cap: Duration::from_secs(15 * 60),
        }
    }
}

impl BackoffPolicy {
    /// Delay before retry `attempt` (0 = first retry). `jitter_fraction` is a
    /// caller-supplied value in `[0, 1)` so tests are deterministic; production
    /// code passes a CSPRNG sample via [`BackoffPolicy::delay_random`].
    /// Full jitter: delay is uniform in `[0, min(cap, base * 2^attempt)]`,
    /// with a floor of `base / 2` so retries are never instantaneous.
    pub fn delay(&self, attempt: u32, jitter_fraction: f64) -> Duration {
        let exp = 2u32.saturating_pow(attempt.min(20));
        let ceiling = self.base.saturating_mul(exp).min(self.cap).max(self.base);
        let fraction = jitter_fraction.clamp(0.0, 0.999_999);
        let jittered = ceiling.mul_f64(fraction);
        let floor = self.base / 2;
        jittered.max(floor).min(self.cap.max(floor))
    }

    pub fn delay_random(&self, attempt: u32) -> Duration {
        // CSPRNG sample from ring (workspace crypto provider). On the
        // practically-impossible RNG failure, fall back to mid-jitter
        // rather than panicking in the renewal path.
        use ring::rand::SecureRandom;
        let mut buf = [0u8; 8];
        let fraction = match ring::rand::SystemRandom::new().fill(&mut buf) {
            Ok(()) => (u64::from_le_bytes(buf) >> 11) as f64 / (1u64 << 53) as f64,
            Err(_) => 0.5,
        };
        self.delay(attempt, fraction)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        let p = BackoffPolicy {
            base: Duration::from_secs(5),
            cap: Duration::from_secs(60),
        };
        // jitter_fraction close to 1 -> near the ceiling
        assert!(p.delay(0, 0.99) <= Duration::from_secs(5));
        assert!(p.delay(1, 0.99) > Duration::from_secs(5));
        assert!(p.delay(2, 0.99) > Duration::from_secs(10));
        assert!(p.delay(30, 0.99) <= Duration::from_secs(60));
    }

    #[test]
    fn backoff_jitter_spreads_and_never_zero() {
        let p = BackoffPolicy::default();
        let low = p.delay(3, 0.0);
        let high = p.delay(3, 0.99);
        assert!(low >= Duration::from_millis(2500));
        assert!(high > low);
        // Out-of-range fractions are clamped, never panic / overflow.
        assert!(p.delay(3, 5.0) <= p.cap);
        assert!(p.delay(3, -1.0) >= Duration::from_millis(2500));
    }
}
