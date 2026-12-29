//! UDP datagram forwarding state (lab.18, protocol + broker lane).
//!
//! Security posture, fail-closed throughout:
//! - No public UDP socket exists for a session until the client has
//!   registered its fixed local UDP target (`UdpRegister`); the
//!   socket/relay live in `session.rs`, this module is the pure
//!   mapping + rate-limit state they consult.
//! - A mapping is created only by an inbound datagram from a public
//!   source. Client datagrams are forwarded only to a source with a
//!   live mapping, so the client can never initiate traffic to an
//!   arbitrary address through the broker (anti-SSRF/anti-amplification).
//! - Mappings expire after a short idle timeout measured from the
//!   last *inbound* datagram; client replies do not refresh them, so
//!   a client cannot keep a mapping to a spoofed victim alive.
//! - Reply budget: bytes sent back to a source over a mapping's life
//!   are capped at the configured reply factor x the bytes that
//!   source sent in, plus a small allowance. A one-packet spoof
//!   therefore buys at most a bounded, rate-limited trickle, never
//!   an open reflector. Operator-configurable since lab.19 via
//!   [`UdpLimits`], inside hard ceilings validation enforces
//!   fail-closed at startup; defaults are the lab.18 constants.
//! - A fixed-window rate limiter caps packets and bytes per source
//!   and per session (both directions combined). Excess datagrams
//!   are dropped, never queued or delayed.
//! - Every mapping consumes one token stream slot (charged in
//!   `session.rs` via the token quota runtime) and datagram bytes
//!   are charged to the token bandwidth bucket + monthly meter.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Rate-limit window. Fixed windows are deliberately simple and
/// deterministic; the worst-case burst is 2x the cap across a window
/// boundary, which the reply budget and bandwidth quota still bound.
/// The window itself is not operator-configurable: caps are per
/// second, always, so a configured number can never be misread.
pub(crate) const RATE_WINDOW: Duration = Duration::from_secs(1);
/// Bound on tracked rate-limit sources; a new source beyond this is
/// refused (dropped) rather than growing memory without limit.
/// Deliberately not configurable: it is a memory bound, not a
/// throughput knob.
pub(crate) const MAX_RATE_ENTRIES: usize = 4096;

/// Hard ceilings for operator-configured UDP limits (lab.19). An
/// operator may tighten freely, or loosen a legitimate large-reply
/// service up to these bounds; past them startup refuses rather
/// than silently running an open reflector. There is no
/// "unlimited" value for any field.
pub const MAX_UDP_RATE_SOURCE_PACKETS: u32 = 10_000;
/// Hard ceiling: per-source bytes per second.
pub const MAX_UDP_RATE_SOURCE_BYTES: u64 = 64 * 1024 * 1024;
/// Hard ceiling: per-session packets per second.
pub const MAX_UDP_RATE_SESSION_PACKETS: u32 = 40_000;
/// Hard ceiling: per-session bytes per second.
pub const MAX_UDP_RATE_SESSION_BYTES: u64 = 256 * 1024 * 1024;
/// Hard ceiling: reply bytes allowed per inbound byte.
pub const MAX_UDP_REPLY_FACTOR: u64 = 16;
/// Hard ceiling: flat reply allowance per mapping (one maximum
/// datagram, so a spoofed packet can never buy more than that
/// before it must send real inbound bytes).
pub const MAX_UDP_REPLY_ALLOWANCE_BYTES: u64 = tunnello_proto::MAX_UDP_DATAGRAM as u64;

/// Operator-configurable UDP rate-limit + reply-budget caps
/// (lab.19). Defaults are exactly the lab.18 lab constants, so an
/// operator who sets nothing sees no behaviour change. Every cap
/// is both-directions combined over a fixed 1-second window,
/// except the reply budget, which is over a mapping's whole life:
/// total reply bytes to one source <= `reply_factor` x inbound
/// bytes from that source + `reply_allowance_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpLimits {
    /// Per-source datagram cap per second, both directions combined.
    pub rate_source_packets: u32,
    /// Per-source byte cap per second, both directions combined.
    pub rate_source_bytes: u64,
    /// Per-session datagram cap per second, both directions combined.
    pub rate_session_packets: u32,
    /// Per-session byte cap per second, both directions combined.
    pub rate_session_bytes: u64,
    /// Reply bytes allowed per inbound byte over a mapping's life.
    pub reply_factor: u64,
    /// Flat reply allowance per mapping, so a small request can
    /// still draw a normal-sized response (e.g. a DNS answer to a
    /// tiny query). Zero is a legitimate strict choice.
    pub reply_allowance_bytes: u64,
}

impl Default for UdpLimits {
    fn default() -> Self {
        Self {
            rate_source_packets: 1000,
            rate_source_bytes: 4 * 1024 * 1024,
            rate_session_packets: 4000,
            rate_session_bytes: 32 * 1024 * 1024,
            reply_factor: 4,
            reply_allowance_bytes: 4096,
        }
    }
}

impl UdpLimits {
    /// Fail-closed validation, run at broker startup for both the
    /// library config and the CLI flags. A zero rate/factor would
    /// either brick UDP silently or be read as "unlimited"
    /// somewhere; a value past the hard ceiling would reopen the
    /// amplification hole the caps exist to close; a session cap
    /// below the per-source cap is incoherent (one source could
    /// never reach its own allowance). All refuse startup.
    pub fn validate(&self) -> Result<(), String> {
        for (name, value, max) in [
            (
                "udp rate_source_packets",
                u64::from(self.rate_source_packets),
                u64::from(MAX_UDP_RATE_SOURCE_PACKETS),
            ),
            (
                "udp rate_source_bytes",
                self.rate_source_bytes,
                MAX_UDP_RATE_SOURCE_BYTES,
            ),
            (
                "udp rate_session_packets",
                u64::from(self.rate_session_packets),
                u64::from(MAX_UDP_RATE_SESSION_PACKETS),
            ),
            (
                "udp rate_session_bytes",
                self.rate_session_bytes,
                MAX_UDP_RATE_SESSION_BYTES,
            ),
            ("udp reply_factor", self.reply_factor, MAX_UDP_REPLY_FACTOR),
        ] {
            if value == 0 || value > max {
                return Err(format!("{name} must be within 1..={max}"));
            }
        }
        if self.reply_allowance_bytes > MAX_UDP_REPLY_ALLOWANCE_BYTES {
            return Err(format!(
                "udp reply_allowance_bytes must be within 0..={MAX_UDP_REPLY_ALLOWANCE_BYTES}"
            ));
        }
        if self.rate_session_packets < self.rate_source_packets {
            return Err("udp rate_session_packets must be >= rate_source_packets".to_string());
        }
        if self.rate_session_bytes < self.rate_source_bytes {
            return Err("udp rate_session_bytes must be >= rate_source_bytes".to_string());
        }
        Ok(())
    }
}

/// One public source <-> mapping ID association.
#[derive(Debug, Clone)]
pub(crate) struct UdpMapping {
    pub(crate) id: u32,
    pub(crate) source: SocketAddr,
    /// Last inbound datagram from `source`. Replies never refresh it.
    last_inbound: Instant,
    inbound_bytes: u64,
    outbound_bytes: u64,
}

impl UdpMapping {
    fn is_expired(&self, now: Instant, idle: Duration) -> bool {
        now.saturating_duration_since(self.last_inbound) >= idle
    }

    /// Reply-budget check for one more outbound datagram of `len`.
    fn reply_allowed(&self, len: u64, limits: &UdpLimits) -> bool {
        let budget = self
            .inbound_bytes
            .saturating_mul(limits.reply_factor)
            .saturating_add(limits.reply_allowance_bytes);
        self.outbound_bytes.saturating_add(len) <= budget
    }
}

/// Source mappings for one session, keyed both ways. IDs come from
/// the session stream-ID allocator (odd, monotonic, never reused),
/// so a late datagram for an expired mapping can never land on a
/// new mapping.
#[derive(Default)]
pub(crate) struct UdpMappings {
    by_source: HashMap<SocketAddr, u32>,
    by_id: HashMap<u32, UdpMapping>,
}

impl UdpMappings {
    pub(crate) fn len(&self) -> usize {
        self.by_id.len()
    }

    pub(crate) fn id_for_source(&self, source: SocketAddr) -> Option<u32> {
        self.by_source.get(&source).copied()
    }

    /// Insert a fresh mapping. The caller has already charged the
    /// token stream slot and allocated `id`.
    pub(crate) fn insert(&mut self, id: u32, source: SocketAddr, now: Instant) {
        self.by_source.insert(source, id);
        self.by_id.insert(
            id,
            UdpMapping {
                id,
                source,
                last_inbound: now,
                inbound_bytes: 0,
                outbound_bytes: 0,
            },
        );
    }

    /// Record a forwarded inbound datagram: refreshes idle expiry
    /// and grows the reply budget. Returns false when the mapping
    /// is gone (expired/removed between lookup and charge).
    pub(crate) fn note_inbound(&mut self, id: u32, len: u64, now: Instant) -> bool {
        match self.by_id.get_mut(&id) {
            Some(mapping) => {
                mapping.last_inbound = now;
                mapping.inbound_bytes = mapping.inbound_bytes.saturating_add(len);
                true
            }
            None => false,
        }
    }

    /// Peek one client datagram for mapping `id`: the mapping must
    /// exist, be unexpired, and stay inside its reply budget.
    /// Returns the source to send to without charging anything; the
    /// caller charges rate/bandwidth first, then commits with
    /// [`UdpMappings::note_outbound`]. Every refusal is a silent
    /// drop (UDP semantics); nothing is queued.
    pub(crate) fn check_reply(
        &self,
        id: u32,
        len: u64,
        now: Instant,
        idle: Duration,
        limits: &UdpLimits,
    ) -> Option<SocketAddr> {
        let mapping = self.by_id.get(&id)?;
        if mapping.is_expired(now, idle) || !mapping.reply_allowed(len, limits) {
            return None;
        }
        Some(mapping.source)
    }

    /// Commit a reply datagram to the mapping's reply budget.
    /// Returns false when the mapping vanished since the peek.
    pub(crate) fn note_outbound(&mut self, id: u32, len: u64) -> bool {
        match self.by_id.get_mut(&id) {
            Some(mapping) => {
                mapping.outbound_bytes = mapping.outbound_bytes.saturating_add(len);
                true
            }
            None => false,
        }
    }

    /// Remove one mapping by ID (client `Close`, expiry, teardown).
    pub(crate) fn remove(&mut self, id: u32) -> Option<UdpMapping> {
        let mapping = self.by_id.remove(&id)?;
        self.by_source.remove(&mapping.source);
        Some(mapping)
    }

    /// Remove every mapping idle for at least `idle`; returns the
    /// removed IDs so the caller can release token stream slots and
    /// notify the client with `Close` frames.
    pub(crate) fn expire(&mut self, now: Instant, idle: Duration) -> Vec<u32> {
        let expired: Vec<u32> = self
            .by_id
            .values()
            .filter(|m| m.is_expired(now, idle))
            .map(|m| m.id)
            .collect();
        for id in &expired {
            self.remove(*id);
        }
        expired
    }

    /// Remove all mappings (session teardown); returns their IDs.
    pub(crate) fn clear(&mut self) -> Vec<u32> {
        let ids: Vec<u32> = self.by_id.keys().copied().collect();
        self.by_id.clear();
        self.by_source.clear();
        ids
    }
}

#[derive(Clone, Copy)]
struct Window {
    start: Instant,
    packets: u32,
    bytes: u64,
}

impl Window {
    fn fresh(now: Instant) -> Self {
        Self {
            start: now,
            packets: 0,
            bytes: 0,
        }
    }

    fn roll(&mut self, now: Instant) {
        if now.saturating_duration_since(self.start) >= RATE_WINDOW {
            *self = Self::fresh(now);
        }
    }

    fn fits(&self, packets_cap: u32, bytes_cap: u64, len: u64) -> bool {
        self.packets < packets_cap && self.bytes.saturating_add(len) <= bytes_cap
    }

    fn charge(&mut self, len: u64) {
        self.packets = self.packets.saturating_add(1);
        self.bytes = self.bytes.saturating_add(len);
    }
}

/// Fixed-window datagram rate limiter for one session. One instance
/// is shared by both directions so a source cannot double its
/// allowance by splitting request/reply traffic.
pub(crate) struct DatagramRateLimiter {
    limits: UdpLimits,
    per_source: HashMap<SocketAddr, Window>,
    session: Option<Window>,
}

impl Default for DatagramRateLimiter {
    fn default() -> Self {
        Self::new(UdpLimits::default())
    }
}

impl DatagramRateLimiter {
    pub(crate) fn new(limits: UdpLimits) -> Self {
        Self {
            limits,
            per_source: HashMap::new(),
            session: None,
        }
    }

    /// Charge one datagram of `len` bytes for `source` if every cap
    /// (per-source packets/bytes, session packets/bytes) allows it.
    /// A refused datagram charges nothing, so the next window starts
    /// clean. New sources are refused once `MAX_RATE_ENTRIES`
    /// unexpired sources are tracked (bounded memory, fail-closed).
    pub(crate) fn check_and_charge(&mut self, source: SocketAddr, len: u64, now: Instant) -> bool {
        let mut session = self.session.unwrap_or_else(|| Window::fresh(now));
        session.roll(now);
        if !session.fits(
            self.limits.rate_session_packets,
            self.limits.rate_session_bytes,
            len,
        ) {
            self.session = Some(session);
            return false;
        }
        if !self.per_source.contains_key(&source) && self.per_source.len() >= MAX_RATE_ENTRIES {
            // Reclaim expired windows before refusing a new source.
            self.per_source
                .retain(|_, w| now.saturating_duration_since(w.start) < RATE_WINDOW);
            if self.per_source.len() >= MAX_RATE_ENTRIES {
                self.session = Some(session);
                return false;
            }
        }
        let entry = self
            .per_source
            .entry(source)
            .or_insert_with(|| Window::fresh(now));
        entry.roll(now);
        if !entry.fits(
            self.limits.rate_source_packets,
            self.limits.rate_source_bytes,
            len,
        ) {
            self.session = Some(session);
            return false;
        }
        entry.charge(len);
        session.charge(len);
        self.session = Some(session);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admit(
        mappings: &mut UdpMappings,
        id: u32,
        len: u64,
        now: Instant,
        idle: Duration,
    ) -> Option<SocketAddr> {
        let source = mappings.check_reply(id, len, now, idle, &UdpLimits::default())?;
        assert!(mappings.note_outbound(id, len));
        Some(source)
    }

    fn addr(port: u16) -> SocketAddr {
        format!("127.0.0.1:{port}").parse().unwrap()
    }

    #[test]
    fn mapping_expires_on_idle_and_replies_do_not_refresh() {
        let t0 = Instant::now();
        let idle = Duration::from_secs(30);
        let mut mappings = UdpMappings::default();
        mappings.insert(1, addr(5000), t0);
        assert!(mappings.note_inbound(1, 100, t0));
        // A reply just before expiry is admitted...
        let near = t0 + Duration::from_secs(29);
        assert_eq!(admit(&mut mappings, 1, 100, near, idle), Some(addr(5000)));
        // ...but does not refresh: at the idle boundary the mapping
        // is expired for replies and swept by expire().
        let at = t0 + idle;
        assert_eq!(admit(&mut mappings, 1, 100, at, idle), None);
        assert_eq!(mappings.expire(at, idle), vec![1]);
        assert_eq!(mappings.len(), 0);
        assert_eq!(mappings.id_for_source(addr(5000)), None);
    }

    #[test]
    fn inbound_refreshes_idle_deadline() {
        let t0 = Instant::now();
        let idle = Duration::from_secs(30);
        let mut mappings = UdpMappings::default();
        mappings.insert(1, addr(5000), t0);
        assert!(mappings.note_inbound(1, 10, t0 + Duration::from_secs(20)));
        assert!(mappings
            .expire(t0 + Duration::from_secs(49), idle)
            .is_empty());
        assert_eq!(mappings.expire(t0 + Duration::from_secs(50), idle), vec![1]);
    }

    #[test]
    fn reply_budget_caps_amplification() {
        let t0 = Instant::now();
        let idle = Duration::from_secs(30);
        let mut mappings = UdpMappings::default();
        mappings.insert(1, addr(5000), t0);
        // No inbound yet: only the flat allowance is available, and
        // a datagram past it is dropped without charging.
        assert_eq!(
            admit(
                &mut mappings,
                1,
                UdpLimits::default().reply_allowance_bytes + 1,
                t0,
                idle
            ),
            None
        );
        assert_eq!(
            admit(
                &mut mappings,
                1,
                UdpLimits::default().reply_allowance_bytes,
                t0,
                idle
            ),
            Some(addr(5000))
        );
        // Allowance spent; budget grows only with inbound bytes
        // (100 in -> 400 more reply bytes).
        assert_eq!(admit(&mut mappings, 1, 1, t0, idle), None);
        assert!(mappings.note_inbound(1, 100, t0));
        assert_eq!(admit(&mut mappings, 1, 400, t0, idle), Some(addr(5000)));
        assert_eq!(admit(&mut mappings, 1, 1, t0, idle), None);
        // Unknown mapping ID: never forwarded.
        assert_eq!(admit(&mut mappings, 99, 1, t0, idle), None);
    }

    #[test]
    fn rate_limiter_caps_per_source_and_recovers_next_window() {
        let t0 = Instant::now();
        let mut limiter = DatagramRateLimiter::default();
        // Byte cap binds first at this size: 4 MiB / 64 KiB = 64.
        let big = 64 * 1024u64;
        let mut admitted = 0;
        for _ in 0..200 {
            if limiter.check_and_charge(addr(5000), big, t0) {
                admitted += 1;
            }
        }
        assert_eq!(
            admitted,
            (UdpLimits::default().rate_source_bytes / big) as usize
        );
        // A different source still has its own allowance.
        assert!(limiter.check_and_charge(addr(5001), big, t0));
        // Next window: allowance restored.
        let next = t0 + RATE_WINDOW;
        assert!(limiter.check_and_charge(addr(5000), big, next));
    }

    #[test]
    fn rate_limiter_packet_cap_and_session_cap() {
        let t0 = Instant::now();
        let mut limiter = DatagramRateLimiter::default();
        // Empty datagrams: packet cap binds (bytes never do).
        let mut admitted = 0;
        for _ in 0..(UdpLimits::default().rate_source_packets + 10) {
            if limiter.check_and_charge(addr(5000), 0, t0) {
                admitted += 1;
            }
        }
        assert_eq!(admitted, UdpLimits::default().rate_source_packets as usize);
        // Session cap across sources: fill with fresh sources.
        let mut limiter = DatagramRateLimiter::default();
        let mut admitted = 0;
        for port in 0..(UdpLimits::default().rate_session_packets + 10) {
            if limiter.check_and_charge(addr(10_000 + port as u16), 0, t0) {
                admitted += 1;
            }
        }
        assert_eq!(admitted, UdpLimits::default().rate_session_packets as usize);
    }

    #[test]
    fn udp_limits_default_is_lab18_and_valid() {
        let d = UdpLimits::default();
        assert_eq!(
            (d.rate_source_packets, d.rate_source_bytes),
            (1000, 4 * 1024 * 1024)
        );
        assert_eq!(
            (d.rate_session_packets, d.rate_session_bytes),
            (4000, 32 * 1024 * 1024)
        );
        assert_eq!((d.reply_factor, d.reply_allowance_bytes), (4, 4096));
        assert!(d.validate().is_ok());
        // Every hard ceiling itself is accepted.
        let maxed = UdpLimits {
            rate_source_packets: MAX_UDP_RATE_SOURCE_PACKETS,
            rate_source_bytes: MAX_UDP_RATE_SOURCE_BYTES,
            rate_session_packets: MAX_UDP_RATE_SESSION_PACKETS,
            rate_session_bytes: MAX_UDP_RATE_SESSION_BYTES,
            reply_factor: MAX_UDP_REPLY_FACTOR,
            reply_allowance_bytes: MAX_UDP_REPLY_ALLOWANCE_BYTES,
        };
        assert!(maxed.validate().is_ok());
        // Zero allowance is a legitimate strict choice.
        assert!(UdpLimits {
            reply_allowance_bytes: 0,
            ..d
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn udp_limits_validate_fails_closed() {
        let d = UdpLimits::default();
        let bad = [
            UdpLimits {
                rate_source_packets: 0,
                ..d
            },
            UdpLimits {
                rate_source_bytes: 0,
                ..d
            },
            UdpLimits {
                rate_session_packets: 0,
                ..d
            },
            UdpLimits {
                rate_session_bytes: 0,
                ..d
            },
            UdpLimits {
                reply_factor: 0,
                ..d
            },
            UdpLimits {
                rate_source_packets: MAX_UDP_RATE_SOURCE_PACKETS + 1,
                rate_session_packets: MAX_UDP_RATE_SESSION_PACKETS,
                ..d
            },
            UdpLimits {
                rate_source_bytes: MAX_UDP_RATE_SOURCE_BYTES + 1,
                rate_session_bytes: MAX_UDP_RATE_SESSION_BYTES,
                ..d
            },
            UdpLimits {
                rate_session_packets: MAX_UDP_RATE_SESSION_PACKETS + 1,
                ..d
            },
            UdpLimits {
                rate_session_bytes: MAX_UDP_RATE_SESSION_BYTES + 1,
                ..d
            },
            UdpLimits {
                reply_factor: MAX_UDP_REPLY_FACTOR + 1,
                ..d
            },
            UdpLimits {
                reply_allowance_bytes: MAX_UDP_REPLY_ALLOWANCE_BYTES + 1,
                ..d
            },
            // Incoherent: session cap below per-source cap.
            UdpLimits {
                rate_source_packets: 2000,
                rate_session_packets: 1999,
                ..d
            },
            UdpLimits {
                rate_source_bytes: 8 * 1024 * 1024,
                rate_session_bytes: 8 * 1024 * 1024 - 1,
                ..d
            },
        ];
        assert_eq!(bad.len(), 13);
        for (i, limits) in bad.iter().enumerate() {
            assert!(limits.validate().is_err(), "case {i} must refuse");
        }
    }

    #[test]
    fn custom_limits_tighten_and_loosen_within_ceilings() {
        let t0 = Instant::now();
        // Tightened packet cap binds at the configured value.
        let tight = UdpLimits {
            rate_source_packets: 2,
            rate_session_packets: 3,
            ..UdpLimits::default()
        };
        let mut limiter = DatagramRateLimiter::new(tight);
        assert!(limiter.check_and_charge(addr(5000), 0, t0));
        assert!(limiter.check_and_charge(addr(5000), 0, t0));
        assert!(!limiter.check_and_charge(addr(5000), 0, t0));
        // Session cap 3 still admits one datagram from another source.
        assert!(limiter.check_and_charge(addr(5001), 0, t0));
        assert!(!limiter.check_and_charge(addr(5002), 0, t0));
        // Loosened reply budget: factor 8, no allowance. 100 in
        // buys exactly 800 out; the default factor 4 would buy 400.
        let loose = UdpLimits {
            reply_factor: 8,
            reply_allowance_bytes: 0,
            ..UdpLimits::default()
        };
        let idle = Duration::from_secs(30);
        let mut mappings = UdpMappings::default();
        mappings.insert(1, addr(5000), t0);
        assert!(mappings.note_inbound(1, 100, t0));
        let src = mappings.check_reply(1, 800, t0, idle, &loose);
        assert_eq!(src, Some(addr(5000)));
        assert!(mappings.note_outbound(1, 800));
        assert_eq!(mappings.check_reply(1, 1, t0, idle, &loose), None);
        // Tightened budget factor 1 allowance 0: 100 in, 101 out refused.
        let strict = UdpLimits {
            reply_factor: 1,
            reply_allowance_bytes: 0,
            ..UdpLimits::default()
        };
        let mut mappings = UdpMappings::default();
        mappings.insert(1, addr(5000), t0);
        assert!(mappings.note_inbound(1, 100, t0));
        assert_eq!(mappings.check_reply(1, 101, t0, idle, &strict), None);
        assert_eq!(
            mappings.check_reply(1, 100, t0, idle, &strict),
            Some(addr(5000))
        );
    }
}
