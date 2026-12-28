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
//!   are capped at `REPLY_FACTOR` x the bytes that source sent in,
//!   plus a small allowance. A one-packet spoof therefore buys at
//!   most a bounded, rate-limited trickle, never an open reflector.
//! - A fixed-window rate limiter caps packets and bytes per source
//!   and per session (both directions combined). Excess datagrams
//!   are dropped, never queued or delayed.
//! - Every mapping consumes one token stream slot (charged in
//!   `session.rs` via the token quota runtime) and datagram bytes
//!   are charged to the token bandwidth bucket + monthly meter.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Reply bytes allowed per inbound byte over a mapping's life.
pub(crate) const REPLY_FACTOR: u64 = 4;
/// Flat reply allowance per mapping, so a small request can still
/// draw a normal-sized response (e.g. a DNS answer to a tiny query).
pub(crate) const REPLY_ALLOWANCE_BYTES: u64 = 4096;

/// Rate-limit window. Fixed windows are deliberately simple and
/// deterministic; the worst-case burst is 2x the cap across a window
/// boundary, which the reply budget and bandwidth quota still bound.
pub(crate) const RATE_WINDOW: Duration = Duration::from_secs(1);
/// Per-source datagram cap per window, both directions combined.
pub(crate) const RATE_PER_SOURCE_PACKETS: u32 = 1000;
/// Per-source byte cap per window, both directions combined.
pub(crate) const RATE_PER_SOURCE_BYTES: u64 = 4 * 1024 * 1024;
/// Per-session datagram cap per window, both directions combined.
pub(crate) const RATE_SESSION_PACKETS: u32 = 4000;
/// Per-session byte cap per window, both directions combined.
pub(crate) const RATE_SESSION_BYTES: u64 = 32 * 1024 * 1024;
/// Bound on tracked rate-limit sources; a new source beyond this is
/// refused (dropped) rather than growing memory without limit.
pub(crate) const MAX_RATE_ENTRIES: usize = 4096;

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
    fn reply_allowed(&self, len: u64) -> bool {
        let budget = self
            .inbound_bytes
            .saturating_mul(REPLY_FACTOR)
            .saturating_add(REPLY_ALLOWANCE_BYTES);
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
    ) -> Option<SocketAddr> {
        let mapping = self.by_id.get(&id)?;
        if mapping.is_expired(now, idle) || !mapping.reply_allowed(len) {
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
#[derive(Default)]
pub(crate) struct DatagramRateLimiter {
    per_source: HashMap<SocketAddr, Window>,
    session: Option<Window>,
}

impl DatagramRateLimiter {
    /// Charge one datagram of `len` bytes for `source` if every cap
    /// (per-source packets/bytes, session packets/bytes) allows it.
    /// A refused datagram charges nothing, so the next window starts
    /// clean. New sources are refused once `MAX_RATE_ENTRIES`
    /// unexpired sources are tracked (bounded memory, fail-closed).
    pub(crate) fn check_and_charge(&mut self, source: SocketAddr, len: u64, now: Instant) -> bool {
        let mut session = self.session.unwrap_or_else(|| Window::fresh(now));
        session.roll(now);
        if !session.fits(RATE_SESSION_PACKETS, RATE_SESSION_BYTES, len) {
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
        if !entry.fits(RATE_PER_SOURCE_PACKETS, RATE_PER_SOURCE_BYTES, len) {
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
        let source = mappings.check_reply(id, len, now, idle)?;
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
            admit(&mut mappings, 1, REPLY_ALLOWANCE_BYTES + 1, t0, idle),
            None
        );
        assert_eq!(
            admit(&mut mappings, 1, REPLY_ALLOWANCE_BYTES, t0, idle),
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
        assert_eq!(admitted, (RATE_PER_SOURCE_BYTES / big) as usize);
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
        for _ in 0..(RATE_PER_SOURCE_PACKETS + 10) {
            if limiter.check_and_charge(addr(5000), 0, t0) {
                admitted += 1;
            }
        }
        assert_eq!(admitted, RATE_PER_SOURCE_PACKETS as usize);
        // Session cap across sources: fill with fresh sources.
        let mut limiter = DatagramRateLimiter::default();
        let mut admitted = 0;
        for port in 0..(RATE_SESSION_PACKETS + 10) {
            if limiter.check_and_charge(addr(10_000 + port as u16), 0, t0) {
                admitted += 1;
            }
        }
        assert_eq!(admitted, RATE_SESSION_PACKETS as usize);
    }
}
