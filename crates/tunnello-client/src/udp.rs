//! UDP datagram forwarding to the fixed local target (lab.18 lane B).
//!
//! Anti-SSRF invariant, same as the TCP/HTTP paths: the destination
//! is `ClientConfig::udp_target`, fixed by local configuration and
//! validated by `validate_target` (loopback unless explicitly
//! allowed, link-local/metadata always refused). Nothing on the
//! wire — `UdpRegister`, `UdpRegisterAck`, `UdpDatagram` — carries
//! a destination, and this module never derives one from a frame.
//! The only thing a broker frame selects is a mapping ID.
//!
//! Per mapping the client holds one *connected* UDP socket to the
//! fixed target: `connect()` makes the kernel drop datagrams from
//! any other source, so a LAN neighbour cannot inject replies into
//! a mapping. Datagrams are dropped, never queued without bound,
//! when a queue is full — UDP semantics, and a slow local service
//! must not block the session reader.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tunnello_proto::{Frame, Opcode, UdpRegisterAck, MAX_UDP_DATAGRAM, MAX_UDP_SESSIONS};

use crate::{sanitize_terminal, ClientError, Outbound, Result, StreamEvent};

/// Broker-advertised UDP caps from a successful `UdpRegisterAck`,
/// already validated against the protocol hard caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpCaps {
    /// Public UDP port the broker bound for this session.
    pub udp_port: u16,
    /// Mapping idle expiry the broker enforces (from the last
    /// inbound datagram; client replies do not extend it).
    pub idle_timeout: Duration,
    /// Largest datagram forwarded in either direction.
    pub max_datagram: usize,
    /// Most concurrent source mappings in this session.
    pub max_sessions: u32,
}

/// Validate a `UdpRegisterAck`. A refusal (`ok: false`) is fatal:
/// the operator configured a UDP target the broker/token will not
/// serve (missing `udp` scope, `max_tunnels` too small, …), and
/// retrying hot would fail identically. Caps outside the protocol
/// hard limits are a protocol error — the client never trusts
/// broker-advertised numbers beyond them.
pub fn validate_ack(ack: &UdpRegisterAck) -> Result<UdpCaps> {
    if !ack.ok {
        let reason = ack
            .error
            .as_deref()
            .map(sanitize_terminal)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "no reason given".to_string());
        return Err(ClientError::Fatal(format!(
            "broker refused the UDP tunnel: {reason} \
             (check the token has the udp scope and max_tunnels covers it)"
        )));
    }
    let udp_port = match ack.udp_port {
        Some(port) if port != 0 => port,
        _ => {
            return Err(ClientError::Protocol(
                "UdpRegisterAck ok but no usable udp_port".into(),
            ))
        }
    };
    if ack.idle_timeout_secs == 0 || ack.idle_timeout_secs > 300 {
        return Err(ClientError::Protocol(format!(
            "UdpRegisterAck idle_timeout_secs {} outside 1..=300",
            ack.idle_timeout_secs
        )));
    }
    if ack.max_datagram == 0 || ack.max_datagram as usize > MAX_UDP_DATAGRAM {
        return Err(ClientError::Protocol(format!(
            "UdpRegisterAck max_datagram {} outside 1..={MAX_UDP_DATAGRAM}",
            ack.max_datagram
        )));
    }
    if ack.max_sessions == 0 || ack.max_sessions > MAX_UDP_SESSIONS {
        return Err(ClientError::Protocol(format!(
            "UdpRegisterAck max_sessions {} outside 1..={MAX_UDP_SESSIONS}",
            ack.max_sessions
        )));
    }
    Ok(UdpCaps {
        udp_port,
        idle_timeout: Duration::from_secs(ack.idle_timeout_secs),
        max_datagram: ack.max_datagram as usize,
        max_sessions: ack.max_sessions,
    })
}

/// What the session loop should do with one inbound `UdpDatagram`.
/// Pure decision (no sockets) so the fail-closed rules are unit
/// testable in sandboxes that forbid UDP `sendto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DatagramPlan {
    /// Forward on the existing mapping's channel.
    Forward,
    /// First datagram of a new mapping: spawn its relay task.
    Create,
    /// Drop silently (UDP semantics): mapping table full or the
    /// datagram exceeds the broker-advertised cap.
    Drop,
    /// Count as a session anomaly: UDP not registered, or an ID
    /// outside the broker's odd allocation space.
    Anomaly,
}

struct Mapping {
    tx: mpsc::Sender<Vec<u8>>,
    task: JoinHandle<()>,
}

/// Mapping table for one session. `caps` is `None` until the
/// broker's `UdpRegisterAck` succeeds — before that (or when no
/// UDP target is configured at all) every datagram is an anomaly
/// and nothing is forwarded anywhere.
#[derive(Default)]
pub(crate) struct UdpRegistry {
    caps: Option<UdpCaps>,
    mappings: HashMap<u32, Mapping>,
}

impl UdpRegistry {
    pub(crate) fn new(caps: Option<UdpCaps>) -> Self {
        Self {
            caps,
            mappings: HashMap::new(),
        }
    }

    pub(crate) fn caps(&self) -> Option<UdpCaps> {
        self.caps
    }

    pub(crate) fn plan(&self, id: u32, payload_len: usize) -> DatagramPlan {
        let Some(caps) = self.caps else {
            return DatagramPlan::Anomaly;
        };
        if id.is_multiple_of(2) {
            return DatagramPlan::Anomaly;
        }
        if payload_len > caps.max_datagram {
            return DatagramPlan::Drop;
        }
        if self.mappings.contains_key(&id) {
            return DatagramPlan::Forward;
        }
        if self.mappings.len() as u32 >= caps.max_sessions {
            return DatagramPlan::Drop;
        }
        DatagramPlan::Create
    }

    /// Queue one datagram on an existing mapping. A full queue
    /// drops the datagram (never blocks the session reader); a
    /// dead relay removes the mapping so a later datagram for the
    /// same ID is planned fresh.
    pub(crate) fn forward(&mut self, id: u32, payload: Vec<u8>) {
        let dead = match self.mappings.get(&id) {
            Some(mapping) => match mapping.tx.try_send(payload) {
                Ok(()) => false,
                Err(mpsc::error::TrySendError::Full(_)) => false,
                Err(mpsc::error::TrySendError::Closed(_)) => true,
            },
            None => false,
        };
        if dead {
            if let Some(mapping) = self.mappings.remove(&id) {
                mapping.task.abort();
            }
        }
    }

    pub(crate) fn insert(&mut self, id: u32, tx: mpsc::Sender<Vec<u8>>, task: JoinHandle<()>) {
        self.mappings.insert(id, Mapping { tx, task });
    }

    /// Broker `Close` for a mapping: drop the socket immediately,
    /// send nothing back. Returns false when the ID is not a UDP
    /// mapping (the caller then tries the stream table).
    pub(crate) fn on_close(&mut self, id: u32) -> bool {
        match self.mappings.remove(&id) {
            Some(mapping) => {
                mapping.task.abort();
                true
            }
            None => false,
        }
    }

    /// Relay task ended on its own (local error / idle expiry).
    pub(crate) fn on_ended(&mut self, id: u32) {
        self.mappings.remove(&id);
    }

    pub(crate) fn shutdown(&mut self) {
        for (_, mapping) in self.mappings.drain() {
            mapping.task.abort();
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.mappings.len()
    }
}

/// Grace beyond the broker's idle timeout before the client drops
/// a mapping socket locally. The broker expires from the last
/// *inbound* datagram and sends `Close`; this only reaps sockets
/// whose `Close` never arrives, aligned to the same clock.
const IDLE_GRACE: Duration = Duration::from_secs(5);

/// Per-mapping queue bound. 16 × 65,507 B worst case per mapping,
/// and a full queue drops instead of growing.
pub(crate) const MAPPING_QUEUE: usize = 16;

/// Relay one mapping between the broker (channels) and the fixed
/// local UDP target (one connected socket). Runs as its own task;
/// every failure ends only this mapping and tells the broker with
/// `Close` so its slot is freed.
pub(crate) async fn relay_udp(
    id: u32,
    target: SocketAddr,
    caps: UdpCaps,
    mut rx: mpsc::Receiver<Vec<u8>>,
    outbound: mpsc::Sender<Outbound>,
    events: mpsc::Sender<StreamEvent>,
) {
    let bind_addr = match target.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = match UdpSocket::bind(bind_addr).await {
        Ok(socket) => socket,
        Err(_) => {
            close_mapping(id, &outbound, &events).await;
            return;
        }
    };
    // Connected socket: the kernel only delivers datagrams from
    // the fixed target, and send() can only go to that target.
    if socket.connect(target).await.is_err() {
        close_mapping(id, &outbound, &events).await;
        return;
    }

    // +1 so an over-cap local datagram is detected and dropped
    // whole, never truncated into a valid-looking one.
    let mut buf = vec![0u8; caps.max_datagram + 1];
    let mut deadline = tokio::time::Instant::now() + caps.idle_timeout + IDLE_GRACE;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                close_mapping(id, &outbound, &events).await;
                return;
            }
            msg = rx.recv() => {
                match msg {
                    // Session ending / broker Close: drop quietly.
                    None => break,
                    Some(payload) => {
                        deadline = tokio::time::Instant::now()
                            + caps.idle_timeout + IDLE_GRACE;
                        if socket.send(&payload).await.is_err() {
                            close_mapping(id, &outbound, &events).await;
                            return;
                        }
                    }
                }
            }
            recv = socket.recv(&mut buf) => {
                match recv {
                    Ok(n) if n <= caps.max_datagram => {
                        if let Ok(frame) = Frame::udp_datagram(id, buf[..n].to_vec()) {
                            // Full outbound queue: drop the datagram,
                            // never block this or any other mapping.
                            let _ = outbound.try_send(Outbound::Frame(frame));
                        }
                    }
                    Ok(_) => {} // over-cap local datagram: drop whole
                    Err(_) => {
                        // e.g. ICMP port-unreachable on a connected
                        // socket: the local service is gone.
                        close_mapping(id, &outbound, &events).await;
                        return;
                    }
                }
            }
        }
    }
    let _ = events.send(StreamEvent::UdpEnded { id }).await;
}

async fn close_mapping(
    id: u32,
    outbound: &mpsc::Sender<Outbound>,
    events: &mpsc::Sender<StreamEvent>,
) {
    if let Ok(frame) = Frame::new(Opcode::Close, id, Vec::new()) {
        let _ = outbound.try_send(Outbound::Frame(frame));
    }
    let _ = events.send(StreamEvent::UdpEnded { id }).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ack_ok() -> UdpRegisterAck {
        UdpRegisterAck {
            ok: true,
            udp_port: Some(41023),
            idle_timeout_secs: 30,
            max_datagram: MAX_UDP_DATAGRAM as u32,
            max_sessions: MAX_UDP_SESSIONS,
            error: None,
        }
    }

    fn caps() -> UdpCaps {
        validate_ack(&ack_ok()).unwrap()
    }

    #[test]
    fn ack_refusal_is_fatal_and_sanitized() {
        let mut ack = ack_ok();
        ack.ok = false;
        ack.udp_port = None;
        ack.error = Some("no \x1b[31mudp scope\n".into());
        let err = validate_ack(&ack).unwrap_err();
        assert!(err.is_fatal(), "{err}");
        assert!(!err.to_string().contains('\x1b'), "{err}");
        assert!(err.to_string().contains("udp scope"), "{err}");
    }

    #[test]
    fn ack_caps_outside_hard_limits_are_protocol_errors() {
        for mutate in [
            |a: &mut UdpRegisterAck| a.udp_port = None,
            |a: &mut UdpRegisterAck| a.udp_port = Some(0),
            |a: &mut UdpRegisterAck| a.idle_timeout_secs = 0,
            |a: &mut UdpRegisterAck| a.idle_timeout_secs = 301,
            |a: &mut UdpRegisterAck| a.max_datagram = 0,
            |a: &mut UdpRegisterAck| a.max_datagram = MAX_UDP_DATAGRAM as u32 + 1,
            |a: &mut UdpRegisterAck| a.max_sessions = 0,
            |a: &mut UdpRegisterAck| a.max_sessions = MAX_UDP_SESSIONS + 1,
        ] {
            let mut ack = ack_ok();
            mutate(&mut ack);
            let err = validate_ack(&ack).unwrap_err();
            assert!(
                matches!(err, ClientError::Protocol(_)),
                "expected protocol error, got {err}"
            );
        }
        let caps = caps();
        assert_eq!(caps.udp_port, 41023);
        assert_eq!(caps.idle_timeout, Duration::from_secs(30));
        assert_eq!(caps.max_datagram, MAX_UDP_DATAGRAM);
        assert_eq!(caps.max_sessions, MAX_UDP_SESSIONS);
    }

    #[tokio::test]
    async fn registry_fail_closed_plans() {
        // Not registered (no target, or ack not yet received):
        // every datagram is an anomaly, nothing is created.
        let mut registry = UdpRegistry::new(None);
        assert_eq!(registry.plan(1, 10), DatagramPlan::Anomaly);
        assert_eq!(registry.plan(2, 10), DatagramPlan::Anomaly);

        let mut small = caps();
        small.max_sessions = 2;
        small.max_datagram = 100;
        registry = UdpRegistry::new(Some(small));
        // Even IDs are outside the broker allocation space.
        assert_eq!(registry.plan(2, 10), DatagramPlan::Anomaly);
        // Over the advertised cap: drop whole, no mapping created.
        assert_eq!(registry.plan(1, 101), DatagramPlan::Drop);
        assert_eq!(registry.plan(1, 100), DatagramPlan::Create);
        assert_eq!(registry.plan(1, 0), DatagramPlan::Create);

        // Fill the table with dummy relays and check cap + forward.
        for id in [1u32, 3] {
            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(MAPPING_QUEUE);
            let task = tokio::spawn(async move { while rx.recv().await.is_some() {} });
            registry.insert(id, tx, task);
        }
        assert_eq!(registry.len(), 2);
        assert_eq!(registry.plan(1, 10), DatagramPlan::Forward);
        assert_eq!(registry.plan(5, 10), DatagramPlan::Drop, "table full");

        // Broker Close removes exactly that mapping.
        assert!(registry.on_close(1));
        assert!(!registry.on_close(1));
        assert_eq!(registry.plan(5, 10), DatagramPlan::Create);

        // Relay ending on its own frees the slot too.
        registry.on_ended(3);
        assert_eq!(registry.len(), 0);
        registry.shutdown();
    }
}
