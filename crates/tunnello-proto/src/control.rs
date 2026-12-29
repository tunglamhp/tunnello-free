//! Typed JSON control messages carried in frame payloads.
//!
//! Every struct uses `deny_unknown_fields`: a peer sending unexpected fields
//! (for example a `host`/`port` destination inside `Open`) is rejected at
//! parse time. That is deliberate — the destination of a tunnel is fixed by
//! the client's local configuration and must never be expressible on the
//! wire (anti-SSRF invariant, see `docs/protocol.md`).

use serde::{Deserialize, Serialize};

use crate::{ProtoError, INITIAL_WINDOW, MAX_STREAMS, MAX_TUNNELS, MAX_WINDOW};

/// Kind of tunnel a client exposes / a stream belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelKind {
    Http,
    Tcp,
    Udp,
}

/// One tunnel the client asks the broker to expose in its `Hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelRequest {
    pub kind: TunnelKind,
    /// Optional human-readable label for dashboards/logs. Never a hostname,
    /// never a destination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// First frame of a session, client -> broker, `stream_id == 0`.
///
/// Authentication is *not* part of this message: the token travels in the
/// `Authorization: Bearer …` header of the WebSocket upgrade request, never
/// in a frame and never in argv.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    /// Protocol versions the client supports, e.g. `[2]`.
    pub versions: Vec<u16>,
    /// Capability strings, e.g. `["http", "tcp", "half-close"]`. Unknown
    /// capabilities are ignored by the broker, never an error.
    pub capabilities: Vec<String>,
    /// Free-form client identification for logs, e.g. `"tunnello-client/0.1.0"`.
    pub client_name: String,
    /// Tunnels requested for this session (MVP: at most one `http` and one
    /// `tcp`; the broker enforces `Limits::max_tunnels`).
    pub tunnels: Vec<TunnelRequest>,
}

/// Broker's answer to `Hello`, `stream_id == 0`. On failure the broker sends
/// an `Error` frame instead and closes the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloAck {
    /// Negotiated protocol version (2).
    pub version: u16,
    /// Opaque session identifier assigned by the broker.
    pub session_id: String,
    /// Assigned slug (see [`crate::generate_slug`]); the public hostname is
    /// `<slug>.<broker domain>`.
    pub slug: String,
    /// Full public hostname for the HTTP tunnel.
    pub hostname: String,
    /// Public TCP port when a TCP tunnel was granted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_port: Option<u16>,
    /// Limits the broker will enforce for this session.
    pub limits: Limits,
}

/// Broker -> client: a public connection arrived, open a stream of this kind.
///
/// SECURITY INVARIANT: this message intentionally has **no** host, port or
/// destination field of any kind. The client connects the stream to the
/// target fixed in its own local configuration for `kind`. Adding a
/// destination field here would let a compromised/malicious broker (or
/// anyone able to impersonate one) turn every client into an SSRF proxy
/// into its LAN. `deny_unknown_fields` makes such a field a parse error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    pub kind: TunnelKind,
}

/// Client -> broker: result of an `Open`. When `ok` is false the stream is
/// dead; `error` is a short human-readable reason (no internal addresses).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenAck {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Client -> broker: register the fixed local UDP target the client
/// has configured, asking the broker to bind a public UDP port for
/// this session.
///
/// SECURITY INVARIANT: like [`Open`], this message has **no** host,
/// port or destination field; `deny_unknown_fields` makes one a parse
/// error. The target is fixed by the client's local configuration.
/// Registration is also the anti-amplification gate: before it
/// succeeds the broker has no public UDP socket for the session and
/// forwards nothing, and client datagrams for a mapping are only
/// forwarded while that mapping (created by an inbound datagram from
/// the public source) is alive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpRegister {}

/// Broker -> client: result of an [`UdpRegister`]. On success
/// `udp_port` is the public UDP port bound for this session and the
/// remaining fields advertise the caps the broker enforces; on
/// failure `ok` is false and no port was bound (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpRegisterAck {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_port: Option<u16>,
    /// Idle seconds after which a source mapping expires.
    pub idle_timeout_secs: u64,
    /// Largest datagram forwarded, in bytes
    /// ([`crate::MAX_UDP_DATAGRAM`] unless the broker is stricter).
    pub max_datagram: u32,
    /// Most concurrent source mappings in this session.
    pub max_sessions: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Session-level fatal error. The sender closes the session right after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorPayload {
    /// Machine-readable code, e.g. `"auth_failed"`, `"protocol_error"`,
    /// `"quota_exceeded"`, `"slug_unavailable"`.
    pub code: String,
    /// Human-readable detail. Must not contain tokens or internal addresses.
    pub message: String,
}

/// Liveness probe / reply. `Pong` echoes the `Ping`'s `nonce` verbatim;
/// `ts_ms` is the sender's Unix time in milliseconds (informational only —
/// deadlines are measured locally, never from the peer's clock).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PingPong {
    pub nonce: u64,
    pub ts_ms: u64,
}

/// Grants the peer `credit` additional bytes of send window on this stream.
/// `credit` must be > 0; a zero or overflowing grant is a protocol error
/// (enforced by [`crate::SendWindow::on_window_update`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowUpdate {
    pub credit: u32,
}

/// Session limits enforced by the broker and advertised in `HelloAck`.
/// `None` means "no limit configured by the operator" for the optional
/// quotas — it is not a marketing claim and the broker may still apply
/// abuse controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Max concurrent streams in the session (hard protocol cap
    /// [`MAX_STREAMS`]).
    pub max_streams: u32,
    /// Max tunnels (HTTP + TCP + UDP) per session/token (hard
    /// protocol cap [`MAX_TUNNELS`]). The broker enforces the
    /// narrower of its operator ceiling and the token value, so a
    /// token above the broker ceiling never widens a session.
    pub max_tunnels: u32,
    /// Optional sustained bandwidth cap in bits per second, enforced by the
    /// broker as one token bucket per session over the aggregate `Data`
    /// payload bytes in **both** directions combined (control frames and
    /// TLS/WebSocket overhead are not counted).
    ///
    /// Semantics are fail-closed (SEC-19): `None` means the operator
    /// explicitly configured no cap (unlimited) — the CLI spells that as
    /// `--bandwidth-bps 0` and stores `None`. A stored `Some(0)` is *not*
    /// unlimited; [`Limits::validate`] rejects it, so a migrated/corrupt
    /// record can never silently become uncapped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_bps: Option<u64>,
    /// Optional monthly transferred-bytes quota.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_bytes: Option<u64>,
    /// Initial per-stream credit window in bytes.
    pub initial_window: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_streams: MAX_STREAMS,
            max_tunnels: 2,
            bandwidth_bps: None,
            monthly_bytes: None,
            initial_window: INITIAL_WINDOW,
        }
    }
}

impl Limits {
    /// Check the limits are inside protocol hard caps. The broker must run
    /// this on operator configuration; the client must run it on a received
    /// `HelloAck` before trusting the values.
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.max_streams == 0 || self.max_streams > MAX_STREAMS {
            return Err(ProtoError::InvalidLimits(format!(
                "max_streams {} outside 1..={MAX_STREAMS}",
                self.max_streams
            )));
        }
        if self.max_tunnels == 0 || self.max_tunnels > MAX_TUNNELS {
            return Err(ProtoError::InvalidLimits(format!(
                "max_tunnels {} outside 1..={MAX_TUNNELS}",
                self.max_tunnels
            )));
        }
        if self.initial_window == 0 || self.initial_window > MAX_WINDOW {
            return Err(ProtoError::InvalidLimits(format!(
                "initial_window {} outside 1..={MAX_WINDOW}",
                self.initial_window
            )));
        }
        if self.bandwidth_bps == Some(0) {
            return Err(ProtoError::InvalidLimits(
                "bandwidth_bps must be > 0 when set".into(),
            ));
        }
        if self.monthly_bytes == Some(0) {
            return Err(ProtoError::InvalidLimits(
                "monthly_bytes must be > 0 when set".into(),
            ));
        }
        Ok(())
    }
}
