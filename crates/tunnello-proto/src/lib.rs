//! Tunnello protocol v2 — I/O-free core shared by broker and client.
//!
//! Wire format, handshake, flow control and the anti-SSRF invariant are
//! specified in `docs/protocol.md` at the workspace root. This crate only
//! provides pure building blocks: frame codec, typed control messages,
//! credit-window accounting, slug generation/validation and token
//! generation/hashing. It performs no network or file I/O, never panics on
//! peer-supplied bytes, and reports every failure as a typed [`ProtoError`].
//!
//! Transport contract: one WebSocket binary message carries exactly one
//! frame. Use [`Frame::encode`] to produce the message bytes and
//! [`Frame::decode_exact`] to parse a received message. [`Frame::decode`]
//! additionally supports stream transports by returning the number of bytes
//! consumed.

#![forbid(unsafe_code)]

mod control;
mod frame;
mod slug;
mod token;
mod window;

pub use control::{
    ErrorPayload, Hello, HelloAck, Limits, Open, OpenAck, PingPong, TunnelKind, TunnelRequest,
    UdpRegister, UdpRegisterAck, WindowUpdate,
};
pub use frame::{is_broker_stream, Frame, Opcode, PeerRole, StreamIdAllocator};
pub use slug::{generate_slug, is_reserved_slug, is_valid_slug, validate_slug, RESERVED_SLUGS};
pub use token::{
    constant_time_eq, generate_token, hash_token, parse_token, validate_token_format,
    verify_token_hash, Token,
};
pub use window::{RecvWindow, SendWindow, SessionWindow};

/// Protocol version implemented by this crate.
pub const PROTOCOL_VERSION: u16 = 2;
/// Frame magic bytes: ASCII "TN".
pub const MAGIC: [u8; 2] = *b"TN";
/// Fixed frame header length in bytes. See `docs/protocol.md` for the layout.
pub const HEADER_LEN: usize = 14;
/// Hard cap on one frame's payload: 64 KiB. Larger payloads are a protocol
/// error in both directions (encode and decode).
pub const MAX_FRAME_PAYLOAD: usize = 64 * 1024;
/// Recommended `Data` chunk size: 32 KiB.
pub const RECOMMENDED_CHUNK: usize = 32 * 1024;
/// Initial per-stream credit window granted to the peer: 64 KiB.
pub const INITIAL_WINDOW: u32 = 64 * 1024;
/// Hard cap on one stream's credit window: 16 MiB. A `WindowUpdate` that
/// would push a window past this cap is a protocol error.
pub const MAX_WINDOW: u32 = 16 * 1024 * 1024;
/// Hard cap on concurrent streams per session.
pub const MAX_STREAMS: u32 = 2048;
/// Hard cap on tunnels (HTTP + TCP + UDP) in one session. Only three
/// kinds exist today and a duplicate kind in `Hello` is refused, so
/// this is headroom for future kinds, not a throughput knob: each
/// tunnel can bind a public listener, and the cap bounds how many
/// one session may hold. There is no unlimited value; operator and
/// token configuration alike validate inside `1..=MAX_TUNNELS`
/// (fail-closed, lab.20 lane A).
pub const MAX_TUNNELS: u32 = 16;
/// Hard cap on the aggregate credit a receiver may have outstanding across
/// all streams of one session: 64 MiB. Enforced with [`SessionWindow`].
pub const MAX_SESSION_WINDOW: u32 = 64 * 1024 * 1024;
/// Hard cap on one UDP datagram carried by an `UdpDatagram` frame:
/// 65,507 bytes, the largest IPv4 UDP payload and therefore <= 64 KiB.
/// Larger datagrams are refused at encode and decode (fail-closed);
/// they are never fragmented by the tunnel.
pub const MAX_UDP_DATAGRAM: usize = 65_507;
/// Hard cap on concurrent UDP source mappings in one session. Each
/// mapping also consumes one token stream slot, so a lower
/// `Limits::max_streams` binds first.
pub const MAX_UDP_SESSIONS: u32 = 256;
/// Default idle lifetime of a UDP source mapping, in seconds. Short on
/// purpose: a mapping is the only thing that lets client datagrams
/// reach a public source, so it must not outlive the exchange.
pub const UDP_IDLE_TIMEOUT_SECS: u64 = 30;
/// Slug length in Crockford base32 characters (16 × 5 bits ≈ 80 bits).
pub const SLUG_LEN: usize = 16;
/// Raw entropy bytes in a token before base64url encoding.
pub const TOKEN_BYTES: usize = 32;
/// Token string prefix.
pub const TOKEN_PREFIX: &str = "tnl_";

/// Every failure this crate can report. Peer-triggered variants mean the
/// session must be torn down; they are never recoverable per-frame.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtoError {
    #[error("frame truncated: need {needed} bytes, have {have}")]
    Truncated { needed: usize, have: usize },
    #[error("bad frame magic")]
    BadMagic,
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("unknown opcode {0}")]
    UnknownOpcode(u8),
    #[error("unknown frame flags {0:#06x}")]
    UnknownFlags(u16),
    #[error("payload too large: {len} bytes (max {MAX_FRAME_PAYLOAD})")]
    PayloadTooLarge { len: usize },
    #[error("trailing bytes after frame: {0} extra byte(s) in message")]
    TrailingBytes(usize),
    #[error("opcode {opcode:?} requires a non-zero stream_id")]
    ZeroStreamId { opcode: Opcode },
    #[error("opcode {opcode:?} is session-level and requires stream_id 0, got {stream_id}")]
    NonZeroStreamId { opcode: Opcode, stream_id: u32 },
    #[error("Data frame with empty payload (use HalfClose for EOF)")]
    EmptyData,
    #[error("UDP datagram too large: {len} bytes (max {MAX_UDP_DATAGRAM})")]
    DatagramTooLarge { len: usize },
    #[error("opcode {opcode:?} must have an empty payload, got {len} byte(s)")]
    UnexpectedPayload { opcode: Opcode, len: usize },
    #[error("invalid control payload JSON: {0}")]
    InvalidControlJson(String),
    #[error("send window exhausted: tried to send {attempted} byte(s) with {available} credit")]
    WindowExhausted { attempted: u32, available: u32 },
    #[error("window update overflow: {current} + {credit} exceeds cap {cap}")]
    WindowOverflow { current: u32, credit: u32, cap: u32 },
    #[error("peer sent {attempted} byte(s) beyond granted credit {available}")]
    CreditExceeded { attempted: u32, available: u32 },
    #[error("session window cap exceeded: {current} + {credit} exceeds {MAX_SESSION_WINDOW}")]
    SessionWindowExceeded { current: u32, credit: u32 },
    #[error("stream_id space exhausted for this session")]
    StreamIdExhausted,
    #[error("invalid slug: {0}")]
    InvalidSlug(String),
    #[error("slug is reserved: {0}")]
    ReservedSlug(String),
    #[error("invalid token format")]
    InvalidTokenFormat,
    #[error("invalid limits: {0}")]
    InvalidLimits(String),
}
