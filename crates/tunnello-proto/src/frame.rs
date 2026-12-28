//! Binary frame codec. Layout (all integers big-endian), 14-byte header:
//!
//! ```text
//! offset  size  field
//! 0       2     magic "TN" (0x54 0x4E)
//! 2       1     protocol version (= 2)
//! 3       1     opcode
//! 4       2     flags (u16, must be 0 in v2)
//! 6       4     stream_id (u32; 0 = session-level frame)
//! 10      4     payload_len (u32, <= MAX_FRAME_PAYLOAD)
//! 14      ..    payload
//! ```

use serde::{de::DeserializeOwned, Serialize};

use crate::{ProtoError, HEADER_LEN, MAGIC, MAX_FRAME_PAYLOAD, MAX_UDP_DATAGRAM, PROTOCOL_VERSION};

/// Frame opcodes. Values are part of the wire format; never renumber.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Opcode {
    /// Client -> broker, session-level, JSON [`crate::Hello`]. First frame.
    Hello = 1,
    /// Broker -> client, session-level, JSON [`crate::HelloAck`].
    HelloAck = 2,
    /// Broker -> client, per-stream, JSON [`crate::Open`]. Carries only the
    /// tunnel kind — never a host/port/destination (anti-SSRF invariant).
    Open = 3,
    /// Client -> broker, per-stream, JSON [`crate::OpenAck`].
    OpenAck = 4,
    /// Either direction, per-stream, raw bytes (1..=64 KiB).
    Data = 5,
    /// Either direction, per-stream, JSON [`crate::WindowUpdate`]: grants the
    /// peer more send credit on this stream.
    WindowUpdate = 6,
    /// Either direction, per-stream, empty payload: sender will send no more
    /// `Data` on this stream but still receives.
    HalfClose = 7,
    /// Either direction, per-stream, empty payload: abort the stream in both
    /// directions immediately.
    Close = 8,
    /// Either direction, session-level, JSON [`crate::PingPong`].
    Ping = 9,
    /// Either direction, session-level, JSON [`crate::PingPong`] echoing the
    /// `Ping` nonce.
    Pong = 10,
    /// Either direction, session-level, JSON [`crate::ErrorPayload`]. The
    /// sender closes the session after sending this.
    Error = 11,
    /// Client -> broker, session-level, JSON [`crate::UdpRegister`].
    /// Declares the client has a fixed local UDP target configured.
    /// Carries no destination. The broker binds no public UDP socket
    /// and forwards no datagram before this registration succeeds
    /// (anti-amplification invariant, docs/protocol.md).
    UdpRegister = 12,
    /// Broker -> client, session-level, JSON [`crate::UdpRegisterAck`]:
    /// the public UDP port now bound for this session, or a refusal.
    UdpRegisterAck = 13,
    /// Either direction, per-mapping, one raw UDP datagram
    /// (0..=[`crate::MAX_UDP_DATAGRAM`] bytes; empty datagrams are
    /// legal UDP and are carried as-is). `stream_id` is the broker's
    /// source-mapping ID; the payload carries no address in either
    /// direction.
    UdpDatagram = 14,
}

impl Opcode {
    pub fn from_u8(value: u8) -> Result<Self, ProtoError> {
        Ok(match value {
            1 => Self::Hello,
            2 => Self::HelloAck,
            3 => Self::Open,
            4 => Self::OpenAck,
            5 => Self::Data,
            6 => Self::WindowUpdate,
            7 => Self::HalfClose,
            8 => Self::Close,
            9 => Self::Ping,
            10 => Self::Pong,
            11 => Self::Error,
            12 => Self::UdpRegister,
            13 => Self::UdpRegisterAck,
            14 => Self::UdpDatagram,
            other => return Err(ProtoError::UnknownOpcode(other)),
        })
    }

    /// Session-level opcodes must carry `stream_id == 0`; all others must
    /// carry a non-zero `stream_id`.
    pub fn is_session_level(self) -> bool {
        matches!(
            self,
            Self::Hello
                | Self::HelloAck
                | Self::Ping
                | Self::Pong
                | Self::Error
                | Self::UdpRegister
                | Self::UdpRegisterAck
        )
    }

    /// Whether the payload is a JSON control message.
    pub fn has_json_payload(self) -> bool {
        matches!(
            self,
            Self::Hello
                | Self::HelloAck
                | Self::Open
                | Self::OpenAck
                | Self::WindowUpdate
                | Self::Ping
                | Self::Pong
                | Self::Error
                | Self::UdpRegister
                | Self::UdpRegisterAck
        )
    }
}

/// One protocol frame. Construct via [`Frame::new`], [`Frame::json`] or
/// [`Frame::data`] so invariants are checked before encoding; decoding
/// checks the same invariants on peer bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub opcode: Opcode,
    pub flags: u16,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

impl Frame {
    /// Build a frame, validating opcode/stream/payload invariants.
    pub fn new(opcode: Opcode, stream_id: u32, payload: Vec<u8>) -> Result<Self, ProtoError> {
        let frame = Self {
            opcode,
            flags: 0,
            stream_id,
            payload,
        };
        frame.validate()?;
        Ok(frame)
    }

    /// Build a frame whose payload is `value` serialised as JSON. Only valid
    /// for opcodes with a JSON payload.
    pub fn json<T: Serialize>(
        opcode: Opcode,
        stream_id: u32,
        value: &T,
    ) -> Result<Self, ProtoError> {
        if !opcode.has_json_payload() {
            return Err(ProtoError::InvalidControlJson(format!(
                "opcode {opcode:?} does not carry a JSON payload"
            )));
        }
        let payload =
            serde_json::to_vec(value).map_err(|e| ProtoError::InvalidControlJson(e.to_string()))?;
        Self::new(opcode, stream_id, payload)
    }

    /// Build a `Data` frame from raw bytes.
    pub fn data(stream_id: u32, payload: Vec<u8>) -> Result<Self, ProtoError> {
        Self::new(Opcode::Data, stream_id, payload)
    }

    /// Build an `UdpDatagram` frame carrying exactly one datagram for
    /// mapping `stream_id`. Empty payloads are legal (empty UDP
    /// datagram); payloads over [`crate::MAX_UDP_DATAGRAM`] are refused.
    pub fn udp_datagram(stream_id: u32, payload: Vec<u8>) -> Result<Self, ProtoError> {
        Self::new(Opcode::UdpDatagram, stream_id, payload)
    }

    /// Parse this frame's payload as JSON control message `T`.
    pub fn parse_json<T: DeserializeOwned>(&self) -> Result<T, ProtoError> {
        serde_json::from_slice(&self.payload)
            .map_err(|e| ProtoError::InvalidControlJson(e.to_string()))
    }

    fn validate(&self) -> Result<(), ProtoError> {
        if self.flags != 0 {
            return Err(ProtoError::UnknownFlags(self.flags));
        }
        if self.payload.len() > MAX_FRAME_PAYLOAD {
            return Err(ProtoError::PayloadTooLarge {
                len: self.payload.len(),
            });
        }
        if self.opcode.is_session_level() {
            if self.stream_id != 0 {
                return Err(ProtoError::NonZeroStreamId {
                    opcode: self.opcode,
                    stream_id: self.stream_id,
                });
            }
        } else if self.stream_id == 0 {
            return Err(ProtoError::ZeroStreamId {
                opcode: self.opcode,
            });
        }
        match self.opcode {
            Opcode::Data if self.payload.is_empty() => return Err(ProtoError::EmptyData),
            Opcode::UdpDatagram if self.payload.len() > MAX_UDP_DATAGRAM => {
                return Err(ProtoError::DatagramTooLarge {
                    len: self.payload.len(),
                })
            }
            Opcode::HalfClose | Opcode::Close if !self.payload.is_empty() => {
                return Err(ProtoError::UnexpectedPayload {
                    opcode: self.opcode,
                    len: self.payload.len(),
                });
            }
            _ => {}
        }
        Ok(())
    }

    /// Encode to wire bytes (one WebSocket binary message).
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Encode, appending to `out`. Validates first, so a hand-built `Frame`
    /// with invalid fields cannot reach the wire.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        self.validate()?;
        out.extend_from_slice(&MAGIC);
        out.push(PROTOCOL_VERSION as u8);
        out.push(self.opcode as u8);
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        // payload.len() <= MAX_FRAME_PAYLOAD (64 KiB) after validate().
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(())
    }

    /// Decode one frame from the front of `input`, returning the frame and
    /// the number of bytes consumed. Suitable for stream transports; for
    /// WebSocket messages use [`Frame::decode_exact`].
    pub fn decode(input: &[u8]) -> Result<(Self, usize), ProtoError> {
        if input.len() < HEADER_LEN {
            return Err(ProtoError::Truncated {
                needed: HEADER_LEN,
                have: input.len(),
            });
        }
        if input[0..2] != MAGIC {
            return Err(ProtoError::BadMagic);
        }
        let version = input[2];
        if version != PROTOCOL_VERSION as u8 {
            return Err(ProtoError::UnsupportedVersion(version));
        }
        let opcode = Opcode::from_u8(input[3])?;
        let flags = u16::from_be_bytes([input[4], input[5]]);
        let stream_id = u32::from_be_bytes([input[6], input[7], input[8], input[9]]);
        let payload_len = u32::from_be_bytes([input[10], input[11], input[12], input[13]]) as usize;
        if payload_len > MAX_FRAME_PAYLOAD {
            return Err(ProtoError::PayloadTooLarge { len: payload_len });
        }
        let total = HEADER_LEN + payload_len;
        if input.len() < total {
            return Err(ProtoError::Truncated {
                needed: total,
                have: input.len(),
            });
        }
        let frame = Self {
            opcode,
            flags,
            stream_id,
            payload: input[HEADER_LEN..total].to_vec(),
        };
        frame.validate()?;
        Ok((frame, total))
    }

    /// Decode a buffer that must contain exactly one frame — the WebSocket
    /// binary-message case. Trailing bytes are a protocol error.
    pub fn decode_exact(input: &[u8]) -> Result<Self, ProtoError> {
        let (frame, consumed) = Self::decode(input)?;
        if consumed != input.len() {
            return Err(ProtoError::TrailingBytes(input.len() - consumed));
        }
        Ok(frame)
    }
}

/// Which side of a session allocates stream IDs. Convention (fixed in
/// `docs/protocol.md`): the broker allocates odd IDs starting at 1, the
/// client even IDs starting at 2. In the MVP only the broker opens streams
/// (public connection -> `Open`); client IDs are reserved for future use.
/// IDs increase monotonically within a session and are never reused, so a
/// late frame for a closed stream can never be mistaken for a new stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRole {
    Broker,
    Client,
}

/// Monotonic, never-reusing stream ID allocator for one session.
#[derive(Debug, Clone)]
pub struct StreamIdAllocator {
    next: u32,
}

impl StreamIdAllocator {
    pub fn new(role: PeerRole) -> Self {
        Self {
            next: match role {
                PeerRole::Broker => 1,
                PeerRole::Client => 2,
            },
        }
    }

    /// Allocate the next ID, or fail when the ID space is exhausted (the
    /// session must be recycled rather than wrapping/reusing IDs).
    pub fn next_id(&mut self) -> Result<u32, ProtoError> {
        let id = self.next;
        // Step by 2 to preserve parity. checked_add guards the top of the
        // u32 range: the last usable odd ID is u32::MAX, last even u32::MAX-1.
        match self.next.checked_add(2) {
            Some(next) => {
                self.next = next;
                Ok(id)
            }
            None => {
                // `id` itself is still usable exactly once; mark exhaustion
                // by moving to 0, which is never a valid stream ID.
                if id == 0 {
                    Err(ProtoError::StreamIdExhausted)
                } else {
                    self.next = 0;
                    Ok(id)
                }
            }
        }
    }

    /// The ID that will be allocated next (0 when exhausted).
    pub fn peek(&self) -> u32 {
        self.next
    }
}

/// True if `stream_id` belongs to the broker's (odd) allocation space.
pub fn is_broker_stream(stream_id: u32) -> bool {
    stream_id % 2 == 1
}
