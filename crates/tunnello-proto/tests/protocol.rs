//! Protocol v2 acceptance tests: codec, windows, slug, token, schema
//! invariants (no destination in `Open`), and a deterministic randomized
//! roundtrip sweep.

use tunnello_proto::{
    constant_time_eq, generate_slug, generate_token, hash_token, is_broker_stream,
    is_reserved_slug, is_valid_slug, parse_token, validate_slug, validate_token_format,
    verify_token_hash, ErrorPayload, Frame, Hello, HelloAck, Limits, Opcode, Open, OpenAck,
    PeerRole, PingPong, ProtoError, RecvWindow, SendWindow, SessionWindow, StreamIdAllocator,
    TunnelKind, TunnelRequest, UdpRegister, UdpRegisterAck, WindowUpdate, HEADER_LEN,
    INITIAL_WINDOW, MAX_FRAME_PAYLOAD, MAX_SESSION_WINDOW, MAX_STREAMS, MAX_TUNNELS,
    MAX_UDP_DATAGRAM, MAX_UDP_SESSIONS, MAX_WINDOW, PROTOCOL_VERSION, RESERVED_SLUGS, SLUG_LEN,
    UDP_IDLE_TIMEOUT_SECS,
};

fn hello() -> Hello {
    Hello {
        versions: vec![2],
        capabilities: vec!["http".into(), "tcp".into()],
        client_name: "tunnello-client/test".into(),
        tunnels: vec![
            TunnelRequest {
                kind: TunnelKind::Http,
                name: None,
            },
            TunnelRequest {
                kind: TunnelKind::Tcp,
                name: Some("ssh".into()),
            },
        ],
    }
}

#[test]
fn roundtrip_hello() {
    let frame = Frame::json(Opcode::Hello, 0, &hello()).unwrap();
    let bytes = frame.encode().unwrap();
    assert_eq!(&bytes[0..2], b"TN");
    assert_eq!(bytes[2], PROTOCOL_VERSION as u8);
    let decoded = Frame::decode_exact(&bytes).unwrap();
    assert_eq!(decoded, frame);
    let parsed: Hello = decoded.parse_json().unwrap();
    assert_eq!(parsed, hello());
}

#[test]
fn roundtrip_hello_ack() {
    let ack = HelloAck {
        version: 2,
        session_id: "sess-1".into(),
        slug: generate_slug(),
        hostname: "example.invalid".into(),
        tcp_port: Some(41022),
        limits: Limits::default(),
    };
    let frame = Frame::json(Opcode::HelloAck, 0, &ack).unwrap();
    let decoded = Frame::decode_exact(&frame.encode().unwrap()).unwrap();
    let parsed: HelloAck = decoded.parse_json().unwrap();
    assert_eq!(parsed, ack);
    parsed.limits.validate().unwrap();
}

#[test]
fn roundtrip_open_and_open_ack() {
    let open = Frame::json(
        Opcode::Open,
        1,
        &Open {
            kind: TunnelKind::Http,
        },
    )
    .unwrap();
    let decoded = Frame::decode_exact(&open.encode().unwrap()).unwrap();
    assert_eq!(decoded.stream_id, 1);
    let parsed: Open = decoded.parse_json().unwrap();
    assert_eq!(parsed.kind, TunnelKind::Http);

    let ack = Frame::json(
        Opcode::OpenAck,
        1,
        &OpenAck {
            ok: false,
            error: Some("origin refused".into()),
        },
    )
    .unwrap();
    let parsed: OpenAck = Frame::decode_exact(&ack.encode().unwrap())
        .unwrap()
        .parse_json()
        .unwrap();
    assert!(!parsed.ok);
    assert_eq!(parsed.error.as_deref(), Some("origin refused"));
}

#[test]
fn roundtrip_data_binary_payload() {
    let payload: Vec<u8> = (0u8..=255).collect();
    let frame = Frame::data(3, payload.clone()).unwrap();
    let decoded = Frame::decode_exact(&frame.encode().unwrap()).unwrap();
    assert_eq!(decoded.payload, payload);
}

#[test]
fn roundtrip_window_update() {
    let frame = Frame::json(Opcode::WindowUpdate, 5, &WindowUpdate { credit: 32768 }).unwrap();
    let parsed: WindowUpdate = Frame::decode_exact(&frame.encode().unwrap())
        .unwrap()
        .parse_json()
        .unwrap();
    assert_eq!(parsed.credit, 32768);
}

#[test]
fn roundtrip_half_close_and_close_empty_payload() {
    for opcode in [Opcode::HalfClose, Opcode::Close] {
        let frame = Frame::new(opcode, 7, Vec::new()).unwrap();
        let bytes = frame.encode().unwrap();
        assert_eq!(bytes.len(), HEADER_LEN);
        assert_eq!(Frame::decode_exact(&bytes).unwrap(), frame);
    }
}

#[test]
fn roundtrip_ping_pong() {
    for opcode in [Opcode::Ping, Opcode::Pong] {
        let frame = Frame::json(
            opcode,
            0,
            &PingPong {
                nonce: 42,
                ts_ms: 1_700_000_000_000,
            },
        )
        .unwrap();
        let parsed: PingPong = Frame::decode_exact(&frame.encode().unwrap())
            .unwrap()
            .parse_json()
            .unwrap();
        assert_eq!(parsed.nonce, 42);
    }
}

#[test]
fn roundtrip_error() {
    let frame = Frame::json(
        Opcode::Error,
        0,
        &ErrorPayload {
            code: "auth_failed".into(),
            message: "bad token".into(),
        },
    )
    .unwrap();
    let parsed: ErrorPayload = Frame::decode_exact(&frame.encode().unwrap())
        .unwrap()
        .parse_json()
        .unwrap();
    assert_eq!(parsed.code, "auth_failed");
}

#[test]
fn decode_stream_returns_consumed_bytes() {
    let a = Frame::data(1, vec![1, 2, 3]).unwrap().encode().unwrap();
    let b = Frame::data(1, vec![4, 5]).unwrap().encode().unwrap();
    let mut buf = a.clone();
    buf.extend_from_slice(&b);
    let (first, consumed) = Frame::decode(&buf).unwrap();
    assert_eq!(consumed, a.len());
    assert_eq!(first.payload, vec![1, 2, 3]);
    let (second, consumed2) = Frame::decode(&buf[consumed..]).unwrap();
    assert_eq!(consumed2, b.len());
    assert_eq!(second.payload, vec![4, 5]);
}

#[test]
fn decode_exact_rejects_trailing_bytes() {
    let mut bytes = Frame::data(1, vec![9]).unwrap().encode().unwrap();
    bytes.push(0);
    assert_eq!(
        Frame::decode_exact(&bytes),
        Err(ProtoError::TrailingBytes(1))
    );
}

#[test]
fn truncated_header_is_error() {
    assert_eq!(
        Frame::decode(&[0x54, 0x4e, 2]),
        Err(ProtoError::Truncated {
            needed: HEADER_LEN,
            have: 3
        })
    );
    assert!(matches!(
        Frame::decode(&[]),
        Err(ProtoError::Truncated { .. })
    ));
}

#[test]
fn truncated_payload_is_error() {
    let bytes = Frame::data(1, vec![7; 100]).unwrap().encode().unwrap();
    let cut = &bytes[..bytes.len() - 10];
    assert_eq!(
        Frame::decode(cut),
        Err(ProtoError::Truncated {
            needed: HEADER_LEN + 100,
            have: HEADER_LEN + 90
        })
    );
}

#[test]
fn bad_magic_is_error() {
    let mut bytes = Frame::data(1, vec![1]).unwrap().encode().unwrap();
    bytes[0] = b'X';
    assert_eq!(Frame::decode(&bytes), Err(ProtoError::BadMagic));
}

#[test]
fn bad_version_is_error() {
    let mut bytes = Frame::data(1, vec![1]).unwrap().encode().unwrap();
    bytes[2] = 1;
    assert_eq!(
        Frame::decode(&bytes),
        Err(ProtoError::UnsupportedVersion(1))
    );
    bytes[2] = 3;
    assert_eq!(
        Frame::decode(&bytes),
        Err(ProtoError::UnsupportedVersion(3))
    );
}

#[test]
fn unknown_opcode_is_error() {
    let mut bytes = Frame::data(1, vec![1]).unwrap().encode().unwrap();
    bytes[3] = 99;
    assert_eq!(Frame::decode(&bytes), Err(ProtoError::UnknownOpcode(99)));
    bytes[3] = 0;
    assert_eq!(Frame::decode(&bytes), Err(ProtoError::UnknownOpcode(0)));
}

#[test]
fn unknown_flags_are_error() {
    let mut bytes = Frame::data(1, vec![1]).unwrap().encode().unwrap();
    bytes[5] = 1;
    assert_eq!(Frame::decode(&bytes), Err(ProtoError::UnknownFlags(1)));
}

#[test]
fn oversize_payload_rejected_on_encode() {
    let frame = Frame {
        opcode: Opcode::Data,
        flags: 0,
        stream_id: 1,
        payload: vec![0; MAX_FRAME_PAYLOAD + 1],
    };
    assert_eq!(
        frame.encode(),
        Err(ProtoError::PayloadTooLarge {
            len: MAX_FRAME_PAYLOAD + 1
        })
    );
    assert!(Frame::data(1, vec![0; MAX_FRAME_PAYLOAD + 1]).is_err());
}

#[test]
fn oversize_payload_rejected_on_decode_without_reading_it() {
    // Header claims 1 MiB payload but the buffer ends at the header: the
    // size cap must fire before the truncation check / any allocation.
    let mut bytes = Frame::data(1, vec![1]).unwrap().encode().unwrap();
    bytes.truncate(HEADER_LEN);
    bytes[10..14].copy_from_slice(&(1024 * 1024u32).to_be_bytes());
    assert_eq!(
        Frame::decode(&bytes),
        Err(ProtoError::PayloadTooLarge { len: 1024 * 1024 })
    );
}

#[test]
fn max_payload_roundtrips() {
    let frame = Frame::data(1, vec![0xab; MAX_FRAME_PAYLOAD]).unwrap();
    let decoded = Frame::decode_exact(&frame.encode().unwrap()).unwrap();
    assert_eq!(decoded.payload.len(), MAX_FRAME_PAYLOAD);
}

#[test]
fn data_with_stream_id_zero_is_error() {
    assert_eq!(
        Frame::data(0, vec![1]),
        Err(ProtoError::ZeroStreamId {
            opcode: Opcode::Data
        })
    );
    // And on the wire:
    let mut bytes = Frame::data(1, vec![1]).unwrap().encode().unwrap();
    bytes[6..10].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        Frame::decode(&bytes),
        Err(ProtoError::ZeroStreamId {
            opcode: Opcode::Data
        })
    );
}

#[test]
fn session_frame_with_nonzero_stream_id_is_error() {
    assert!(matches!(
        Frame::json(Opcode::Ping, 3, &PingPong { nonce: 1, ts_ms: 0 }),
        Err(ProtoError::NonZeroStreamId { .. })
    ));
}

#[test]
fn empty_data_and_nonempty_close_are_errors() {
    assert_eq!(Frame::data(1, Vec::new()), Err(ProtoError::EmptyData));
    assert!(matches!(
        Frame::new(Opcode::Close, 1, vec![1]),
        Err(ProtoError::UnexpectedPayload { .. })
    ));
    assert!(matches!(
        Frame::new(Opcode::HalfClose, 1, vec![1]),
        Err(ProtoError::UnexpectedPayload { .. })
    ));
}

#[test]
fn send_window_consume_and_exhaust() {
    let mut window = SendWindow::new(INITIAL_WINDOW);
    assert_eq!(window.available(), INITIAL_WINDOW);
    window.try_consume(INITIAL_WINDOW).unwrap();
    assert_eq!(window.available(), 0);
    assert_eq!(
        window.try_consume(1),
        Err(ProtoError::WindowExhausted {
            attempted: 1,
            available: 0
        })
    );
    // Failed consume must not change state.
    assert_eq!(window.available(), 0);
}

#[test]
fn send_window_update_adds_credit() {
    let mut window = SendWindow::new(INITIAL_WINDOW);
    window.try_consume(60_000).unwrap();
    window.on_window_update(60_000).unwrap();
    assert_eq!(window.available(), INITIAL_WINDOW);
}

#[test]
fn window_update_zero_and_overflow_are_errors() {
    let mut window = SendWindow::new(MAX_WINDOW);
    assert!(matches!(
        window.on_window_update(0),
        Err(ProtoError::WindowOverflow { .. })
    ));
    assert!(matches!(
        window.on_window_update(1),
        Err(ProtoError::WindowOverflow { .. })
    ));
    let mut window = SendWindow::new(INITIAL_WINDOW);
    assert!(matches!(
        window.on_window_update(u32::MAX),
        Err(ProtoError::WindowOverflow { .. })
    ));
    assert_eq!(window.available(), INITIAL_WINDOW);
}

#[test]
fn recv_window_enforces_granted_credit() {
    let mut window = RecvWindow::new(INITIAL_WINDOW);
    window.on_data(INITIAL_WINDOW).unwrap();
    assert_eq!(
        window.on_data(1),
        Err(ProtoError::CreditExceeded {
            attempted: 1,
            available: 0
        })
    );
    window.grant(1024).unwrap();
    window.on_data(1024).unwrap();
    assert_eq!(window.available(), 0);
    assert!(matches!(
        window.grant(0),
        Err(ProtoError::WindowOverflow { .. })
    ));
}

#[test]
fn session_window_aggregate_cap() {
    let mut session = SessionWindow::new();
    session.try_grant(MAX_SESSION_WINDOW).unwrap();
    assert_eq!(session.remaining(), 0);
    assert!(matches!(
        session.try_grant(1),
        Err(ProtoError::SessionWindowExceeded { .. })
    ));
    session.release(1024);
    session.try_grant(1024).unwrap();
    // Release saturates instead of wrapping.
    session.release(u32::MAX);
    assert_eq!(session.granted(), 0);
}

#[test]
fn stream_id_allocator_parity_and_monotonic() {
    let mut broker = StreamIdAllocator::new(PeerRole::Broker);
    assert_eq!(broker.next_id().unwrap(), 1);
    assert_eq!(broker.next_id().unwrap(), 3);
    assert_eq!(broker.next_id().unwrap(), 5);
    assert!(is_broker_stream(1));
    assert!(!is_broker_stream(2));

    let mut client = StreamIdAllocator::new(PeerRole::Client);
    assert_eq!(client.next_id().unwrap(), 2);
    assert_eq!(client.next_id().unwrap(), 4);
}

#[test]
fn slug_generate_shape_and_entropy_length() {
    // 16 chars x 5 bits = 80 bits of entropy.
    assert_eq!(SLUG_LEN * 5, 80);
    for _ in 0..200 {
        let slug = generate_slug();
        assert_eq!(slug.len(), SLUG_LEN);
        assert!(is_valid_slug(&slug), "generated slug invalid: {slug}");
        assert!(!is_reserved_slug(&slug));
        validate_slug(&slug).unwrap();
    }
    // Collisions in 200 draws from an 80-bit space would indicate a broken
    // RNG hookup, not bad luck.
    let slugs: std::collections::HashSet<String> = (0..200).map(|_| generate_slug()).collect();
    assert_eq!(slugs.len(), 200);
}

#[test]
fn slug_validate_rejects_bad_shapes() {
    assert!(!is_valid_slug("short"));
    assert!(!is_valid_slug("0123456789abcdefg")); // 17 chars
    assert!(!is_valid_slug("0123456789ABCDEF")); // uppercase not canonical
    assert!(!is_valid_slug("0123456789abcdei")); // 'i' not in Crockford alphabet
    assert!(!is_valid_slug("0123456789abcdeo")); // 'o' excluded
    assert!(!is_valid_slug("0123456789abcde-")); // punctuation
    assert!(is_valid_slug("0123456789abcdef"));
    assert!(validate_slug("nope").is_err());
}

#[test]
fn slug_reserved_names() {
    // SEC-09 minimum list from the Wave 1 security contract: every one of
    // these must be reserved (Wave 1 shipped without `login`).
    for name in [
        "admin",
        "api",
        "www",
        "mail",
        "abuse",
        "dashboard",
        "login",
        "support",
    ] {
        assert!(is_reserved_slug(name), "SEC-09 {name} must be reserved");
    }
    // The full shipped list: no duplicates, all lowercase DNS-label shaped,
    // every entry actually refused (case-insensitively).
    let mut seen = std::collections::HashSet::new();
    for name in RESERVED_SLUGS {
        assert!(seen.insert(*name), "duplicate reserved slug {name}");
        assert!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !name.starts_with('-')
                && !name.ends_with('-'),
            "reserved slug {name} is not a lowercase DNS label"
        );
        assert!(is_reserved_slug(name), "{name} must be reserved");
        assert!(is_reserved_slug(&name.to_uppercase()));
        assert!(matches!(
            validate_slug(name),
            Err(ProtoError::ReservedSlug(_))
        ));
    }
    assert!(!is_reserved_slug("0123456789abcdef"));
    assert!(!is_reserved_slug("myapp"));
}

#[test]
fn token_generate_format() {
    let token = generate_token();
    let raw = token.as_str();
    assert!(raw.starts_with("tnl_"));
    assert_eq!(raw.len(), 4 + 43);
    validate_token_format(raw).unwrap();
    assert_eq!(parse_token(raw).unwrap(), token);
    // Two generated tokens must differ (256-bit space).
    assert_ne!(generate_token().as_str(), raw);
}

#[test]
fn token_debug_is_redacted() {
    let token = generate_token();
    let debug = format!("{token:?}");
    assert_eq!(debug, "Token(***)");
    assert!(!debug.contains(token.as_str()));
}

#[test]
fn token_validate_rejects_bad_formats() {
    let good = generate_token();
    let raw = good.as_str().to_string();
    assert!(validate_token_format("").is_err());
    assert!(validate_token_format(&raw[4..]).is_err()); // no prefix
    assert!(validate_token_format(&format!("tnl_{}", &raw[4..42])).is_err()); // short
    assert!(validate_token_format(&format!("{raw}A")).is_err()); // long
    assert!(validate_token_format(&format!("{raw}=")).is_err()); // padding
    let mut bad_char = raw.clone();
    bad_char.replace_range(10..11, "+"); // not base64url
    assert!(validate_token_format(&bad_char).is_err());
    let mut bad_char = raw.clone();
    bad_char.replace_range(10..11, "/");
    assert!(validate_token_format(&bad_char).is_err());
}

#[test]
fn token_hash_stable_and_verifies() {
    let token = generate_token();
    let hash = hash_token(&token);
    assert_eq!(hash.len(), 64);
    assert!(hash
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert_eq!(hash, hash_token(&parse_token(token.as_str()).unwrap()));
    assert!(verify_token_hash(&token, &hash));
    assert!(!verify_token_hash(&generate_token(), &hash));
    assert!(!verify_token_hash(&token, "00"));
    assert!(!verify_token_hash(&token, ""));
    // Hash must not contain the raw token.
    assert!(!hash.contains(token.as_str()));
}

#[test]
fn constant_time_eq_semantics() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"ab"));
    assert!(!constant_time_eq(b"ab", b"abc"));
}

#[test]
fn limits_default_and_validation() {
    let limits = Limits::default();
    assert_eq!(limits.max_streams, MAX_STREAMS);
    assert_eq!(limits.initial_window, INITIAL_WINDOW);
    limits.validate().unwrap();

    let mut bad = limits;
    bad.max_streams = MAX_STREAMS + 1;
    assert!(bad.validate().is_err());
    bad = limits;
    bad.max_streams = 0;
    assert!(bad.validate().is_err());
    bad = limits;
    bad.initial_window = MAX_WINDOW + 1;
    assert!(bad.validate().is_err());
    bad = limits;
    bad.bandwidth_bps = Some(0);
    assert!(bad.validate().is_err());
}

/// Anti-SSRF schema invariant: `Open` (and `Hello`) must not be able to
/// express a destination. Serialised form has no host/port/target keys, and
/// a peer injecting such fields is rejected by `deny_unknown_fields`.
#[test]
fn open_and_hello_schema_have_no_destination_fields() {
    let open_json = serde_json::to_string(&Open {
        kind: TunnelKind::Tcp,
    })
    .unwrap();
    assert_eq!(open_json, r#"{"kind":"tcp"}"#);
    for forbidden in ["host", "port", "target", "addr", "destination", "url"] {
        assert!(
            !open_json.contains(forbidden),
            "Open JSON leaked field {forbidden}: {open_json}"
        );
        let injected = format!(r#"{{"kind":"tcp","{forbidden}":"127.0.0.1"}}"#);
        assert!(
            serde_json::from_str::<Open>(&injected).is_err(),
            "Open accepted injected {forbidden} field"
        );
    }

    let hello_json = serde_json::to_string(&hello()).unwrap();
    for forbidden in ["\"host\"", "\"port\"", "\"target\"", "\"destination\""] {
        assert!(
            !hello_json.contains(forbidden),
            "Hello JSON leaked field {forbidden}: {hello_json}"
        );
    }
    // A Hello carrying a token or destination is likewise rejected.
    assert!(serde_json::from_str::<Hello>(
        r#"{"versions":[2],"capabilities":[],"client_name":"x","tunnels":[],"token":"tnl_x"}"#
    )
    .is_err());
}

#[test]
fn invalid_control_json_is_typed_error() {
    let frame = Frame::new(Opcode::Open, 1, b"not json".to_vec()).unwrap();
    assert!(matches!(
        frame.parse_json::<Open>(),
        Err(ProtoError::InvalidControlJson(_))
    ));
    let frame = Frame::new(Opcode::Open, 1, br#"{"kind":"sctp"}"#.to_vec()).unwrap();
    assert!(frame.parse_json::<Open>().is_err());
}

/// Deterministic xorshift64* PRNG so the randomized sweep is reproducible.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }
}

#[test]
fn randomized_roundtrip_1000_cases() {
    let opcodes = [
        Opcode::Hello,
        Opcode::HelloAck,
        Opcode::Open,
        Opcode::OpenAck,
        Opcode::Data,
        Opcode::WindowUpdate,
        Opcode::HalfClose,
        Opcode::Close,
        Opcode::Ping,
        Opcode::Pong,
        Opcode::Error,
    ];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for case in 0..1000 {
        let opcode = opcodes[rng.below(opcodes.len())];
        let stream_id = if opcode.is_session_level() {
            0
        } else {
            1 + rng.below(100_000) as u32
        };
        let payload_len = match opcode {
            Opcode::HalfClose | Opcode::Close => 0,
            Opcode::Data => 1 + rng.below(4096),
            _ => rng.below(512),
        };
        let payload: Vec<u8> = (0..payload_len).map(|_| rng.next_u64() as u8).collect();
        let frame = Frame::new(opcode, stream_id, payload).unwrap();
        let bytes = frame.encode().unwrap();
        let decoded = Frame::decode_exact(&bytes)
            .unwrap_or_else(|e| panic!("case {case}: decode failed: {e}"));
        assert_eq!(decoded, frame, "case {case} roundtrip mismatch");
    }
}

#[test]
fn randomized_garbage_never_panics() {
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    for _ in 0..1000 {
        let len = rng.below(128);
        let bytes: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        // Any result is acceptable; panicking is not.
        let _ = Frame::decode(&bytes);
        let _ = Frame::decode_exact(&bytes);
    }
}

#[test]
fn udp_datagram_cap_boundary_and_empty() {
    // Exactly at the cap (65,507 = largest IPv4 UDP payload, <= 64
    // KiB) round-trips; empty datagrams are legal UDP.
    for len in [0usize, 1, MAX_UDP_DATAGRAM] {
        let frame = Frame::udp_datagram(1, vec![0xab; len]).unwrap();
        let decoded = Frame::decode_exact(&frame.encode().unwrap()).unwrap();
        assert_eq!(decoded, frame);
    }
    // One byte over: refused at encode and at decode.
    let over = vec![0u8; MAX_UDP_DATAGRAM + 1];
    assert_eq!(
        Frame::udp_datagram(1, over.clone()),
        Err(ProtoError::DatagramTooLarge {
            len: MAX_UDP_DATAGRAM + 1
        })
    );
    let mut raw = Vec::new();
    raw.extend_from_slice(b"TN");
    raw.push(PROTOCOL_VERSION as u8);
    raw.push(Opcode::UdpDatagram as u8);
    raw.extend_from_slice(&0u16.to_be_bytes());
    raw.extend_from_slice(&1u32.to_be_bytes());
    raw.extend_from_slice(&(over.len() as u32).to_be_bytes());
    raw.extend_from_slice(&over);
    assert_eq!(
        Frame::decode_exact(&raw),
        Err(ProtoError::DatagramTooLarge {
            len: MAX_UDP_DATAGRAM + 1
        })
    );
    // Datagram frames are per-mapping: stream_id 0 is an error.
    assert!(matches!(
        Frame::udp_datagram(0, vec![1]),
        Err(ProtoError::ZeroStreamId { .. })
    ));
    assert_eq!(MAX_UDP_DATAGRAM, 65_507);
    assert_eq!(MAX_UDP_SESSIONS, 256);
    assert_eq!(UDP_IDLE_TIMEOUT_SECS, 30);
}

#[test]
fn udp_register_schema_has_no_destination() {
    // Registration carries no destination field; one is a parse
    // error (anti-SSRF invariant, same as Open).
    let frame = Frame::json(Opcode::UdpRegister, 0, &UdpRegister {}).unwrap();
    assert_eq!(frame.payload, b"{}");
    assert_eq!(frame.parse_json::<UdpRegister>().unwrap(), UdpRegister {});
    for hostile in [
        r#"{"host":"192.168.1.1"}"#,
        r#"{"port":53}"#,
        r#"{"target":"127.0.0.1:53"}"#,
    ] {
        let frame = Frame::new(Opcode::UdpRegister, 0, hostile.as_bytes().to_vec()).unwrap();
        assert!(
            frame.parse_json::<UdpRegister>().is_err(),
            "destination field accepted: {hostile}"
        );
    }
    // Register/ack are session-level; datagram is not.
    assert!(Opcode::UdpRegister.is_session_level());
    assert!(Opcode::UdpRegisterAck.is_session_level());
    assert!(!Opcode::UdpDatagram.is_session_level());
    assert_eq!(Opcode::from_u8(12).unwrap(), Opcode::UdpRegister);
    assert_eq!(Opcode::from_u8(13).unwrap(), Opcode::UdpRegisterAck);
    assert_eq!(Opcode::from_u8(14).unwrap(), Opcode::UdpDatagram);
    // Ack round-trips with and without a port.
    for ack in [
        UdpRegisterAck {
            ok: true,
            udp_port: Some(41023),
            idle_timeout_secs: 30,
            max_datagram: MAX_UDP_DATAGRAM as u32,
            max_sessions: MAX_UDP_SESSIONS,
            error: None,
        },
        UdpRegisterAck {
            ok: false,
            udp_port: None,
            idle_timeout_secs: 30,
            max_datagram: MAX_UDP_DATAGRAM as u32,
            max_sessions: MAX_UDP_SESSIONS,
            error: Some("could not allocate a UDP port".into()),
        },
    ] {
        let frame = Frame::json(Opcode::UdpRegisterAck, 0, &ack).unwrap();
        assert_eq!(frame.parse_json::<UdpRegisterAck>().unwrap(), ack);
    }
    // TunnelKind::Udp serialises as "udp" in Hello tunnels.
    let hello = Hello {
        tunnels: vec![TunnelRequest {
            kind: TunnelKind::Udp,
            name: None,
        }],
        ..hello()
    };
    let frame = Frame::json(Opcode::Hello, 0, &hello).unwrap();
    assert!(String::from_utf8(frame.payload.clone())
        .unwrap()
        .contains(r#""kind":"udp""#));
    assert_eq!(frame.parse_json::<Hello>().unwrap(), hello);
}

#[test]
fn limits_validate_tunnel_ceiling_boundaries() {
    // lab.20 lane A: max_tunnels has a hard protocol cap, so an
    // operator ceiling or token cap past it refuses validation
    // instead of silently widening a session; 0 is never
    // unlimited. The shipped default stays 2.
    assert_eq!(Limits::default().max_tunnels, 2);
    for ok in [1, 2, 3, 5, MAX_TUNNELS] {
        let limits = Limits {
            max_tunnels: ok,
            ..Limits::default()
        };
        assert!(limits.validate().is_ok(), "max_tunnels {ok} must pass");
    }
    for bad in [0, MAX_TUNNELS + 1, u32::MAX] {
        let limits = Limits {
            max_tunnels: bad,
            ..Limits::default()
        };
        assert!(limits.validate().is_err(), "max_tunnels {bad} must refuse");
    }
}
