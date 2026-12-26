//! Deterministic seeded fuzzing of the frame codec (release-lab Lane A).
//! No new dependency: a xorshift64* PRNG mutates valid seed frames and
//! random buffers; every input must either decode to a frame that
//! re-encodes byte-identically, or fail with a typed ProtoError.
//! A panic, or a decode that does not round-trip, is a failure.
//! Iterations: TUNNELLO_FUZZ_ITERS (default 200_000, runs in <1s).

use tunnello_proto::{Frame, Hello, Opcode};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn seeds() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (op, sid, payload) in [
        (Opcode::Hello, 0, br#"{"version":2}"#.to_vec()),
        (Opcode::Ping, 0, br#"{"nonce":1}"#.to_vec()),
        (Opcode::Data, 1, vec![7u8; 100]),
        (Opcode::Data, u32::MAX, vec![0u8; 1]),
        (Opcode::HalfClose, 3, Vec::new()),
        (Opcode::Close, 2, Vec::new()),
        (Opcode::Open, 5, br#"{"kind":"http"}"#.to_vec()),
    ] {
        if let Ok(f) = Frame::new(op, sid, payload) {
            out.push(f.encode().unwrap());
        }
    }
    out
}

fn check(input: &[u8]) {
    if let Ok((frame, consumed)) = Frame::decode(input) {
        assert!(consumed <= input.len());
        let re = frame.encode().expect("decoded frame must re-encode");
        assert_eq!(&re[..], &input[..consumed], "round-trip mismatch");
        // JSON payloads must never panic the typed parser.
        let _ = frame.parse_json::<Hello>();
    }
    if let Ok(frame) = Frame::decode_exact(input) {
        assert_eq!(frame.encode().unwrap(), input);
    }
}

#[test]
fn fuzz_frame_decode_never_panics_and_round_trips() {
    let iters: usize = std::env::var("TUNNELLO_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200_000);
    let seeds = seeds();
    assert!(!seeds.is_empty());
    let mut rng = Rng(0x853c_49e6_748f_ea9b);
    for i in 0..iters {
        let mut buf = match i % 4 {
            // Pure random bytes.
            0 => (0..rng.below(80))
                .map(|_| rng.next() as u8)
                .collect::<Vec<_>>(),
            // Mutated seed: bit flips / byte sets.
            1 | 2 => {
                let mut b = seeds[rng.below(seeds.len())].clone();
                for _ in 0..=rng.below(6) {
                    if !b.is_empty() {
                        let pos = rng.below(b.len());
                        b[pos] = rng.next() as u8;
                    }
                }
                b
            }
            // Truncated / extended seed.
            _ => {
                let mut b = seeds[rng.below(seeds.len())].clone();
                let cut = rng.below(b.len() + 20);
                b.truncate(cut);
                while b.len() < cut {
                    b.push(rng.next() as u8);
                }
                b
            }
        };
        check(&buf);
        // Also every truncation of a mutated seed once in a while.
        if i.is_multiple_of(997) {
            while !buf.is_empty() {
                buf.pop();
                check(&buf);
            }
        }
    }
}

#[test]
fn regression_oversized_payload_len_rejected_without_alloc() {
    // payload_len = u32::MAX must be refused from the header alone.
    let mut buf = b"TN\x02\x05\x00\x00\x00\x00\x00\x01\xff\xff\xff\xff".to_vec();
    assert!(Frame::decode(&buf).is_err());
    buf.truncate(13);
    assert!(Frame::decode(&buf).is_err());
}
