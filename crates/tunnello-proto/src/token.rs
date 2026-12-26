//! Bearer tokens: `tnl_` + 32 CSPRNG bytes, base64url without padding
//! (43 chars, 256 bits of entropy).
//!
//! Rules enforced by this module's shape:
//! - The raw token is wrapped in [`Token`], whose `Debug` output is redacted
//!   and which has no `Display`, so it cannot leak into logs by accident.
//! - The broker stores only [`hash_token`] (SHA-256 hex) and compares with
//!   [`verify_token_hash`] in constant time.
//! - Tokens travel in the `Authorization: Bearer …` header of the WebSocket
//!   upgrade — never in a protocol frame, never in argv (visible in `ps`).

use std::fmt;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};

use crate::{ProtoError, TOKEN_BYTES, TOKEN_PREFIX};

/// A raw bearer token. Handle like a password: do not log, do not store.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(String);

impl Token {
    /// The raw token string, for the one place that needs it (building the
    /// `Authorization` header on the client, hashing on the broker).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(***)")
    }
}

/// Generate a fresh token from the OS CSPRNG.
pub fn generate_token() -> Token {
    let mut bytes = [0u8; TOKEN_BYTES];
    OsRng.fill_bytes(&mut bytes);
    Token(format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes)))
}

/// Parse and validate a presented token string. Rejects wrong prefix, wrong
/// length, non-base64url characters, padding, and non-canonical encodings
/// (re-encoding the decoded bytes must reproduce the input exactly).
pub fn parse_token(raw: &str) -> Result<Token, ProtoError> {
    validate_token_format(raw)?;
    Ok(Token(raw.to_string()))
}

/// Format check without constructing a [`Token`].
pub fn validate_token_format(raw: &str) -> Result<(), ProtoError> {
    let body = raw
        .strip_prefix(TOKEN_PREFIX)
        .ok_or(ProtoError::InvalidTokenFormat)?;
    // 32 bytes -> ceil(32 * 8 / 6) = 43 base64url chars without padding.
    if body.len() != 43 {
        return Err(ProtoError::InvalidTokenFormat);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| ProtoError::InvalidTokenFormat)?;
    if decoded.len() != TOKEN_BYTES || URL_SAFE_NO_PAD.encode(&decoded) != body {
        return Err(ProtoError::InvalidTokenFormat);
    }
    Ok(())
}

/// SHA-256 of the full token string, lowercase hex (64 chars). This — never
/// the raw token — is what the broker persists.
pub fn hash_token(token: &Token) -> String {
    let digest = Sha256::digest(token.as_str().as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        // Writing hex by hand avoids a formatting dependency; this is an
        // encoding, not cryptography.
        hex.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
        hex.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap_or('0'));
    }
    hex
}

/// Constant-time byte equality. Lengths are compared first (length of a
/// SHA-256 hex string is not secret); the content loop never short-circuits.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verify a presented token against a stored [`hash_token`] hex string.
pub fn verify_token_hash(token: &Token, expected_hex: &str) -> bool {
    let actual = hash_token(token);
    constant_time_eq(actual.as_bytes(), expected_hex.as_bytes())
}
