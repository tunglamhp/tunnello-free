//! Public hostname slugs: 16 Crockford base32 characters ≈ 80 bits of
//! entropy, generated from the OS CSPRNG. The old slug space (~18.6 bits)
//! was guessable; 80 bits makes enumeration infeasible. Canonical form is
//! lowercase so it can be used directly as a DNS label.

use rand::{rngs::OsRng, RngCore};

use crate::{ProtoError, SLUG_LEN};

/// Crockford base32 alphabet, lowercase. Excludes `i`, `l`, `o`, `u` to
/// avoid visual ambiguity. Index = 5-bit value.
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Names that must never be issued as slugs (operator/infrastructure labels,
/// account/auth surfaces, and brand-sensitive words that would let a tenant
/// impersonate the operator, a bank/payment service, or a public authority
/// under the broker's own domain — SEC-09). Checked case-insensitively,
/// exact match. The SEC-09 minimum (`admin, api, www, mail, abuse,
/// dashboard, login, support`) is a subset of this list; a test pins that.
pub const RESERVED_SLUGS: &[&str] = &[
    // Operator / infrastructure labels.
    "www",
    "api",
    "admin",
    "app",
    "mail",
    "ftp",
    "ns1",
    "ns2",
    "mx",
    "smtp",
    "imap",
    "pop3",
    "dns",
    "cdn",
    "static",
    "assets",
    "media",
    "files",
    "download",
    "upload",
    "health",
    "metrics",
    "acme",
    "acme-challenge",
    "tunnello",
    "tunello",
    "broker",
    "localhost",
    "internal",
    "root",
    "system",
    "dev",
    "staging",
    "test",
    "docs",
    "blog",
    "status",
    // Account / auth / support surfaces (phishing bait under our domain).
    "login",
    "auth",
    "account",
    "accounts",
    "signup",
    "signin",
    "register",
    "password",
    "reset",
    "verify",
    "oauth",
    "sso",
    "secure",
    "security",
    "support",
    "help",
    "dashboard",
    "console",
    "portal",
    "abuse",
    "postmaster",
    "webmaster",
    "hostmaster",
    // Money / billing impersonation.
    "billing",
    "payment",
    "payments",
    "pay",
    "checkout",
    "bank",
    "banking",
    "wallet",
    "finance",
    "invoice",
    // Public-authority impersonation.
    "gov",
    "government",
    "police",
    "tax",
    "customs",
    "court",
];

/// Generate a fresh random slug. Each character takes the low 5 bits of a
/// CSPRNG byte; 256 is divisible by 32, so the mapping is unbiased.
pub fn generate_slug() -> String {
    let mut bytes = [0u8; SLUG_LEN];
    OsRng.fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| ALPHABET[(b & 0x1f) as usize] as char)
        .collect()
}

/// True if `slug` is exactly [`SLUG_LEN`] lowercase Crockford base32 chars.
/// Uppercase is not canonical and is rejected (DNS is case-insensitive, so
/// accepting both would create aliasing between distinct-looking slugs).
pub fn is_valid_slug(slug: &str) -> bool {
    slug.len() == SLUG_LEN && slug.bytes().all(|b| ALPHABET.contains(&b))
}

/// True if `slug` is a reserved name (case-insensitive exact match).
pub fn is_reserved_slug(slug: &str) -> bool {
    RESERVED_SLUGS
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(slug))
}

/// Validate a slug for issuance/use: well-formed and not reserved.
pub fn validate_slug(slug: &str) -> Result<(), ProtoError> {
    if is_reserved_slug(slug) {
        return Err(ProtoError::ReservedSlug(slug.to_string()));
    }
    if !is_valid_slug(slug) {
        return Err(ProtoError::InvalidSlug(format!(
            "must be {SLUG_LEN} lowercase Crockford base32 characters"
        )));
    }
    Ok(())
}
