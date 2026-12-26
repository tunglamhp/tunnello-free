//! Configuration and validation for one wildcard certificate:
//! `domain` + `*.domain`, validated with DNS-01 at `_acme-challenge.<domain>`
//! (or at a delegated challenge name, see `docs/acme.md` — B3).

use std::path::PathBuf;
use std::time::Duration;

use crate::error::{AcmeError, Result};

/// ACME directory selection. Default is **staging**: production must be opted
/// into explicitly so a typo can never burn production rate limits or issue a
/// real certificate for a real domain by accident.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Directory {
    Staging,
    Production,
    /// Custom directory URL (e.g. a local Pebble). `https://` required,
    /// except `http://` on loopback for local test CAs.
    Custom(String),
}

impl Directory {
    pub fn url(&self) -> &str {
        match self {
            Directory::Staging => instant_acme::LetsEncrypt::Staging.url(),
            Directory::Production => instant_acme::LetsEncrypt::Production.url(),
            Directory::Custom(url) => url,
        }
    }

    pub fn is_production(&self) -> bool {
        matches!(self, Directory::Production)
    }

    /// True only for a custom directory whose host is loopback
    /// (local Pebble lab). Gates the challtestsrv mock-DNS provider.
    pub fn is_custom_loopback(&self) -> bool {
        match self {
            Directory::Custom(url) => {
                let rest = url
                    .strip_prefix("https://")
                    .or_else(|| url.strip_prefix("http://"));
                match rest {
                    Some(rest) => {
                        let host = match rest.strip_prefix('[') {
                            Some(v6) => v6.split(']').next().unwrap_or(""),
                            None => rest.split(['/', ':']).next().unwrap_or(""),
                        };
                        matches!(host, "localhost" | "127.0.0.1" | "::1")
                    }
                    None => false,
                }
            }
            _ => false,
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "staging" => Ok(Directory::Staging),
            "production" => Ok(Directory::Production),
            url if url.starts_with("https://") => Ok(Directory::Custom(url.to_owned())),
            url if is_loopback_http(url) => Ok(Directory::Custom(url.to_owned())),
            other => Err(AcmeError::InvalidConfig(format!(
                "directory must be 'staging', 'production', an https:// URL, or http:// on loopback; got {other:?}"
            ))),
        }
    }
}

fn is_loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = match rest.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => rest.split(['/', ':']).next().unwrap_or(""),
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

/// Validate and normalise a base domain (no wildcard, no trailing dot in the
/// result). Rejects IPs, underscores, empty/overlong labels, and single-label
/// names. Punycode (`xn--…`) labels are accepted as ordinary LDH labels.
pub fn validate_domain(input: &str) -> Result<String> {
    let domain = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return Err(AcmeError::InvalidDomain(input.into(), "empty"));
    }
    if domain.starts_with("*.") {
        return Err(AcmeError::InvalidDomain(
            input.into(),
            "pass the base domain; the wildcard is added automatically",
        ));
    }
    if domain.len() > 253 {
        return Err(AcmeError::InvalidDomain(
            input.into(),
            "longer than 253 chars",
        ));
    }
    if domain.parse::<std::net::IpAddr>().is_ok() {
        return Err(AcmeError::InvalidDomain(
            input.into(),
            "IP addresses cannot get wildcard certificates",
        ));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(AcmeError::InvalidDomain(
            input.into(),
            "need at least two labels (e.g. example.com)",
        ));
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(AcmeError::InvalidDomain(
                input.into(),
                "label empty or longer than 63 chars",
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(AcmeError::InvalidDomain(
                input.into(),
                "label must not start or end with '-'",
            ));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(AcmeError::InvalidDomain(
                input.into(),
                "labels may only contain a-z, 0-9 and '-' (use punycode for IDN)",
            ));
        }
    }
    // Final label must not be all-numeric (that would be an IP-like name).
    if labels
        .last()
        .map(|tld| tld.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or(false)
    {
        return Err(AcmeError::InvalidDomain(
            input.into(),
            "top-level label must not be all numeric",
        ));
    }
    Ok(domain)
}

/// Validate a DNS record name that may contain underscores (challenge names).
pub fn validate_record_name(input: &str) -> Result<String> {
    let name = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 {
        return Err(AcmeError::InvalidDomain(
            input.into(),
            "record name empty or too long",
        ));
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(AcmeError::InvalidDomain(
                input.into(),
                "record label empty or longer than 63 chars",
            ));
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(AcmeError::InvalidDomain(
                input.into(),
                "record labels may only contain a-z, 0-9, '-' and '_'",
            ));
        }
    }
    Ok(name)
}

/// True if `name` is inside `zone` (equal or a subdomain of it).
pub fn name_in_zone(name: &str, zone: &str) -> bool {
    name == zone
        || name
            .strip_suffix(zone)
            .map(|prefix| prefix.ends_with('.'))
            .unwrap_or(false)
}

#[derive(Clone, Debug)]
pub struct AcmeConfig {
    /// Base domain, e.g. `example.com`. Certificate covers this + `*.example.com`.
    pub domain: String,
    pub directory: Directory,
    /// Lab-only custom root CA (PEM) for a local test CA such as Pebble,
    /// whose directory endpoint is not publicly trusted. Only honoured
    /// with `Directory::Custom`; `validate()` refuses it for the
    /// Let's Encrypt staging/production directories so a stray flag can
    /// never substitute the trust anchor for a real CA.
    pub directory_ca_file: Option<PathBuf>,
    /// Contact email for the ACME account (`mailto:` is added). Optional but
    /// recommended so the CA can warn about expiry/problems.
    pub contact_email: Option<String>,
    /// State directory owned by the dedicated ACME user (mode 0700). Holds the
    /// account credentials, certificate generations and the `current` symlink.
    /// The broker only needs read access to `current/fullchain.pem` +
    /// `current/privkey.pem` (see docs for the group-read arrangement).
    pub state_dir: PathBuf,
    /// Where the DNS-01 TXT records are written. Default
    /// `_acme-challenge.<domain>`. For B3 delegation this is the target name in
    /// the dedicated challenge zone, e.g. `_acme-challenge.acme.example.net`,
    /// with `_acme-challenge.<domain>` CNAME'd to it in the main zone.
    pub challenge_name: String,
    /// Renew when fewer than this many days remain. Default 30.
    pub renew_before_days: i64,
    /// Warn (doctor / outcome) when fewer than this many days remain. Default 45.
    pub warn_before_days: i64,
    /// Wait after publishing TXT records before telling the CA to validate,
    /// to let DNS propagate. Default 30s.
    pub propagation_delay: Duration,
    /// Attempts per `ensure` run before giving up (with backoff+jitter).
    pub max_attempts: u32,
}

impl AcmeConfig {
    pub fn new(domain: &str, state_dir: PathBuf) -> Result<Self> {
        let domain = validate_domain(domain)?;
        Ok(Self {
            challenge_name: format!("_acme-challenge.{domain}"),
            domain,
            directory: Directory::Staging,
            directory_ca_file: None,
            contact_email: None,
            state_dir,
            renew_before_days: 30,
            warn_before_days: 45,
            propagation_delay: Duration::from_secs(30),
            max_attempts: 3,
        })
    }

    /// Identifiers for the ACME order: base domain first, then wildcard.
    /// Both authorizations validate at the same `_acme-challenge` name with
    /// two different TXT values.
    pub fn identifiers(&self) -> [String; 2] {
        [self.domain.clone(), format!("*.{}", self.domain)]
    }

    pub fn validate(&self) -> Result<()> {
        validate_domain(&self.domain)?;
        validate_record_name(&self.challenge_name)?;
        if self.renew_before_days < 1 {
            return Err(AcmeError::InvalidConfig(
                "renew_before_days must be >= 1".into(),
            ));
        }
        if self.warn_before_days < self.renew_before_days {
            return Err(AcmeError::InvalidConfig(
                "warn_before_days must be >= renew_before_days".into(),
            ));
        }
        if self.max_attempts == 0 || self.max_attempts > 10 {
            return Err(AcmeError::InvalidConfig(
                "max_attempts must be between 1 and 10".into(),
            ));
        }
        if let Some(email) = &self.contact_email {
            if !email.contains('@') || email.chars().any(|c| c.is_whitespace()) {
                return Err(AcmeError::InvalidConfig(
                    "contact_email does not look like an email address".into(),
                ));
            }
        }
        // Never issue a real production certificate for a reserved/example
        // name (also protects against copy-pasted example commands).
        if self.directory.is_production()
            && (matches!(
                self.domain.as_str(),
                "example.com" | "example.org" | "example.net"
            ) || self.domain.ends_with(".example")
                || self.domain.ends_with(".invalid")
                || self.domain.ends_with(".test")
                || self.domain.ends_with(".localhost"))
        {
            return Err(AcmeError::InvalidConfig(format!(
                "refusing production directory for reserved/example domain {}",
                self.domain
            )));
        }
        if self.directory_ca_file.is_some() && !matches!(self.directory, Directory::Custom(_)) {
            return Err(AcmeError::InvalidConfig(
                "directory_ca_file is lab-only and requires a custom directory URL                  (e.g. a local Pebble); refusing it for staging/production"
                    .into(),
            ));
        }
        // Re-validate the directory URL in case it was built directly.
        Directory::parse(match &self.directory {
            Directory::Staging => "staging",
            Directory::Production => "production",
            Directory::Custom(url) => url,
        })?;
        Ok(())
    }

    /// True when the challenge name is delegated away from the main domain
    /// (the B3-recommended arrangement).
    pub fn is_delegated(&self) -> bool {
        self.challenge_name != format!("_acme-challenge.{}", self.domain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_validation_accepts_normal_and_punycode() {
        assert_eq!(validate_domain("Example.COM.").unwrap(), "example.com");
        assert_eq!(
            validate_domain("xn--nxasmq6b.example").unwrap(),
            "xn--nxasmq6b.example"
        );
        assert_eq!(
            validate_domain("a.b.example.com").unwrap(),
            "a.b.example.com"
        );
    }

    #[test]
    fn domain_validation_rejects_bad_names() {
        for bad in [
            "",
            "localhost",
            "*.example.com",
            "exam ple.com",
            "under_score.example.com",
            "-bad.example.com",
            "bad-.example.com",
            "192.0.2.1",
            "example.123",
            "a..example.com",
        ] {
            assert!(validate_domain(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn identifiers_are_domain_and_wildcard() {
        let cfg = AcmeConfig::new("example.com", PathBuf::from("/tmp/x")).unwrap();
        assert_eq!(cfg.identifiers(), ["example.com", "*.example.com"]);
        assert_eq!(cfg.challenge_name, "_acme-challenge.example.com");
        assert!(!cfg.is_delegated());
        assert_eq!(cfg.directory, Directory::Staging);
    }

    #[test]
    fn directory_parse_fail_closed() {
        assert_eq!(Directory::parse("staging").unwrap(), Directory::Staging);
        assert_eq!(
            Directory::parse("production").unwrap(),
            Directory::Production
        );
        assert!(Directory::parse("http://acme.example.com/dir").is_err());
        assert!(Directory::parse("http://127.0.0.1:14000/dir").is_ok());
        assert!(Directory::parse("https://acme.example.com/dir").is_ok());
        assert!(Directory::parse("nonsense").is_err());
    }

    #[test]
    fn name_in_zone_checks() {
        assert!(name_in_zone("_acme-challenge.example.com", "example.com"));
        assert!(name_in_zone("example.com", "example.com"));
        assert!(!name_in_zone("evilexample.com", "example.com"));
        assert!(!name_in_zone("example.com.evil.com", "example.com"));
    }
}
