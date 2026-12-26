//! Certificate inspection: expiry, SAN coverage and cert/key pair matching.
//! Parsing is read-only via `x509-parser`; pair matching is delegated to
//! rustls (no hand-rolled crypto).

use crate::error::{AcmeError, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    pub dns_names: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryStatus {
    Valid {
        days_remaining: i64,
    },
    /// Still valid, but inside the warning window.
    ExpiringSoon {
        days_remaining: i64,
    },
    Expired {
        days_overdue: i64,
    },
    NotYetValid {
        starts_in_days: i64,
    },
}

impl CertInfo {
    pub fn status_at(&self, now_unix: i64, warn_before_days: i64) -> ExpiryStatus {
        if now_unix < self.not_before {
            return ExpiryStatus::NotYetValid {
                starts_in_days: (self.not_before - now_unix).div_euclid(86_400),
            };
        }
        if now_unix >= self.not_after {
            return ExpiryStatus::Expired {
                days_overdue: (now_unix - self.not_after).div_euclid(86_400),
            };
        }
        let days_remaining = (self.not_after - now_unix).div_euclid(86_400);
        if days_remaining < warn_before_days {
            ExpiryStatus::ExpiringSoon { days_remaining }
        } else {
            ExpiryStatus::Valid { days_remaining }
        }
    }

    pub fn days_remaining(&self, now_unix: i64) -> i64 {
        (self.not_after - now_unix).div_euclid(86_400)
    }

    /// Renewal is due when expired / not-yet-valid, or inside the renew window.
    pub fn renewal_due(&self, now_unix: i64, renew_before_days: i64) -> bool {
        now_unix < self.not_before
            || now_unix >= self.not_after
            || self.days_remaining(now_unix) < renew_before_days
    }

    /// The leaf must cover exactly the names we serve: `domain` and
    /// `*.domain` (extra names are tolerated, missing ones are not).
    pub fn covers_wildcard(&self, domain: &str) -> bool {
        let wildcard = format!("*.{domain}");
        self.dns_names.iter().any(|n| n == domain) && self.dns_names.iter().any(|n| n == &wildcard)
    }
}

/// Parse the leaf certificate from a PEM chain.
pub fn parse_leaf(cert_chain_pem: &str) -> Result<CertInfo> {
    let mut reader = std::io::Cursor::new(cert_chain_pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| AcmeError::Certificate(format!("cannot parse PEM chain: {e}")))?;
    let leaf = certs
        .first()
        .ok_or_else(|| AcmeError::Certificate("PEM chain contains no certificate".into()))?;
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|e| AcmeError::Certificate(format!("cannot parse leaf certificate: {e}")))?;
    let mut dns_names = Vec::new();
    if let Ok(Some(san)) = parsed.subject_alternative_name() {
        for name in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(dns) = name {
                dns_names.push(dns.to_ascii_lowercase());
            }
        }
    }
    Ok(CertInfo {
        dns_names,
        not_before: parsed.validity().not_before.timestamp(),
        not_after: parsed.validity().not_after.timestamp(),
    })
}

/// Validate that `key_pem` matches the leaf of `cert_chain_pem` and that
/// rustls can actually use the pair. Called before installing a new
/// certificate and by `doctor`; a mismatch must never reach the broker.
pub fn validate_pair(cert_chain_pem: &str, key_pem: &str) -> Result<()> {
    let mut cert_reader = std::io::Cursor::new(cert_chain_pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| AcmeError::Certificate(format!("cannot parse PEM chain: {e}")))?;
    if certs.is_empty() {
        return Err(AcmeError::Certificate(
            "PEM chain contains no certificate".into(),
        ));
    }
    let mut key_reader = std::io::Cursor::new(key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| AcmeError::Certificate(format!("cannot parse private key PEM: {e}")))?
        .ok_or_else(|| AcmeError::Certificate("no private key in PEM".into()))?;
    // ring is the workspace-wide crypto provider (broker/client too).
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    rustls::sign::CertifiedKey::from_der(certs, key, &provider)
        .map_err(|e| AcmeError::Certificate(format!("cert/key pair rejected by rustls: {e}")))?;
    Ok(())
}

/// Full pre-install validation of a freshly issued certificate. Fail-closed:
/// expired, not-yet-valid, wrong SANs or a mismatched key are all errors and
/// the certificate is not installed / the reload hook is not called.
pub fn validate_issued(
    cert_chain_pem: &str,
    key_pem: &str,
    domain: &str,
    now_unix: i64,
) -> Result<CertInfo> {
    let info = parse_leaf(cert_chain_pem)?;
    if !info.covers_wildcard(domain) {
        return Err(AcmeError::Certificate(format!(
            "issued certificate SANs {:?} do not cover {domain} and *.{domain}",
            info.dns_names
        )));
    }
    if now_unix >= info.not_after {
        return Err(AcmeError::CertificateExpired {
            not_after: info.not_after,
        });
    }
    if now_unix < info.not_before {
        return Err(AcmeError::Certificate(
            "issued certificate is not yet valid".into(),
        ));
    }
    validate_pair(cert_chain_pem, key_pem)?;
    Ok(info)
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
pub(crate) mod test_support {
    /// Generate a self-signed cert/key pair with rcgen for tests.
    /// `not_before`/`not_after` are unix timestamps.
    pub fn make_cert(names: &[&str], not_before: i64, not_after: i64) -> (String, String) {
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let mut params =
            rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        params.not_before = rcgen::date_time_ymd(1970, 1, 1) + time::Duration::seconds(not_before);
        params.not_after = rcgen::date_time_ymd(1970, 1, 1) + time::Duration::seconds(not_after);
        let cert = params.self_signed(&key_pair).unwrap();
        (cert.pem(), key_pair.serialize_pem())
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::make_cert;
    use super::*;

    const DAY: i64 = 86_400;
    const NOW: i64 = 1_800_000_000; // 2027-01-15

    #[test]
    fn parse_and_cover_wildcard() {
        let (cert, _key) = make_cert(&["example.com", "*.example.com"], NOW - DAY, NOW + 90 * DAY);
        let info = parse_leaf(&cert).unwrap();
        assert!(info.covers_wildcard("example.com"));
        assert!(!info.covers_wildcard("other.com"));
        assert_eq!(info.days_remaining(NOW), 90);
        assert_eq!(
            info.status_at(NOW, 45),
            ExpiryStatus::Valid { days_remaining: 90 }
        );
    }

    #[test]
    fn expiry_statuses() {
        let (cert, _) = make_cert(
            &["example.com", "*.example.com"],
            NOW - 80 * DAY,
            NOW + 10 * DAY,
        );
        let info = parse_leaf(&cert).unwrap();
        assert_eq!(
            info.status_at(NOW, 45),
            ExpiryStatus::ExpiringSoon { days_remaining: 10 }
        );
        assert!(info.renewal_due(NOW, 30));

        let (cert, _) = make_cert(
            &["example.com", "*.example.com"],
            NOW - 100 * DAY,
            NOW - DAY,
        );
        let info = parse_leaf(&cert).unwrap();
        assert!(matches!(
            info.status_at(NOW, 45),
            ExpiryStatus::Expired { .. }
        ));
        assert!(info.renewal_due(NOW, 30));

        let (cert, _) = make_cert(&["example.com", "*.example.com"], NOW + DAY, NOW + 90 * DAY);
        let info = parse_leaf(&cert).unwrap();
        assert!(matches!(
            info.status_at(NOW, 45),
            ExpiryStatus::NotYetValid { .. }
        ));
    }

    #[test]
    fn validate_issued_rejects_expired_wrong_san_and_mismatched_key() {
        let (cert, key) = make_cert(
            &["example.com", "*.example.com"],
            NOW - 100 * DAY,
            NOW - DAY,
        );
        assert!(matches!(
            validate_issued(&cert, &key, "example.com", NOW),
            Err(AcmeError::CertificateExpired { .. })
        ));

        let (cert, key) = make_cert(&["example.com"], NOW - DAY, NOW + 90 * DAY);
        assert!(validate_issued(&cert, &key, "example.com", NOW).is_err());

        let (cert, _key) = make_cert(&["example.com", "*.example.com"], NOW - DAY, NOW + 90 * DAY);
        let (_other_cert, other_key) =
            make_cert(&["example.com", "*.example.com"], NOW - DAY, NOW + 90 * DAY);
        assert!(validate_issued(&cert, &other_key, "example.com", NOW).is_err());
    }

    #[test]
    fn garbage_pem_rejected() {
        assert!(parse_leaf("not a pem").is_err());
        assert!(validate_pair("nope", "nope").is_err());
    }
}
