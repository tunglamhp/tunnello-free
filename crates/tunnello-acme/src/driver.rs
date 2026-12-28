//! ACME order driver abstraction. Production implementation uses
//! `instant-acme` (RFC 8555); tests use a mock driver, so the renewal state
//! machine is fully tested without a CA, a real domain, or DNS credentials.

use std::future::Future;

use crate::config::AcmeConfig;
use crate::dns::{DnsProvider, PresentedRecord};
use crate::error::{AcmeError, Result};
use crate::store::CertStore;

#[derive(Clone, Debug)]
pub struct IssuedCertificate {
    pub cert_chain_pem: String,
    pub key_pem: String,
    /// Non-fatal problems (e.g. TXT cleanup failed). Never contains secrets.
    pub warnings: Vec<String>,
}

/// Drives one ACME order for `config.identifiers()` using DNS-01 challenges
/// presented through `dns`.
pub trait AcmeDriver: Send + Sync {
    fn obtain<D: DnsProvider>(
        &mut self,
        config: &AcmeConfig,
        dns: &D,
    ) -> impl Future<Output = Result<IssuedCertificate>> + Send;
}

/// Production driver backed by instant-acme.
///
/// Flow: load-or-create ACME account (credentials persisted 0600 in the state
/// dir, ACME user only) → new order `[domain, *.domain]` → for each pending
/// authorization take the DNS-01 challenge → present *all* TXT values first
/// (apex + wildcard share `_acme-challenge.<domain>` with two values) → wait
/// for propagation → `set_ready` → poll until ready → finalize (instant-acme
/// generates the keypair/CSR via rcgen) → download chain → clean up TXT
/// records (best effort).
pub struct InstantAcmeDriver {
    store: CertStore,
}

impl InstantAcmeDriver {
    pub fn new(store: CertStore) -> Self {
        Self { store }
    }

    async fn account(&self, config: &AcmeConfig) -> Result<instant_acme::Account> {
        if let Some(json) = self.store.load_account_credentials()? {
            // An account belongs to one directory (staging != production).
            // Refuse to silently reuse it against a different directory.
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&json) {
                if let Some(directory) = value.get("directory").and_then(|d| d.as_str()) {
                    if directory != config.directory.url() {
                        return Err(AcmeError::InvalidConfig(format!(
                            "stored ACME account belongs to directory {directory}, but {} was requested; use a separate --state-dir per directory",
                            config.directory.url()
                        )));
                    }
                }
            }
            let credentials: instant_acme::AccountCredentials = serde_json::from_str(&json)
                .map_err(|e| {
                    AcmeError::Acme(format!("stored account credentials are corrupt: {e}"))
                })?;
            return account_builder(config)?
                .from_credentials(credentials)
                .await
                .map_err(map_instant_error);
        }
        let contacts: Vec<String> = config
            .contact_email
            .iter()
            .map(|email| format!("mailto:{email}"))
            .collect();
        let contact_refs: Vec<&str> = contacts.iter().map(String::as_str).collect();
        let (account, credentials) = account_builder(config)?
            .create(
                &instant_acme::NewAccount {
                    contact: &contact_refs,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                config.directory.url().to_owned(),
                None,
            )
            .await
            .map_err(map_instant_error)?;
        let json = serde_json::to_string(&credentials)
            .map_err(|e| AcmeError::Acme(format!("cannot serialise account credentials: {e}")))?;
        self.store.save_account_credentials(&json)?;
        Ok(account)
    }
}

/// webpki roots for real CAs; the lab CA file (Pebble) only when
/// configured, which `AcmeConfig::validate` restricts to custom
/// directory URLs. instant-acme's own hyper-rustls feature is off
/// (it would pull platform-verifier/native-certs into this binary);
/// we supply the same hyper stack the DNS transport uses.
fn account_builder(config: &AcmeConfig) -> Result<instant_acme::AccountBuilder> {
    let mut roots = rustls::RootCertStore::empty();
    match &config.directory_ca_file {
        Some(path) => {
            use rustls::pki_types::pem::PemObject as _;
            // Size-capped read instead of `from_pem_file`
            // (lab.17 lane A), which loaded the whole file
            // unbounded. First PEM certificate wins, as before;
            // errors carry no path or content.
            let pem = crate::capped_file::read_capped(path, crate::capped_file::MAX_CA_PEM_BYTES)
                .map_err(|e| {
                AcmeError::InvalidConfig(crate::capped_file::capped_error_message(
                    "directory CA",
                    crate::capped_file::MAX_CA_PEM_BYTES,
                    &e,
                ))
            })?;
            let der = rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
                .next()
                .ok_or_else(|| {
                    AcmeError::InvalidConfig("directory CA file contains no PEM certificate".into())
                })?
                .map_err(|_| {
                    AcmeError::InvalidConfig(
                        "directory CA file is not a valid PEM certificate".into(),
                    )
                })?;
            roots.add(der).map_err(|_| {
                AcmeError::InvalidConfig("directory CA file is not a usable root".into())
            })?;
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| AcmeError::Acme(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build();
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build(connector);
    Ok(instant_acme::Account::builder_with_http(Box::new(
        AcmeHttpClient { client },
    )))
}

struct AcmeHttpClient {
    client: hyper_util::client::legacy::Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        http_body_util::Full<bytes::Bytes>,
    >,
}

impl instant_acme::HttpClient for AcmeHttpClient {
    fn request(
        &self,
        req: http::Request<instant_acme::BodyWrapper<bytes::Bytes>>,
    ) -> std::pin::Pin<
        Box<
            dyn Future<
                    Output = std::result::Result<instant_acme::BytesResponse, instant_acme::Error>,
                > + Send,
        >,
    > {
        let client = self.client.clone();
        Box::pin(async move {
            use http_body_util::BodyExt as _;
            let (parts, body) = req.into_parts();
            // Full<Bytes> body collection is infallible; match the
            // empty error type instead of mapping it (clippy
            // unreachable-code on newer toolchains).
            let bytes = match body.collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(e) => match e {},
            };
            let req = http::Request::from_parts(parts, http_body_util::Full::new(bytes));
            let response = client
                .request(req)
                .await
                .map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            // Bound the CA response in memory (QC release-lab): a
            // cert chain is a few KiB; 4 MiB is generous headroom.
            // BytesResponse::from would collect unbounded.
            let (parts, body) = response.into_parts();
            Ok(instant_acme::BytesResponse::from(
                http::Response::from_parts(
                    parts,
                    http_body_util::Limited::new(body, 4 * 1024 * 1024),
                ),
            ))
        })
    }
}

fn map_instant_error(error: instant_acme::Error) -> AcmeError {
    // instant-acme errors contain CA problem documents / transport messages,
    // never our DNS token or account key.
    AcmeError::Acme(error.to_string())
}

impl AcmeDriver for InstantAcmeDriver {
    async fn obtain<D: DnsProvider>(
        &mut self,
        config: &AcmeConfig,
        dns: &D,
    ) -> Result<IssuedCertificate> {
        let account = self.account(config).await?;
        let identifiers: Vec<instant_acme::Identifier> = config
            .identifiers()
            .iter()
            .map(|name| instant_acme::Identifier::Dns(name.clone()))
            .collect();
        let mut order = account
            .new_order(&instant_acme::NewOrder::new(&identifiers))
            .await
            .map_err(map_instant_error)?;

        // Pass 1: collect DNS-01 values for every pending authorization.
        let mut pending_values: Vec<String> = Vec::new();
        {
            let mut authorizations = order.authorizations();
            while let Some(result) = authorizations.next().await {
                let mut authz = result.map_err(map_instant_error)?;
                match authz.status {
                    instant_acme::AuthorizationStatus::Pending => {}
                    instant_acme::AuthorizationStatus::Valid => continue,
                    other => {
                        return Err(AcmeError::Acme(format!(
                            "authorization for {} is {other:?}, cannot proceed",
                            authz.identifier()
                        )));
                    }
                }
                let identifier = authz.identifier().to_string();
                let challenge = authz
                    .challenge(instant_acme::ChallengeType::Dns01)
                    .ok_or_else(|| {
                        AcmeError::Acme(format!("CA offered no dns-01 challenge for {identifier}"))
                    })?;
                pending_values.push(challenge.key_authorization().dns_value());
            }
        }

        // Present all TXT values before telling the CA to validate, so the
        // apex and wildcard values coexist at the challenge name.
        let mut presented: Vec<PresentedRecord> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        let outcome = async {
            for value in &pending_values {
                let record = dns.present(&config.challenge_name, value).await?;
                presented.push(record);
            }
            if !presented.is_empty() && !config.propagation_delay.is_zero() {
                tokio::time::sleep(config.propagation_delay).await;
            }

            // Pass 2: mark each pending challenge ready.
            {
                let mut authorizations = order.authorizations();
                while let Some(result) = authorizations.next().await {
                    let mut authz = result.map_err(map_instant_error)?;
                    if authz.status != instant_acme::AuthorizationStatus::Pending {
                        continue;
                    }
                    let mut challenge = authz
                        .challenge(instant_acme::ChallengeType::Dns01)
                        .ok_or_else(|| AcmeError::Acme("dns-01 challenge disappeared".into()))?;
                    challenge.set_ready().await.map_err(map_instant_error)?;
                }
            }

            let retry = instant_acme::RetryPolicy::new()
                .initial_delay(std::time::Duration::from_secs(2))
                .backoff(1.5)
                .timeout(std::time::Duration::from_secs(180));
            let status = order.poll_ready(&retry).await.map_err(map_instant_error)?;
            if status != instant_acme::OrderStatus::Ready {
                return Err(AcmeError::Acme(format!(
                    "order ended in status {status:?} instead of ready"
                )));
            }
            let key_pem = order.finalize().await.map_err(map_instant_error)?;
            let cert_chain_pem = order
                .poll_certificate(&retry)
                .await
                .map_err(map_instant_error)?;
            Ok::<_, AcmeError>((cert_chain_pem, key_pem))
        }
        .await;

        // Always clean up TXT records, success or failure (best effort).
        for record in &presented {
            if let Err(e) = dns.cleanup(record).await {
                warnings.push(format!(
                    "failed to delete TXT record {} via {}: {e}",
                    record.name,
                    dns.provider_name()
                ));
            }
        }

        let (cert_chain_pem, key_pem) = outcome?;
        Ok(IssuedCertificate {
            cert_chain_pem,
            key_pem,
            warnings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Directory;
    use std::path::PathBuf;

    /// Lab.17 lane A: the lab directory CA file is size-capped
    /// while reading (no unbounded `from_pem_file`), cleanly.
    #[test]
    fn oversized_directory_ca_rejected_cleanly() {
        let marker = "OVERSIZE-OPERATOR-MARKER";
        let dir = std::env::temp_dir().join(format!(
            "tunnello-acme-driver-caps-{marker}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("directory-ca.pem");
        std::fs::write(&ca, marker.repeat(1024 * 1024 / marker.len() + 1)).unwrap();

        let mut config =
            AcmeConfig::new("example.com", PathBuf::from("/tmp/unused-state")).unwrap();
        config.directory = Directory::Custom("https://127.0.0.1:14000/dir".into());
        config.directory_ca_file = Some(ca);
        let err = match account_builder(&config) {
            Ok(_) => panic!("oversized directory CA must refuse"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("directory CA file exceeds size limit (1048576 bytes)"),
            "{err}"
        );
        assert!(!err.contains(marker), "content leaked: {err}");
        assert!(!err.contains("directory-ca"), "path leaked: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
