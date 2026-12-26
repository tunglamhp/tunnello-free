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
            return instant_acme::Account::builder()
                .map_err(map_instant_error)?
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
        let (account, credentials) = instant_acme::Account::builder()
            .map_err(map_instant_error)?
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
