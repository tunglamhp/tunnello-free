//! DNS-01 TXT record providers (B3).
//!
//! Defence in depth, because neither Cloudflare nor Porkbun can scope a token
//! to a single record name inside a zone (see `docs/acme.md`):
//! 1. The token is scoped by the operator to the narrowest zone possible —
//!    ideally a dedicated challenge zone reached via CNAME delegation.
//! 2. This code additionally refuses to write anything except a TXT record at
//!    exactly one pre-configured challenge name inside one pre-configured
//!    zone. There is no API here to create A/MX/CNAME/… records or to touch
//!    any other name, even if the token technically could.
//! 3. The token lives only in this separate process (env / 0600 file), never
//!    in the broker, never on argv, never in logs or `Debug` output.

use std::fmt;
use std::future::Future;

use serde_json::{json, Value};

use crate::config::{name_in_zone, validate_record_name};
use crate::error::{AcmeError, Result};
use crate::secret::SecretString;

/// A TXT record created by [`DnsProvider::present`]; pass to `cleanup`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresentedRecord {
    pub name: String,
    pub value: String,
    pub provider_id: String,
}

/// The only DNS capability the ACME flow needs. Mockable in tests.
pub trait DnsProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    /// Create one TXT record at `name` (must equal the configured challenge
    /// name) with `value`. Multiple values at the same name must coexist
    /// (apex + wildcard authorizations).
    fn present(
        &self,
        name: &str,
        value: &str,
    ) -> impl Future<Output = Result<PresentedRecord>> + Send;
    /// Delete exactly the record previously presented. Best-effort cleanup
    /// after validation; failures are reported but must not fail issuance.
    fn cleanup(&self, record: &PresentedRecord) -> impl Future<Output = Result<()>> + Send;
}

/// Guard shared by all providers: only the configured challenge TXT name
/// inside the configured zone may ever be written.
#[derive(Clone, Debug)]
pub struct ChallengeGuard {
    pub zone_name: String,
    pub challenge_name: String,
}

impl ChallengeGuard {
    pub fn new(zone_name: &str, challenge_name: &str) -> Result<Self> {
        let zone_name = validate_record_name(zone_name)?;
        let challenge_name = validate_record_name(challenge_name)?;
        if !name_in_zone(&challenge_name, &zone_name) {
            return Err(AcmeError::InvalidConfig(format!(
                "challenge name {challenge_name} is not inside DNS zone {zone_name}"
            )));
        }
        Ok(Self {
            zone_name,
            challenge_name,
        })
    }

    pub fn check(&self, name: &str) -> Result<()> {
        let normalised = name.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalised != self.challenge_name {
            return Err(AcmeError::DnsGuard {
                name: normalised,
                allowed: self.challenge_name.clone(),
            });
        }
        Ok(())
    }

    /// Record name relative to the zone (Porkbun style): `""` at the apex,
    /// `_acme-challenge` for `_acme-challenge.example.com` in `example.com`.
    pub fn relative_name(&self) -> String {
        if self.challenge_name == self.zone_name {
            String::new()
        } else {
            self.challenge_name
                .strip_suffix(&format!(".{}", self.zone_name))
                .unwrap_or(&self.challenge_name)
                .to_owned()
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP transport abstraction (mockable; secrets only in headers)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: &'static str,
    pub url: String,
    /// Header values may contain secrets; `Debug` redacts them.
    pub headers: Vec<(String, String)>,
    pub json_body: Option<Value>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_names: Vec<&str> = self.headers.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &header_names)
            .field("json_body", &self.json_body)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub json: Value,
}

pub trait HttpTransport: Send + Sync {
    fn send(&self, request: HttpRequest) -> impl Future<Output = Result<HttpResponse>> + Send;
}

/// Production transport over hyper + hyper-rustls (the stack
/// instant-acme already uses; reqwest was dropped to cut ~30 packages
/// — url/idna/icu/tower — from this separate-privilege binary).
/// HTTPS with webpki roots for real provider APIs; plain HTTP only to
/// a loopback lab endpoint (Pebble challtestsrv). hyper never follows
/// redirects, so a redirect can never carry the DNS token elsewhere.
/// 30s timeout, 1 MiB response cap.
pub struct HyperTransport {
    client: hyper_util::client::legacy::Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        http_body_util::Full<bytes::Bytes>,
    >,
}

impl HyperTransport {
    pub fn new() -> Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // ring is the workspace-wide crypto provider (broker/client too).
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| AcmeError::ProviderTransport {
                provider: "http",
                message: e.to_string(),
            })?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();
        let client =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build(connector);
        Ok(Self { client })
    }
}

/// True for `http://` URLs whose host is loopback (lab only).
fn is_loopback_http_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = match rest.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => rest.split(['/', ':']).next().unwrap_or(""),
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

impl HttpTransport for HyperTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
        if !request.url.starts_with("https://") && !is_loopback_http_url(&request.url) {
            return Err(AcmeError::ProviderTransport {
                provider: "http",
                message: "refusing non-HTTPS DNS API URL (plain HTTP is loopback-lab only)".into(),
            });
        }
        let transport_err = |e: String| AcmeError::ProviderTransport {
            provider: "http",
            message: e,
        };
        let body = match &request.json_body {
            Some(json) => serde_json::to_vec(json)
                .map_err(|e| transport_err(format!("cannot serialise request body: {e}")))?,
            None => Vec::new(),
        };
        let mut builder = http::Request::builder()
            .method(request.method)
            .uri(&request.url)
            .header(
                http::header::USER_AGENT,
                concat!("tunnello-acme/", env!("CARGO_PKG_VERSION")),
            );
        if request.json_body.is_some() {
            builder = builder.header(http::header::CONTENT_TYPE, "application/json");
        }
        for (name, value) in &request.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        let req = builder
            .body(http_body_util::Full::new(bytes::Bytes::from(body)))
            .map_err(|e| transport_err(e.to_string()))?;
        // hyper errors can contain the URL but never request headers;
        // strip anything after the first ':'-free summary by using the
        // error's Display only (no URL is embedded by hyper-util here
        // beyond the authority, which is the configured provider host).
        let response =
            tokio::time::timeout(std::time::Duration::from_secs(30), self.client.request(req))
                .await
                .map_err(|_| transport_err("request timed out after 30s".into()))?
                .map_err(|e| transport_err(e.to_string()))?;
        let status = response.status().as_u16();
        use http_body_util::BodyExt;
        // Limited: the 1 MiB cap must bound memory *during* the read;
        // collecting first and checking length after would let a
        // hostile/broken provider OOM this separate-privilege binary.
        let limited = http_body_util::Limited::new(response.into_body(), 1024 * 1024);
        let collected = tokio::time::timeout(std::time::Duration::from_secs(30), limited.collect())
            .await
            .map_err(|_| transport_err("response body timed out after 30s".into()))?
            .map_err(|e| transport_err(e.to_string()))?;
        let bytes = collected.to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok(HttpResponse { status, json })
    }
}

// ---------------------------------------------------------------------------
// Cloudflare
// ---------------------------------------------------------------------------

/// Cloudflare provider. Token scope (operator-created, see docs): one Zone
/// policy, `Zone → DNS → Edit`, Include → Specific zone → the challenge zone
/// only, optional client-IP filter. Never the Global API Key.
pub struct CloudflareProvider<T: HttpTransport> {
    transport: T,
    guard: ChallengeGuard,
    zone_id: String,
    token: SecretString,
    api_base: String,
}

impl<T: HttpTransport> fmt::Debug for CloudflareProvider<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareProvider")
            .field("guard", &self.guard)
            .field("zone_id", &self.zone_id)
            .field("token", &self.token)
            .finish()
    }
}

impl<T: HttpTransport> CloudflareProvider<T> {
    pub fn new(
        transport: T,
        guard: ChallengeGuard,
        zone_id: String,
        token: SecretString,
    ) -> Result<Self> {
        if zone_id.trim().is_empty() || !zone_id.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(AcmeError::InvalidConfig(
                "Cloudflare zone_id must be non-empty alphanumeric".into(),
            ));
        }
        Ok(Self {
            transport,
            guard,
            zone_id,
            token,
            api_base: "https://api.cloudflare.com/client/v4".into(),
        })
    }

    #[cfg(test)]
    #[allow(dead_code)]
    fn with_api_base(mut self, base: String) -> Self {
        self.api_base = base;
        self
    }

    fn auth_headers(&self) -> Vec<(String, String)> {
        vec![(
            "Authorization".into(),
            format!("Bearer {}", self.token.expose()),
        )]
    }
}

impl<T: HttpTransport> DnsProvider for CloudflareProvider<T> {
    fn provider_name(&self) -> &'static str {
        "cloudflare"
    }

    async fn present(&self, name: &str, value: &str) -> Result<PresentedRecord> {
        self.guard.check(name)?;
        let response = self
            .transport
            .send(HttpRequest {
                method: "POST",
                url: format!("{}/zones/{}/dns_records", self.api_base, self.zone_id),
                headers: self.auth_headers(),
                json_body: Some(json!({
                    "type": "TXT",
                    "name": self.guard.challenge_name,
                    "content": value,
                    "ttl": 60,
                })),
            })
            .await?;
        let id = cloudflare_result_id(&response)?;
        Ok(PresentedRecord {
            name: self.guard.challenge_name.clone(),
            value: value.to_owned(),
            provider_id: id,
        })
    }

    async fn cleanup(&self, record: &PresentedRecord) -> Result<()> {
        self.guard.check(&record.name)?;
        if record.provider_id.is_empty()
            || !record
                .provider_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric())
        {
            return Err(AcmeError::Provider {
                provider: "cloudflare",
                status: 0,
                code: "invalid record id".into(),
            });
        }
        let response = self
            .transport
            .send(HttpRequest {
                method: "DELETE",
                url: format!(
                    "{}/zones/{}/dns_records/{}",
                    self.api_base, self.zone_id, record.provider_id
                ),
                headers: self.auth_headers(),
                json_body: None,
            })
            .await?;
        // 404 = already gone; cleanup is idempotent.
        if response.status == 404 {
            return Ok(());
        }
        cloudflare_check(&response)
    }
}

fn cloudflare_check(response: &HttpResponse) -> Result<()> {
    if matches!(response.status, 401 | 403) {
        return Err(AcmeError::ProviderAuth {
            provider: "cloudflare",
            status: response.status,
        });
    }
    let success = response
        .json
        .get("success")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !(200..300).contains(&response.status) || !success {
        let code = response
            .json
            .get("errors")
            .and_then(Value::as_array)
            .and_then(|errors| errors.first())
            .and_then(|e| e.get("code"))
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unknown".into());
        return Err(AcmeError::Provider {
            provider: "cloudflare",
            status: response.status,
            code,
        });
    }
    Ok(())
}

fn cloudflare_result_id(response: &HttpResponse) -> Result<String> {
    cloudflare_check(response)?;
    response
        .json
        .get("result")
        .and_then(|r| r.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| AcmeError::Provider {
            provider: "cloudflare",
            status: response.status,
            code: "missing result.id".into(),
        })
}

// ---------------------------------------------------------------------------
// Porkbun
// ---------------------------------------------------------------------------

/// Porkbun provider. Key scope (operator-created, see docs): dedicated key,
/// custom permissions with only DNS create/delete if offered, limited to the
/// one (delegated challenge) domain + VPS IP, API access enabled for that
/// domain only — never "Opt In All Domains", never a full-access key.
/// Porkbun has no record-name-level scoping; see the BLOCK note in docs.
pub struct PorkbunProvider<T: HttpTransport> {
    transport: T,
    guard: ChallengeGuard,
    api_key: SecretString,
    secret_key: SecretString,
    api_base: String,
}

impl<T: HttpTransport> fmt::Debug for PorkbunProvider<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PorkbunProvider")
            .field("guard", &self.guard)
            .field("api_key", &self.api_key)
            .field("secret_key", &self.secret_key)
            .finish()
    }
}

impl<T: HttpTransport> PorkbunProvider<T> {
    pub fn new(
        transport: T,
        guard: ChallengeGuard,
        api_key: SecretString,
        secret_key: SecretString,
    ) -> Self {
        Self {
            transport,
            guard,
            api_key,
            secret_key,
            // Porkbun moved the API host to api.porkbun.com in 2025.
            api_base: "https://api.porkbun.com/api/json/v3".into(),
        }
    }

    #[cfg(test)]
    #[allow(dead_code)]
    fn with_api_base(mut self, base: String) -> Self {
        self.api_base = base;
        self
    }

    fn auth_headers(&self) -> Vec<(String, String)> {
        vec![
            ("X-API-Key".into(), self.api_key.expose().to_owned()),
            (
                "X-Secret-API-Key".into(),
                self.secret_key.expose().to_owned(),
            ),
        ]
    }
}

impl<T: HttpTransport> DnsProvider for PorkbunProvider<T> {
    fn provider_name(&self) -> &'static str {
        "porkbun"
    }

    async fn present(&self, name: &str, value: &str) -> Result<PresentedRecord> {
        self.guard.check(name)?;
        let response = self
            .transport
            .send(HttpRequest {
                method: "POST",
                url: format!("{}/dns/create/{}", self.api_base, self.guard.zone_name),
                headers: self.auth_headers(),
                json_body: Some(json!({
                    "name": self.guard.relative_name(),
                    "type": "TXT",
                    "content": value,
                    // Porkbun minimum TTL is 600.
                    "ttl": 600,
                })),
            })
            .await?;
        let id = porkbun_result_id(&response)?;
        Ok(PresentedRecord {
            name: self.guard.challenge_name.clone(),
            value: value.to_owned(),
            provider_id: id,
        })
    }

    async fn cleanup(&self, record: &PresentedRecord) -> Result<()> {
        self.guard.check(&record.name)?;
        if record.provider_id.is_empty()
            || !record
                .provider_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric())
        {
            return Err(AcmeError::Provider {
                provider: "porkbun",
                status: 0,
                code: "invalid record id".into(),
            });
        }
        // Delete by ID only — never deleteByNameType, which would remove the
        // other authorization's TXT value at the same name.
        let response = self
            .transport
            .send(HttpRequest {
                method: "POST",
                url: format!(
                    "{}/dns/delete/{}/{}",
                    self.api_base, self.guard.zone_name, record.provider_id
                ),
                headers: self.auth_headers(),
                json_body: Some(json!({})),
            })
            .await?;
        porkbun_check(&response)
    }
}

fn porkbun_check(response: &HttpResponse) -> Result<()> {
    if matches!(response.status, 401 | 403) {
        return Err(AcmeError::ProviderAuth {
            provider: "porkbun",
            status: response.status,
        });
    }
    let status = response
        .json
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !(200..300).contains(&response.status) || status != "SUCCESS" {
        // Do not echo Porkbun's free-text message: it is untrusted and could
        // contain reflected input. Status + HTTP code are enough to debug
        // with the provider dashboard.
        return Err(AcmeError::Provider {
            provider: "porkbun",
            status: response.status,
            code: if status.is_empty() {
                "unknown".into()
            } else {
                status.to_owned()
            },
        });
    }
    Ok(())
}

fn porkbun_result_id(response: &HttpResponse) -> Result<String> {
    porkbun_check(response)?;
    match response.json.get("id") {
        Some(Value::String(id)) if !id.is_empty() => Ok(id.clone()),
        Some(Value::Number(n)) => Ok(n.to_string()),
        _ => Err(AcmeError::Provider {
            provider: "porkbun",
            status: response.status,
            code: "missing id".into(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Pebble challtestsrv (lab only)
// ---------------------------------------------------------------------------

/// Mock-DNS provider for a local Pebble lab: presents TXT values to
/// `pebble-challtestsrv`'s management API (`POST /set-txt`), which
/// answers Pebble's DNS-01 lookups. No credential exists to protect,
/// but the endpoint is still hard-restricted to loopback HTTP and the
/// same single-challenge-name guard as the real providers, and
/// `main` additionally requires a custom loopback ACME directory, so
/// this provider can never be pointed at a real CA or real DNS.
/// Note: challtestsrv `clear-txt` removes every TXT value at the
/// name; the driver only cleans up after validation, when both the
/// apex and wildcard values are done, so that is safe here (unlike
/// the real providers, which delete by record ID).
pub struct ChallTestSrvProvider<T: HttpTransport> {
    transport: T,
    guard: ChallengeGuard,
    api_base: String,
}

impl<T: HttpTransport> ChallTestSrvProvider<T> {
    pub fn new(transport: T, guard: ChallengeGuard, api_base: &str) -> Result<Self> {
        let api_base = api_base.trim_end_matches('/').to_owned();
        if !is_loopback_http_url(&api_base) {
            return Err(AcmeError::InvalidConfig(format!(
                "challtestsrv URL must be http:// on loopback (lab only); got {api_base:?}"
            )));
        }
        Ok(Self {
            transport,
            guard,
            api_base,
        })
    }

    async fn post(&self, path: &str, body: Value) -> Result<()> {
        let response = self
            .transport
            .send(HttpRequest {
                method: "POST",
                url: format!("{}{path}", self.api_base),
                headers: Vec::new(),
                json_body: Some(body),
            })
            .await?;
        if (200..300).contains(&response.status) {
            Ok(())
        } else {
            Err(AcmeError::Provider {
                provider: "challtestsrv",
                status: response.status,
                code: "management API rejected request".into(),
            })
        }
    }
}

impl<T: HttpTransport> DnsProvider for ChallTestSrvProvider<T> {
    fn provider_name(&self) -> &'static str {
        "challtestsrv"
    }

    async fn present(&self, name: &str, value: &str) -> Result<PresentedRecord> {
        self.guard.check(name)?;
        // challtestsrv wants the fully-qualified host with trailing dot.
        self.post(
            "/set-txt",
            json!({
                "host": format!("{}.", self.guard.challenge_name),
                "value": value,
            }),
        )
        .await?;
        Ok(PresentedRecord {
            name: self.guard.challenge_name.clone(),
            value: value.to_owned(),
            provider_id: "challtestsrv".into(),
        })
    }

    async fn cleanup(&self, record: &PresentedRecord) -> Result<()> {
        self.guard.check(&record.name)?;
        self.post(
            "/clear-txt",
            json!({ "host": format!("{}.", self.guard.challenge_name) }),
        )
        .await
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::Mutex;

    /// Mock transport recording requests and replaying queued responses.
    pub struct MockTransport {
        pub requests: Mutex<Vec<HttpRequest>>,
        pub responses: Mutex<std::collections::VecDeque<HttpResponse>>,
    }

    impl MockTransport {
        pub fn new(responses: Vec<HttpResponse>) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                responses: Mutex::new(responses.into()),
            }
        }
        pub fn ok(json: Value) -> HttpResponse {
            HttpResponse { status: 200, json }
        }
    }

    impl HttpTransport for MockTransport {
        async fn send(&self, request: HttpRequest) -> Result<HttpResponse> {
            self.requests.lock().unwrap().push(request);
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| AcmeError::ProviderTransport {
                    provider: "mock",
                    message: "no queued response".into(),
                })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::MockTransport;
    use super::*;

    fn guard() -> ChallengeGuard {
        ChallengeGuard::new("example.com", "_acme-challenge.example.com").unwrap()
    }

    #[test]
    fn guard_only_allows_exact_challenge_name() {
        let g = guard();
        assert!(g.check("_acme-challenge.example.com").is_ok());
        assert!(g.check("_ACME-CHALLENGE.example.com.").is_ok());
        for bad in [
            "example.com",
            "www.example.com",
            "_acme-challenge.other.com",
            "evil._acme-challenge.example.com",
            "_acme-challenge.example.com.evil.com",
        ] {
            assert!(g.check(bad).is_err(), "guard must refuse {bad}");
        }
        assert_eq!(g.relative_name(), "_acme-challenge");
    }

    #[test]
    fn guard_rejects_challenge_outside_zone() {
        assert!(ChallengeGuard::new("example.com", "_acme-challenge.other.net").is_err());
        let delegated =
            ChallengeGuard::new("acme.example.net", "_acme-challenge.acme.example.net").unwrap();
        assert_eq!(delegated.relative_name(), "_acme-challenge");
    }

    #[tokio::test]
    async fn cloudflare_present_and_cleanup() {
        let transport = MockTransport::new(vec![
            MockTransport::ok(json!({"success": true, "result": {"id": "rec123"}})),
            MockTransport::ok(json!({"success": true, "result": {"id": "rec123"}})),
        ]);
        let provider = CloudflareProvider::new(
            transport,
            guard(),
            "zoneid123".into(),
            SecretString::new("cf-token-value".into()).unwrap(),
        )
        .unwrap();
        let record = provider
            .present("_acme-challenge.example.com", "txt-value-1")
            .await
            .unwrap();
        assert_eq!(record.provider_id, "rec123");
        provider.cleanup(&record).await.unwrap();

        let requests = provider.transport.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].method, "POST");
        assert!(requests[0].url.ends_with("/zones/zoneid123/dns_records"));
        let body = requests[0].json_body.as_ref().unwrap();
        assert_eq!(body["type"], "TXT");
        assert_eq!(body["name"], "_acme-challenge.example.com");
        assert_eq!(body["content"], "txt-value-1");
        assert_eq!(requests[1].method, "DELETE");
        assert!(requests[1].url.ends_with("/dns_records/rec123"));
        // Token is in the header, never in URL/body/Debug.
        assert!(!format!("{:?}", requests[0]).contains("cf-token-value"));
        assert!(!format!("{provider:?}").contains("cf-token-value"));
    }

    #[tokio::test]
    async fn cloudflare_wrong_token_is_auth_error_without_leaking_token() {
        let transport = MockTransport::new(vec![HttpResponse {
            status: 403,
            json: json!({"success": false, "errors": [{"code": 9109, "message": "Invalid access token"}]}),
        }]);
        let provider = CloudflareProvider::new(
            transport,
            guard(),
            "zoneid123".into(),
            SecretString::new("wrong-token-xyz".into()).unwrap(),
        )
        .unwrap();
        let err = provider
            .present("_acme-challenge.example.com", "v")
            .await
            .unwrap_err();
        assert!(matches!(err, AcmeError::ProviderAuth { .. }));
        assert!(!err.to_string().contains("wrong-token-xyz"));
    }

    #[tokio::test]
    async fn cloudflare_guard_blocks_other_names_before_any_http() {
        let transport = MockTransport::new(vec![]);
        let provider = CloudflareProvider::new(
            transport,
            guard(),
            "zoneid123".into(),
            SecretString::new("tok".into()).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            provider.present("www.example.com", "v").await,
            Err(AcmeError::DnsGuard { .. })
        ));
        assert!(provider.transport.requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn porkbun_present_and_cleanup_by_id() {
        let transport = MockTransport::new(vec![
            MockTransport::ok(json!({"status": "SUCCESS", "id": 424242})),
            MockTransport::ok(json!({"status": "SUCCESS"})),
        ]);
        let provider = PorkbunProvider::new(
            transport,
            guard(),
            SecretString::new("pk1_test".into()).unwrap(),
            SecretString::new("sk1_secret".into()).unwrap(),
        );
        let record = provider
            .present("_acme-challenge.example.com", "txt-value-2")
            .await
            .unwrap();
        assert_eq!(record.provider_id, "424242");
        provider.cleanup(&record).await.unwrap();

        let requests = provider.transport.requests.lock().unwrap();
        assert!(requests[0].url.ends_with("/dns/create/example.com"));
        let body = requests[0].json_body.as_ref().unwrap();
        assert_eq!(body["name"], "_acme-challenge");
        assert_eq!(body["type"], "TXT");
        assert_eq!(body["ttl"], 600);
        assert!(requests[1].url.ends_with("/dns/delete/example.com/424242"));
        assert!(!format!("{:?}", requests[0]).contains("sk1_secret"));
        assert!(!format!("{provider:?}").contains("sk1_secret"));
        assert!(!format!("{provider:?}").contains("pk1_test"));
    }

    #[tokio::test]
    async fn porkbun_wrong_secret_is_auth_error() {
        let transport = MockTransport::new(vec![HttpResponse {
            status: 401,
            json: json!({"status": "ERROR", "message": "Invalid API key"}),
        }]);
        let provider = PorkbunProvider::new(
            transport,
            guard(),
            SecretString::new("pk1_bad".into()).unwrap(),
            SecretString::new("sk1_bad".into()).unwrap(),
        );
        let err = provider
            .present("_acme-challenge.example.com", "v")
            .await
            .unwrap_err();
        assert!(matches!(err, AcmeError::ProviderAuth { .. }));
        assert!(!err.to_string().contains("sk1_bad"));
    }

    #[tokio::test]
    async fn challtestsrv_present_and_cleanup_loopback_only() {
        let transport = MockTransport::new(vec![
            MockTransport::ok(json!({})),
            MockTransport::ok(json!({})),
        ]);
        let provider =
            ChallTestSrvProvider::new(transport, guard(), "http://127.0.0.1:8055").unwrap();
        let record = provider
            .present("_acme-challenge.example.com", "txt-value")
            .await
            .unwrap();
        provider.cleanup(&record).await.unwrap();
        {
            let requests = provider.transport.requests.lock().unwrap();
            assert_eq!(requests[0].url, "http://127.0.0.1:8055/set-txt");
            assert_eq!(
                requests[0].json_body.as_ref().unwrap()["host"],
                "_acme-challenge.example.com."
            );
            assert_eq!(requests[1].url, "http://127.0.0.1:8055/clear-txt");
        }
        // Non-loopback or HTTPS management URLs are refused outright.
        for bad in [
            "http://dns.example.com:8055",
            "https://127.0.0.1:8055",
            "http://127.0.0.1.evil.com:8055",
        ] {
            assert!(
                ChallTestSrvProvider::new(MockTransport::new(vec![]), guard(), bad).is_err(),
                "must refuse {bad}"
            );
        }
        // The guard still applies: no other name can be written.
        let provider =
            ChallTestSrvProvider::new(MockTransport::new(vec![]), guard(), "http://localhost:8055")
                .unwrap();
        assert!(provider.present("www.example.com", "v").await.is_err());
    }

    #[test]
    fn loopback_http_url_check() {
        assert!(is_loopback_http_url("http://127.0.0.1:8055/set-txt"));
        assert!(is_loopback_http_url("http://localhost:8055"));
        assert!(is_loopback_http_url("http://[::1]:8055"));
        assert!(!is_loopback_http_url("http://127.0.0.1.evil.com"));
        assert!(!is_loopback_http_url("https://127.0.0.1:8055"));
        assert!(!is_loopback_http_url("http://example.com"));
    }
}
