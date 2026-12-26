//! Error types. Invariant: no error message ever contains a secret value
//! (DNS token, Porkbun secret, ACME account key, certificate private key).
//! Provider errors carry only the HTTP status / provider error code.

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum AcmeError {
    #[error("invalid domain {0:?}: {1}")]
    InvalidDomain(String, &'static str),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("secret source error: {0}")]
    Secret(String),

    #[error(
        "secret file {path} has mode {mode:04o}; refusing to read it (must be 0600 or stricter)"
    )]
    SecretFilePermissions { path: PathBuf, mode: u32 },

    #[error("DNS guard refused record {name:?}: this provider may only write TXT at {allowed:?}")]
    DnsGuard { name: String, allowed: String },

    #[error(
        "{provider} DNS API authentication failed (HTTP {status}); check the narrow token scope"
    )]
    ProviderAuth { provider: &'static str, status: u16 },

    #[error("{provider} DNS API error (HTTP {status}, code {code})")]
    Provider {
        provider: &'static str,
        status: u16,
        code: String,
    },

    #[error("{provider} DNS API transport error: {message}")]
    ProviderTransport {
        provider: &'static str,
        message: String,
    },

    #[error("ACME error: {0}")]
    Acme(String),

    #[error("certificate error: {0}")]
    Certificate(String),

    #[error(
        "certificate is expired (not_after={not_after}); refusing to report healthy or reload"
    )]
    CertificateExpired { not_after: i64 },

    #[error("reload hook failed: {0}")]
    Reload(String),

    #[error("i/o error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("i/o error: {0}")]
    IoPlain(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, AcmeError>;

impl AcmeError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        AcmeError::Io {
            path: path.into(),
            source,
        }
    }
}
