//! Secret handling (B3): DNS tokens / Porkbun secrets are loaded only from an
//! environment variable or a `0600` file. They are never accepted on argv,
//! never logged, and `Debug`/`Display` always redact the value.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::error::{AcmeError, Result};

/// A secret string whose value is redacted in `Debug`/`Display` and scrubbed
/// (best effort) on drop. The value is only exposed inside this crate, at the
/// point an `Authorization` header is built.
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: String) -> Result<Self> {
        let value = value.trim().to_owned();
        if value.is_empty() {
            return Err(AcmeError::Secret("secret value is empty".into()));
        }
        if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(AcmeError::Secret(
                "secret value contains whitespace/control characters".into(),
            ));
        }
        Ok(Self(value))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for SecretString {
    // The crate denies unsafe_code; this is the single audited
    // exception (lab.13 lane B).
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // Best-effort scrub; not a substitute for process isolation.
        // SAFETY: the bytes are only overwritten with zeroes and
        // the String is dropped immediately after; no code reads
        // it as UTF-8 again, so the broken invariant is never
        // observed.
        let bytes = unsafe { self.0.as_bytes_mut() };
        for b in bytes.iter_mut() {
            *b = 0;
        }
    }
}

/// Where a secret comes from. Deliberately has no `Argv` variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretSource {
    Env(String),
    File(PathBuf),
}

impl SecretSource {
    pub fn load(&self) -> Result<SecretString> {
        match self {
            SecretSource::Env(name) => {
                let value = std::env::var(name).map_err(|_| {
                    AcmeError::Secret(format!("environment variable {name} is not set"))
                })?;
                SecretString::new(value)
            }
            SecretSource::File(path) => load_secret_file(path),
        }
    }

    /// Human-readable source description for doctor output (never the value).
    pub fn describe(&self) -> String {
        match self {
            SecretSource::Env(name) => format!("env:{name}"),
            SecretSource::File(path) => format!("file:{}", path.display()),
        }
    }
}

/// Load a secret from a file that must be a regular file with mode `0600` or
/// stricter (no group/other bits). Fails closed otherwise.
pub fn load_secret_file(path: &Path) -> Result<SecretString> {
    let meta = std::fs::metadata(path).map_err(|e| AcmeError::io(path, e))?;
    if !meta.is_file() {
        return Err(AcmeError::Secret(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(AcmeError::SecretFilePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    let contents = std::fs::read_to_string(path).map_err(|e| AcmeError::io(path, e))?;
    SecretString::new(contents)
}

/// Check (without reading the value into a log) that a secret source is
/// usable. Used by `doctor`. Returns a short status string.
pub fn check_secret_source(source: &SecretSource) -> Result<String> {
    match source {
        SecretSource::Env(name) => match std::env::var(name) {
            Ok(v) if !v.trim().is_empty() => Ok(format!("env {name} is set")),
            _ => Err(AcmeError::Secret(format!(
                "environment variable {name} is not set or empty"
            ))),
        },
        SecretSource::File(path) => {
            // load_secret_file enforces 0600; drop the value immediately.
            let _ = load_secret_file(path)?;
            Ok(format!("file {} present with mode 0600", path.display()))
        }
    }
}

/// Flag names that must never appear on argv (they would leak via `ps` and
/// shell history). The CLI rejects them before doing anything else.
pub const FORBIDDEN_ARGV_FLAGS: &[&str] = &[
    "--token",
    "--api-token",
    "--dns-token",
    "--api-key",
    "--secret",
    "--secret-key",
    "--password",
];

pub fn reject_secret_argv<I, S>(args: I) -> Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for arg in args {
        let arg = arg.as_ref();
        let name = arg.split('=').next().unwrap_or(arg);
        if FORBIDDEN_ARGV_FLAGS.contains(&name) {
            return Err(AcmeError::Secret(format!(
                "{name} must not be passed on the command line; use an environment variable or a 0600 file"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_and_display_redact() {
        let s = SecretString::new("super-secret-value".into()).unwrap();
        assert_eq!(format!("{s:?}"), "SecretString(<redacted>)");
        assert_eq!(format!("{s}"), "<redacted>");
        assert!(!format!("{s:?} {s}").contains("super-secret"));
    }

    #[test]
    fn empty_and_whitespace_secrets_rejected() {
        assert!(SecretString::new("   ".into()).is_err());
        assert!(SecretString::new("a b".into()).is_err());
        assert!(SecretString::new("ok-token_123".into()).is_ok());
    }

    #[test]
    fn argv_secret_flags_rejected() {
        assert!(reject_secret_argv(["--domain", "example.com"]).is_ok());
        assert!(reject_secret_argv(["--token", "x"]).is_err());
        assert!(reject_secret_argv(["--api-key=x"]).is_err());
        assert!(reject_secret_argv(["--dns-token-file", "/run/secrets/t"]).is_ok());
    }
}
