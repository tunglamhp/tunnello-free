//! Reload hook interface (zero-downtime).
//!
//! After a new certificate generation is atomically installed, the manager
//! calls the hook exactly once per successful install (retrying on later runs
//! if it fails — see the reload-pending marker in `store`). The broker side
//! (Track C) is expected to swap its in-memory `CertifiedKey` atomically
//! (e.g. `ArcSwap`) and keep serving existing connections with the old
//! certificate until the swap; a failed reload must leave the old
//! certificate serving, never drop the listener.
//!
//! Typical hook commands: `systemctl reload tunnello-broker`, or a small
//! wrapper that sends SIGHUP to the broker PID from a pidfile. The hook
//! receives `TUNNELLO_CERT_PATH` / `TUNNELLO_KEY_PATH` in its environment.
//! No secret is ever passed to the hook.

use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

use crate::error::{AcmeError, Result};
use crate::store::CertPaths;

pub trait ReloadHook: Send + Sync {
    fn reload(&self, paths: &CertPaths) -> impl Future<Output = Result<()>> + Send;
}

/// No-op hook for deployments where the broker watches the `current` symlink
/// itself, and for tests that do not care about reloads.
pub struct NoopHook;

impl ReloadHook for NoopHook {
    async fn reload(&self, _paths: &CertPaths) -> Result<()> {
        Ok(())
    }
}

/// Runs a fixed program with fixed arguments (no shell, so no injection via
/// paths or domain names). Non-zero exit / timeout is an error; the new
/// certificate stays installed and the reload-pending marker stays set.
#[derive(Clone, Debug)]
pub struct CommandHook {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub timeout: Duration,
}

impl CommandHook {
    pub fn new(program: PathBuf, args: Vec<String>) -> Self {
        Self {
            program,
            args,
            timeout: Duration::from_secs(30),
        }
    }
}

impl ReloadHook for CommandHook {
    async fn reload(&self, paths: &CertPaths) -> Result<()> {
        let mut command = tokio::process::Command::new(&self.program);
        command
            .args(&self.args)
            .env("TUNNELLO_CERT_PATH", &paths.cert)
            .env("TUNNELLO_KEY_PATH", &paths.key)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        let output = tokio::time::timeout(self.timeout, command.output())
            .await
            .map_err(|_| {
                AcmeError::Reload(format!(
                    "hook {} timed out after {:?}",
                    self.program.display(),
                    self.timeout
                ))
            })?
            .map_err(|e| {
                AcmeError::Reload(format!("cannot run hook {}: {e}", self.program.display()))
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stderr: String = stderr.chars().take(300).collect();
            return Err(AcmeError::Reload(format!(
                "hook {} exited with {}: {}",
                self.program.display(),
                output.status,
                stderr.trim()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn paths() -> CertPaths {
        CertPaths {
            cert: PathBuf::from("/tmp/current/fullchain.pem"),
            key: PathBuf::from("/tmp/current/privkey.pem"),
        }
    }

    #[tokio::test]
    async fn command_hook_success_and_failure() {
        let ok = CommandHook::new(PathBuf::from("/bin/true"), vec![]);
        assert!(ok.reload(&paths()).await.is_ok());
        let fail = CommandHook::new(PathBuf::from("/bin/false"), vec![]);
        assert!(matches!(
            fail.reload(&paths()).await,
            Err(AcmeError::Reload(_))
        ));
        let missing = CommandHook::new(PathBuf::from("/nonexistent/hook"), vec![]);
        assert!(missing.reload(&paths()).await.is_err());
    }
}
