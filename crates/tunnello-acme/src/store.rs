//! On-disk state, owned by the dedicated ACME user (separate from the broker).
//!
//! Layout under `state_dir` (mode 0700):
//! ```text
//! acme-account.json          ACME account credentials (0600) — ACME user only
//! generations/<id>/fullchain.pem   (0600)
//! generations/<id>/privkey.pem     (0600)
//! current -> generations/<id>      symlink, swapped atomically with rename(2)
//! reload-pending             marker present while a reload hook still owes
//! ```
//! A new certificate is written into a fresh generation directory, fsynced,
//! and only then is `current` atomically repointed. The broker therefore
//! never observes a half-written or mismatched cert/key pair, and the reload
//! hook runs after the swap (zero-downtime: the broker keeps serving with the
//! old in-memory certificate until it reloads).

use std::path::{Path, PathBuf};

use crate::error::{AcmeError, Result};

pub const CERT_FILE: &str = "fullchain.pem";
pub const KEY_FILE: &str = "privkey.pem";
pub const ACCOUNT_FILE: &str = "acme-account.json";
pub const RELOAD_PENDING_FILE: &str = "reload-pending";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertPaths {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Clone, Debug)]
pub struct CertStore {
    state_dir: PathBuf,
}

impl CertStore {
    pub fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn account_path(&self) -> PathBuf {
        self.state_dir.join(ACCOUNT_FILE)
    }

    pub fn reload_pending_path(&self) -> PathBuf {
        self.state_dir.join(RELOAD_PENDING_FILE)
    }

    /// Paths the broker should read. Stable across renewals (via `current`).
    pub fn current_paths(&self) -> CertPaths {
        let current = self.state_dir.join("current");
        CertPaths {
            cert: current.join(CERT_FILE),
            key: current.join(KEY_FILE),
        }
    }

    pub fn ensure_state_dir(&self) -> Result<()> {
        create_dir_0700(&self.state_dir)?;
        create_dir_0700(&self.state_dir.join("generations"))?;
        Ok(())
    }

    /// Read the currently installed pair, if any.
    pub fn load_current(&self) -> Result<Option<(String, String)>> {
        let paths = self.current_paths();
        if !paths.cert.exists() || !paths.key.exists() {
            return Ok(None);
        }
        // Same caps the broker applies to this pair (lab.15 /
        // lab.17 lane A): acme never accepts a pair the broker
        // would refuse, and neither file is loaded whole when
        // oversized. Errors carry no path or content.
        let cert = crate::capped_file::read_capped_string(
            &paths.cert,
            crate::capped_file::MAX_CERT_PEM_BYTES,
        )
        .map_err(|e| {
            AcmeError::Certificate(crate::capped_file::capped_error_message(
                "cert",
                crate::capped_file::MAX_CERT_PEM_BYTES,
                &e,
            ))
        })?;
        let key = crate::capped_file::read_capped_string(
            &paths.key,
            crate::capped_file::MAX_KEY_PEM_BYTES,
        )
        .map_err(|e| {
            AcmeError::Certificate(crate::capped_file::capped_error_message(
                "key",
                crate::capped_file::MAX_KEY_PEM_BYTES,
                &e,
            ))
        })?;
        Ok(Some((cert, key)))
    }

    /// Install a validated pair as a new generation and atomically repoint
    /// `current`. Sets the reload-pending marker before returning so a crash
    /// or hook failure is retried on the next run instead of being forgotten.
    pub fn install(&self, cert_chain_pem: &str, key_pem: &str) -> Result<CertPaths> {
        self.ensure_state_dir()?;
        let gen_id = generation_id();
        let gen_dir = self.state_dir.join("generations").join(&gen_id);
        create_dir_0700(&gen_dir)?;
        write_file_0600_atomic(&gen_dir.join(CERT_FILE), cert_chain_pem.as_bytes())?;
        write_file_0600_atomic(&gen_dir.join(KEY_FILE), key_pem.as_bytes())?;
        fsync_dir(&gen_dir)?;

        // Atomic symlink swap: build `current.tmp.<id>` then rename over `current`.
        let tmp_link = self.state_dir.join(format!("current.tmp.{gen_id}"));
        let _ = std::fs::remove_file(&tmp_link);
        symlink(&PathBuf::from("generations").join(&gen_id), &tmp_link)?;
        std::fs::rename(&tmp_link, self.state_dir.join("current"))
            .map_err(|e| AcmeError::io(self.state_dir.join("current"), e))?;
        fsync_dir(&self.state_dir)?;

        self.set_reload_pending()?;
        self.prune_generations(3);
        Ok(self.current_paths())
    }

    pub fn set_reload_pending(&self) -> Result<()> {
        self.ensure_state_dir()?;
        write_file_0600_atomic(&self.reload_pending_path(), b"pending\n")
    }

    pub fn clear_reload_pending(&self) -> Result<()> {
        match std::fs::remove_file(self.reload_pending_path()) {
            Ok(()) => fsync_dir(&self.state_dir),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(AcmeError::io(self.reload_pending_path(), e)),
        }
    }

    pub fn reload_pending(&self) -> bool {
        self.reload_pending_path().exists()
    }

    /// Persist ACME account credentials (contains the account private key).
    pub fn save_account_credentials(&self, json: &str) -> Result<()> {
        self.ensure_state_dir()?;
        write_file_0600_atomic(&self.account_path(), json.as_bytes())
    }

    pub fn load_account_credentials(&self) -> Result<Option<String>> {
        let path = self.account_path();
        if !path.exists() {
            return Ok(None);
        }
        // Fail closed if the credentials file became group/world readable.
        check_mode_0600(&path)?;
        let contents = crate::capped_file::read_capped_string(
            &path,
            crate::capped_file::MAX_ACCOUNT_CREDENTIALS_BYTES,
        )
        .map_err(|e| {
            AcmeError::Secret(crate::capped_file::capped_error_message(
                "account credentials",
                crate::capped_file::MAX_ACCOUNT_CREDENTIALS_BYTES,
                &e,
            ))
        })?;
        Ok(Some(contents))
    }

    /// Keep the newest `keep` generations (the current one is never pruned).
    fn prune_generations(&self, keep: usize) {
        let gens_dir = self.state_dir.join("generations");
        let current_target = std::fs::read_link(self.state_dir.join("current"))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
        let mut entries: Vec<(std::time::SystemTime, PathBuf, String)> = Vec::new();
        if let Ok(read) = std::fs::read_dir(&gens_dir) {
            for entry in read.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if Some(&name) == current_target.as_ref() {
                    continue;
                }
                let modified = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                entries.push((modified, entry.path(), name));
            }
        }
        entries.sort_by_key(|(t, _, _)| *t);
        let excess = entries.len().saturating_sub(keep.saturating_sub(1));
        for (_, path, _) in entries.into_iter().take(excess) {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

fn random_u64() -> u64 {
    use ring::rand::SecureRandom;
    let mut buf = [0u8; 8];
    // Temp/generation name suffix only; on RNG failure mix in time+pid
    // rather than panicking (create_new still guards collisions).
    if ring::rand::SystemRandom::new().fill(&mut buf).is_err() {
        let mix = (crate::cert::now_unix() as u64) ^ ((std::process::id() as u64) << 32);
        buf = mix.to_le_bytes();
    }
    u64::from_le_bytes(buf)
}

fn generation_id() -> String {
    format!("{}-{:016x}", crate::cert::now_unix(), random_u64())
}

pub fn create_dir_0700(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).map_err(|e| AcmeError::io(path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| AcmeError::io(path, e))?;
    }
    Ok(())
}

/// Write `contents` to `path` atomically (temp file in the same directory,
/// mode 0600 from creation, fsync, rename, fsync directory). The destination
/// is never observable with looser permissions or partial contents.
pub fn write_file_0600_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .ok_or_else(|| AcmeError::InvalidConfig(format!("{} has no parent dir", path.display())))?;
    std::fs::create_dir_all(dir).map_err(|e| AcmeError::io(dir, e))?;

    let tmp = dir.join(format!(
        ".tmp-{}-{:016x}",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".into()),
        random_u64()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).map_err(|e| AcmeError::io(&tmp, e))?;
    let write_result = (|| -> Result<()> {
        file.write_all(contents)
            .map_err(|e| AcmeError::io(&tmp, e))?;
        file.sync_all().map_err(|e| AcmeError::io(&tmp, e))?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path).map_err(|e| AcmeError::io(path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| AcmeError::io(path, e))?;
    }
    fsync_dir(dir)
}

pub fn fsync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let dir = std::fs::File::open(path).map_err(|e| AcmeError::io(path, e))?;
        dir.sync_all().map_err(|e| AcmeError::io(path, e))?;
    }
    Ok(())
}

/// Unix mode bits (permission part) of a path, following symlinks.
pub fn mode_of(path: &Path) -> Result<u32> {
    let meta = std::fs::metadata(path).map_err(|e| AcmeError::io(path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(meta.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Ok(0o600)
    }
}

pub fn check_mode_0600(path: &Path) -> Result<()> {
    let mode = mode_of(path)?;
    if mode & 0o077 != 0 {
        return Err(AcmeError::SecretFilePermissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

#[cfg(unix)]
fn symlink(target: &Path, link: &Path) -> Result<()> {
    std::os::unix::fs::symlink(target, link).map_err(|e| AcmeError::io(link, e))
}

#[cfg(not(unix))]
fn symlink(_target: &Path, link: &Path) -> Result<()> {
    Err(AcmeError::InvalidConfig(format!(
        "symlink generations require Unix; cannot create {}",
        link.display()
    )))
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::PathBuf;

    pub fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tunnello-acme-test-{tag}-{}-{:016x}",
            std::process::id(),
            super::random_u64()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::temp_dir;
    use super::*;

    #[test]
    fn install_is_atomic_pair_with_0600_and_pending_marker() {
        let dir = temp_dir("install");
        let store = CertStore::new(dir.clone());
        let paths = store.install("CERT-1", "KEY-1").unwrap();
        assert_eq!(std::fs::read_to_string(&paths.cert).unwrap(), "CERT-1");
        assert_eq!(std::fs::read_to_string(&paths.key).unwrap(), "KEY-1");
        assert_eq!(mode_of(&paths.cert).unwrap(), 0o600);
        assert_eq!(mode_of(&paths.key).unwrap(), 0o600);
        assert_eq!(mode_of(&dir).unwrap(), 0o700);
        assert!(store.reload_pending());

        // Second install swaps the pair as a unit; old generation retained.
        let paths2 = store.install("CERT-2", "KEY-2").unwrap();
        assert_eq!(paths2, paths);
        assert_eq!(std::fs::read_to_string(&paths.cert).unwrap(), "CERT-2");
        assert_eq!(std::fs::read_to_string(&paths.key).unwrap(), "KEY-2");
        let gens = std::fs::read_dir(dir.join("generations")).unwrap().count();
        assert_eq!(gens, 2);

        store.clear_reload_pending().unwrap();
        assert!(!store.reload_pending());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn account_credentials_roundtrip_and_permission_guard() {
        let dir = temp_dir("account");
        let store = CertStore::new(dir.clone());
        assert!(store.load_account_credentials().unwrap().is_none());
        store.save_account_credentials("{\"id\":\"x\"}").unwrap();
        assert_eq!(mode_of(&store.account_path()).unwrap(), 0o600);
        assert_eq!(
            store.load_account_credentials().unwrap().unwrap(),
            "{\"id\":\"x\"}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(store.account_path(), std::fs::Permissions::from_mode(0o644))
                .unwrap();
            assert!(store.load_account_credentials().is_err());
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn atomic_write_never_leaves_temp_files() {
        let dir = temp_dir("atomic");
        let target = dir.join("secret.txt");
        write_file_0600_atomic(&target, b"v1").unwrap();
        write_file_0600_atomic(&target, b"v2-longer").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "v2-longer");
        assert_eq!(mode_of(&target).unwrap(), 0o600);
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["secret.txt"]);
        std::fs::remove_dir_all(dir).ok();
    }
    /// Lab.17 lane A: installed cert/key and account
    /// credentials are size-capped while reading, cleanly.
    #[test]
    fn oversized_installed_pair_and_account_rejected_cleanly() {
        let marker = "OVERSIZE-OPERATOR-MARKER";
        let dir = temp_dir("caps");
        let store = CertStore::new(dir.clone());
        let paths = store.install("CERT-1", "KEY-1").unwrap();
        assert!(store.load_current().unwrap().is_some());

        std::fs::write(&paths.cert, marker.repeat(256 * 1024 / marker.len() + 1)).unwrap();
        let err = store.load_current().unwrap_err().to_string();
        assert!(
            err.contains("cert file exceeds size limit (262144 bytes)"),
            "{err}"
        );
        assert!(!err.contains(marker), "content leaked: {err}");
        assert!(!err.contains("fullchain"), "path leaked: {err}");

        std::fs::write(&paths.cert, "CERT-1").unwrap();
        std::fs::write(&paths.key, marker.repeat(64 * 1024 / marker.len() + 1)).unwrap();
        let err = store.load_current().unwrap_err().to_string();
        assert!(
            err.contains("key file exceeds size limit (65536 bytes)"),
            "{err}"
        );
        assert!(!err.contains(marker), "content leaked: {err}");
        assert!(!err.contains("privkey"), "path leaked: {err}");

        store
            .save_account_credentials(&marker.repeat(256 * 1024 / marker.len() + 1))
            .unwrap();
        let err = store.load_account_credentials().unwrap_err().to_string();
        assert!(
            err.contains("account credentials file exceeds size limit (262144 bytes)"),
            "{err}"
        );
        assert!(!err.contains(marker), "content leaked: {err}");

        std::fs::remove_dir_all(dir).ok();
    }
}
