//! Size-capped reads for operator-supplied files (lab.17 lane A).
//!
//! Every file the broker reads from an operator path outside the
//! certificate slots (which lab.15 capped in `cert_watch`) goes
//! through here: token store, slug-freeze file, blocked/allowed
//! slug lists, secret/key/password-hash files and the OIDC CA
//! bundle. The cap is enforced *while* reading, in fixed 8 KiB
//! chunks, and the reader never requests more than `cap + 1`
//! bytes, so an oversized file is rejected fail-closed without
//! ever being loaded whole into memory — even if it grows
//! mid-read. Errors are fixed categories carrying only the file
//! kind, the cap and the I/O error kind: never the path, never
//! any file content, so they are safe for logs and the dashboard.

use std::path::Path;

/// Token-store JSON. One pretty-printed record (id, SHA-256 hash,
/// slug, scopes, limits, expiry, tenant) is a few hundred bytes,
/// so 16 MiB holds tens of thousands of tokens — far beyond a
/// self-hosted broker — while bounding the 500 ms reload poll.
pub const MAX_TOKEN_STORE_BYTES: u64 = 16 * 1024 * 1024;

/// Slug-freeze JSON. One entry (slug, token hash, expiry) is
/// ~150 B pretty-printed; 4 MiB holds ~25k frozen slugs.
pub const MAX_SLUG_FREEZE_BYTES: u64 = 4 * 1024 * 1024;

/// Blocked/allowed slug list, one slug per line. 4 MiB holds
/// ~200k slugs at ~20 B per line.
pub const MAX_SLUG_LIST_BYTES: u64 = 4 * 1024 * 1024;

/// Secret/key/password-hash files: admin password hash (Argon2
/// PHC ~100 B), OIDC client secret, TOTP secret JSON + key file
/// and portal MFA key file (base64 of 32 B = 44 B). Legitimate
/// contents are well under 1 KiB; 64 KiB is >64x headroom and
/// matches the lab.15 private-key PEM cap.
pub const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// OIDC CA PEM bundle. A full public root bundle measures
/// ~181 KiB on the build host (`ca-certificates.crt`,
/// 2026-12-28), so the 256 KiB cert-chain cap would be too
/// tight for an operator pointing at a system bundle; 1 MiB is
/// ~5x that bundle.
pub const MAX_CA_PEM_BYTES: u64 = 1024 * 1024;

/// `/etc/resolv.conf` (system config, not operator-supplied, but
/// read on the same terms): a handful of `nameserver` lines.
pub const MAX_RESOLV_CONF_BYTES: u64 = 64 * 1024;

/// Why a capped read failed. Carries no path or file content.
#[derive(Debug)]
pub(crate) enum CappedReadError {
    Io(std::io::ErrorKind),
    TooLarge,
    InvalidUtf8,
}

/// Read at most `cap + 1` bytes of `path`; anything larger is
/// `TooLarge` without reading (or allocating) the rest.
pub(crate) fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, CappedReadError> {
    let file = std::fs::File::open(path).map_err(|e| CappedReadError::Io(e.kind()))?;
    read_capped_reader(file, cap)
}

/// Chunked bounded read from any reader (files; also the shape a
/// stdin secret read must take). Never requests past `cap + 1`
/// bytes total, in fixed 8 KiB chunks.
pub(crate) fn read_capped_reader<R: std::io::Read>(
    mut reader: R,
    cap: u64,
) -> Result<Vec<u8>, CappedReadError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        // One byte past the cap is enough to prove oversize.
        let want = ((cap + 1) - buf.len() as u64).min(chunk.len() as u64) as usize;
        if want == 0 {
            return Err(CappedReadError::TooLarge);
        }
        let n = reader
            .read(&mut chunk[..want])
            .map_err(|e| CappedReadError::Io(e.kind()))?;
        if n == 0 {
            return Ok(buf);
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() as u64 > cap {
            return Err(CappedReadError::TooLarge);
        }
    }
}

/// Capped read that must also be valid UTF-8 (the old
/// `read_to_string` sites). Invalid UTF-8 is its own fixed
/// category, with no content echoed.
pub(crate) fn read_capped_string(path: &Path, cap: u64) -> Result<String, CappedReadError> {
    let bytes = read_capped(path, cap)?;
    String::from_utf8(bytes).map_err(|_| CappedReadError::InvalidUtf8)
}

/// Fixed-category message for a capped-read failure of one file
/// kind (e.g. `token store`, `TOTP key`). Never contains the
/// path or any file content.
pub(crate) fn capped_error_message(kind: &str, cap: u64, err: &CappedReadError) -> String {
    match err {
        CappedReadError::Io(kind_err) => format!("cannot read {kind} file ({kind_err:?})"),
        CappedReadError::TooLarge => format!("{kind} file exceeds size limit ({cap} bytes)"),
        CappedReadError::InvalidUtf8 => format!("{kind} file is not valid UTF-8"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tunnello-broker-capped-{tag}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("operator-file")
    }

    /// Lab.17 lane A: exactly-at-cap reads, cap+1 and far-over
    /// are `TooLarge`, missing is kind-only, invalid UTF-8 is its
    /// own category, and no message carries path or content.
    #[test]
    fn capped_read_boundary_missing_and_clean_errors() {
        let marker = "CAPPED-SECRET-MARKER";
        let path = temp_path(marker);
        let cap = 4096u64;

        std::fs::write(&path, vec![b'a'; cap as usize]).unwrap();
        assert_eq!(read_capped(&path, cap).unwrap().len() as u64, cap);
        assert_eq!(read_capped_string(&path, cap).unwrap().len() as u64, cap);

        for size in [cap as usize + 1, cap as usize * 64] {
            std::fs::write(&path, marker.repeat(size / marker.len() + 1)).unwrap();
            let err = read_capped(&path, cap).unwrap_err();
            assert!(matches!(err, CappedReadError::TooLarge));
            let msg = capped_error_message("secret", cap, &err);
            assert_eq!(msg, "secret file exceeds size limit (4096 bytes)");
            assert!(!msg.contains(marker), "content leaked: {msg}");
            assert!(!msg.contains("operator-file"), "path leaked: {msg}");
        }

        let missing = path.with_file_name("absent");
        let err = read_capped(&missing, cap).unwrap_err();
        assert!(matches!(
            err,
            CappedReadError::Io(std::io::ErrorKind::NotFound)
        ));
        assert_eq!(
            capped_error_message("secret", cap, &err),
            "cannot read secret file (NotFound)"
        );

        std::fs::write(&path, [0xff, 0xfe, 0xfd]).unwrap();
        let err = read_capped_string(&path, cap).unwrap_err();
        assert!(matches!(err, CappedReadError::InvalidUtf8));
        assert_eq!(
            capped_error_message("secret", cap, &err),
            "secret file is not valid UTF-8"
        );

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// The reader form stops at cap+1 even when the source would
    /// happily produce unbounded bytes (stdin-shaped input).
    #[test]
    fn capped_reader_is_bounded() {
        let err = read_capped_reader(std::io::repeat(b'x'), 1024).unwrap_err();
        assert!(matches!(err, CappedReadError::TooLarge));
        let ok = read_capped_reader(&b"short"[..], 1024).unwrap();
        assert_eq!(ok, b"short");
    }
}
