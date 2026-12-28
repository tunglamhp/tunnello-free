//! Size-capped reads for operator/state files (lab.17 lane A).
//!
//! Every file this crate reads — DNS secret file, ACME account
//! credentials, the installed cert/key pair and the lab
//! directory CA file — goes through here. The cap is enforced
//! *while* reading, in fixed 8 KiB chunks, and the reader never
//! requests more than `cap + 1` bytes, so an oversized file is
//! rejected fail-closed without ever being loaded whole into
//! memory, even if it grows mid-read. Errors are fixed
//! categories carrying only the file kind, the cap and the I/O
//! error kind: never the path, never any file content (the
//! crate-wide error invariant in `error.rs`).

use std::path::Path;

/// DNS provider secret file. Real tokens are well under 1 KiB;
/// 64 KiB matches the broker secret-file cap.
pub(crate) const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// ACME account credentials JSON (contains the account private
/// key): a few KiB in practice. 256 KiB is generous headroom.
pub(crate) const MAX_ACCOUNT_CREDENTIALS_BYTES: u64 = 256 * 1024;

/// Installed cert-chain PEM. Same cap the broker applies to the
/// same file in its cert slots (lab.15), so acme never accepts
/// a pair the broker would refuse to load.
pub(crate) const MAX_CERT_PEM_BYTES: u64 = 256 * 1024;

/// Installed private-key PEM. Same cap as the broker (lab.15).
pub(crate) const MAX_KEY_PEM_BYTES: u64 = 64 * 1024;

/// Lab directory CA PEM bundle. A full public root bundle
/// measures ~181 KiB on the build host (2026-12-28); 1 MiB is
/// ~5x that.
pub(crate) const MAX_CA_PEM_BYTES: u64 = 1024 * 1024;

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

/// Chunked bounded read from any reader. Never requests past
/// `cap + 1` bytes total, in fixed 8 KiB chunks.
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
/// kind (e.g. `secret`, `account credentials`). Never contains
/// the path or any file content.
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

    /// Lab.17 lane A: exactly-at-cap reads, cap+1 and far-over
    /// are `TooLarge`, missing is kind-only, invalid UTF-8 is its
    /// own category, and no message carries path or content.
    #[test]
    fn capped_read_boundary_missing_and_clean_errors() {
        let marker = "CAPPED-SECRET-MARKER";
        let dir = std::env::temp_dir().join(format!(
            "tunnello-acme-capped-{marker}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("operator-file");
        let cap = 4096u64;

        std::fs::write(&path, vec![b'a'; cap as usize]).unwrap();
        assert_eq!(read_capped(&path, cap).unwrap().len() as u64, cap);

        for size in [cap as usize + 1, cap as usize * 64] {
            std::fs::write(&path, marker.repeat(size / marker.len() + 1)).unwrap();
            let err = read_capped(&path, cap).unwrap_err();
            assert!(matches!(err, CappedReadError::TooLarge));
            let msg = capped_error_message("secret", cap, &err);
            assert_eq!(msg, "secret file exceeds size limit (4096 bytes)");
            assert!(!msg.contains(marker), "content leaked: {msg}");
            assert!(!msg.contains("operator-file"), "path leaked: {msg}");
        }

        let err = read_capped(&dir.join("absent"), cap).unwrap_err();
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

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The reader form stops at cap+1 even on an unbounded source.
    #[test]
    fn capped_reader_is_bounded() {
        let err = read_capped_reader(std::io::repeat(b'x'), 1024).unwrap_err();
        assert!(matches!(err, CappedReadError::TooLarge));
        assert_eq!(read_capped_reader(&b"short"[..], 1024).unwrap(), b"short");
    }
}
