//! Mock-only outbound mail for the customer portal (lab.6, staging).
//!
//! This module is deliberately incapable of sending real mail: there
//! is no SMTP client, no socket, no credential and no configuration
//! that could turn it into one. The only transport is
//! [`MockSmtpTransport`], which captures each message in a bounded
//! in-memory outbox and, when the operator points it at a local
//! directory (`--portal-mail-outbox`), also writes one mode-0600
//! `.eml` file per message there so a staging operator can read the
//! verification / password-reset link by hand. A real SMTP transport
//! is a commercial-tier decision (provider, credentials, SPF/DKIM,
//! bounce handling) and must arrive as its own reviewed change —
//! never as a flag flip here.
//!
//! Message bodies carry single-use portal tokens, so they are
//! secrets: `Debug` is redacted, nothing here logs a recipient,
//! subject or body, and the outbox directory is created mode 0700.

use std::path::PathBuf;
use std::sync::Mutex;

use crate::BrokerError;

/// Hard cap on captured messages kept in memory. The mock outbox is
/// a staging inspection aid, not a queue: past the cap the oldest
/// message is dropped so a long-running broker cannot grow without
/// bound (lab.4 resource-budget rule).
pub const MOCK_MAIL_CAPTURE_CAP: usize = 100;

/// Hard caps on the mock mail outbox directory (lab.29 lane
/// E): at most this many `.eml` files and this many total
/// bytes after every write. Oldest files are evicted first
/// (the outbox is a staging inspection aid, mirroring the
/// in-memory capture cap); a single message larger than the
/// byte cap is refused instead of written.
pub const MOCK_MAIL_OUTBOX_FILE_CAP: usize = 100;
pub const MOCK_MAIL_OUTBOX_BYTE_CAP: u64 = 16 * 1024 * 1024;

/// One outbound message. `body` contains a single-use token link;
/// treat the whole value as secret material.
#[derive(Clone)]
pub struct OutboundMail {
    pub to: String,
    pub subject: String,
    pub body: String,
}

impl std::fmt::Debug for OutboundMail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Recipient and body (token link) never appear in a Debug
        // dump that could land in a log.
        f.debug_struct("OutboundMail")
            .field("to", &"[redacted-email]")
            .field("subject", &self.subject)
            .field("body", &"[redacted]")
            .finish()
    }
}

/// The mock transport. Sending = capture (+ optional local file).
/// There is intentionally no other implementation in this build.
pub struct MockSmtpTransport {
    outbox_dir: Option<PathBuf>,
    captured: Mutex<Vec<OutboundMail>>,
}

impl std::fmt::Debug for MockSmtpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockSmtpTransport")
            .field("outbox_dir", &self.outbox_dir)
            .field(
                "captured",
                &self.captured.lock().map(|c| c.len()).unwrap_or(0),
            )
            .finish()
    }
}

impl MockSmtpTransport {
    /// In-memory capture only: nothing leaves the process.
    pub fn in_memory() -> Self {
        Self {
            outbox_dir: None,
            captured: Mutex::new(Vec::new()),
        }
    }

    /// Capture in memory and mirror each message to `dir` as a
    /// mode-0600 `.eml` file (directory created mode 0700 on Unix).
    /// The directory is local staging storage the operator reads by
    /// hand; it is never served over HTTP.
    pub fn with_outbox_dir(dir: PathBuf) -> Self {
        Self {
            outbox_dir: Some(dir),
            captured: Mutex::new(Vec::new()),
        }
    }

    pub fn outbox_dir(&self) -> Option<&std::path::Path> {
        self.outbox_dir.as_deref()
    }

    /// Snapshot of captured messages, oldest first. Test/staging
    /// inspection only — callers must not log the bodies.
    pub fn captured(&self) -> Vec<OutboundMail> {
        self.captured.lock().unwrap().clone()
    }

    /// "Send" one message through the mock. Refuses header
    /// injection shapes (CR/LF in recipient or subject) even though
    /// portal email validation already excludes them — the transport
    /// must stay safe for any future caller.
    pub fn send(&self, mail: OutboundMail) -> Result<(), BrokerError> {
        for (what, value) in [("recipient", &mail.to), ("subject", &mail.subject)] {
            if value.is_empty() || value.contains(['\r', '\n']) {
                return Err(BrokerError::Config(format!(
                    "mock mail {what} is empty or contains a newline; refusing"
                )));
            }
        }
        if let Some(dir) = &self.outbox_dir {
            write_outbox_file(dir, &mail)?;
        }
        let mut captured = self.captured.lock().unwrap();
        captured.push(mail);
        if captured.len() > MOCK_MAIL_CAPTURE_CAP {
            let excess = captured.len() - MOCK_MAIL_CAPTURE_CAP;
            captured.drain(..excess);
        }
        Ok(())
    }
}

fn write_outbox_file(dir: &std::path::Path, mail: &OutboundMail) -> Result<(), BrokerError> {
    write_outbox_file_capped(
        dir,
        mail,
        MOCK_MAIL_OUTBOX_FILE_CAP,
        MOCK_MAIL_OUTBOX_BYTE_CAP,
    )
}

fn write_outbox_file_capped(
    dir: &std::path::Path,
    mail: &OutboundMail,
    file_cap: usize,
    byte_cap: u64,
) -> Result<(), BrokerError> {
    std::fs::create_dir_all(dir)
        .map_err(|e| BrokerError::Config(format!("mock mail outbox: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    // Random suffix: two messages in the same second never collide,
    // and the filename itself reveals neither recipient nor token.
    let name = format!(
        "{}-{}.eml",
        crate::now_unix_secs(),
        crate::dashboard::random_hex(8)
    );
    let path = dir.join(name);
    let content = format!(
        "X-Tunnello-Mock: true (staging only, never sent)\r\n\
         To: {}\r\nSubject: {}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
        mail.to, mail.subject, mail.body
    );
    if content.len() as u64 > byte_cap {
        return Err(BrokerError::Config(
            "mock mail outbox: single message exceeds byte cap; refusing".to_string(),
        ));
    }
    // Evict oldest .eml files until the new file fits both
    // caps (lab.29 lane E). Only regular .eml files count;
    // symlinks are never followed or deleted here.
    {
        let mut existing: Vec<(std::time::SystemTime, u64, std::path::PathBuf)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("eml") {
                    continue;
                }
                if let Ok(meta) = entry.metadata() {
                    if meta.is_file() {
                        existing.push((
                            meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH),
                            meta.len(),
                            path,
                        ));
                    }
                }
            }
        }
        existing.sort();
        let mut total_bytes: u64 = existing.iter().map(|(_, len, _)| *len).sum();
        let mut count = existing.len();
        for (_, len, path) in existing {
            if count < file_cap && total_bytes + content.len() as u64 <= byte_cap {
                break;
            }
            if std::fs::remove_file(&path).is_ok() {
                count -= 1;
                total_bytes = total_bytes.saturating_sub(len);
            }
        }
        if count >= file_cap || total_bytes + content.len() as u64 > byte_cap {
            return Err(BrokerError::Config(
                "mock mail outbox: caps reached and eviction failed; refusing".to_string(),
            ));
        }
    }
    // Create with mode 0600 from the first byte (lab.6 pentest:
    // write-then-chmod left a window where the token-bearing file
    // was world-readable under a default umask), and never follow
    // a pre-planted symlink at the target name.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .map_err(|e| BrokerError::Config(format!("mock mail outbox write: {e}")))?;
    use std::io::Write as _;
    file.write_all(content.as_bytes())
        .map_err(|e| BrokerError::Config(format!("mock mail outbox write: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mail(to: &str) -> OutboundMail {
        OutboundMail {
            to: to.to_string(),
            subject: "Xác minh email Tunnello".to_string(),
            body: "link /portal/verify?token=secret-token-value".to_string(),
        }
    }

    #[test]
    fn mock_captures_in_memory_and_debug_is_redacted() {
        let transport = MockSmtpTransport::in_memory();
        transport.send(mail("khach@example.test")).unwrap();
        let captured = transport.captured();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].to, "khach@example.test");
        let debug = format!("{:?}", captured[0]);
        assert!(!debug.contains("khach@example.test"), "{debug}");
        assert!(!debug.contains("secret-token-value"), "{debug}");
    }

    #[test]
    fn mock_refuses_header_injection() {
        let transport = MockSmtpTransport::in_memory();
        assert!(transport
            .send(mail("khach@example.test\r\nBcc: victim@example.test"))
            .is_err());
        let mut bad_subject = mail("khach@example.test");
        bad_subject.subject = "hi\nBcc: victim@example.test".to_string();
        assert!(transport.send(bad_subject).is_err());
        assert!(transport.captured().is_empty());
    }

    #[test]
    fn mock_capture_is_bounded() {
        let transport = MockSmtpTransport::in_memory();
        for _ in 0..(MOCK_MAIL_CAPTURE_CAP + 5) {
            transport.send(mail("khach@example.test")).unwrap();
        }
        assert_eq!(transport.captured().len(), MOCK_MAIL_CAPTURE_CAP);
    }

    #[test]
    fn mock_outbox_writes_one_private_file_per_message() {
        let dir = std::env::temp_dir().join(format!(
            "tunnello-mock-mail-test-{}",
            crate::dashboard::random_hex(6)
        ));
        let transport = MockSmtpTransport::with_outbox_dir(dir.clone());
        transport.send(mail("khach@example.test")).unwrap();
        let files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1);
        let content = std::fs::read_to_string(&files[0]).unwrap();
        assert!(content.contains("X-Tunnello-Mock: true"), "{content}");
        assert!(content.contains("To: khach@example.test"), "{content}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&files[0]).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(dir_mode & 0o777, 0o700);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod outbox_cap_tests {
    use super::*;

    fn mail() -> OutboundMail {
        OutboundMail {
            to: "a@example.com".to_string(),
            subject: "s".to_string(),
            body: "b".repeat(200),
        }
    }

    /// E3: file + byte caps hold after every write, oldest evicted.
    #[test]
    fn outbox_file_and_byte_caps_hold() {
        let dir = std::env::temp_dir().join(format!("lab29-mail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for _ in 0..30 {
            write_outbox_file_capped(&dir, &mail(), 10, 2_000).unwrap();
            let mut count = 0usize;
            let mut bytes = 0u64;
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let meta = entry.metadata().unwrap();
                count += 1;
                bytes += meta.len();
            }
            assert!(count <= 10, "count {count}");
            assert!(bytes <= 2_000, "bytes {bytes}");
        }
        // Single message over byte cap is refused.
        assert!(write_outbox_file_capped(&dir, &mail(), 10, 50).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
