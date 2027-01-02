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

/// Outbox write accounting (lab.29 lane E integrator).
/// Every outbox write attempt is `emitted`; it ends exactly
/// one of `written` (file landed) or `dropped` (refused:
/// oversize, caps unmet, scan failure, write failure), and
/// `rotation` counts older files deleted to make room.
/// Invariants at quiescence: `emitted = written + dropped`
/// and, from an empty directory with no external deletion,
/// `emitted = retained_on_disk + dropped + rotation`.
/// Aggregate only: no recipient/token is ever recorded.
#[derive(Default)]
pub struct OutboxCounters {
    emitted: std::sync::atomic::AtomicU64,
    written: std::sync::atomic::AtomicU64,
    dropped: std::sync::atomic::AtomicU64,
    rotation: std::sync::atomic::AtomicU64,
}

impl OutboxCounters {
    pub const fn new() -> Self {
        Self {
            emitted: std::sync::atomic::AtomicU64::new(0),
            written: std::sync::atomic::AtomicU64::new(0),
            dropped: std::sync::atomic::AtomicU64::new(0),
            rotation: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// (emitted, written, dropped, rotation)
    pub fn snapshot(&self) -> (u64, u64, u64, u64) {
        use std::sync::atomic::Ordering;
        (
            self.emitted.load(Ordering::Relaxed),
            self.written.load(Ordering::Relaxed),
            self.dropped.load(Ordering::Relaxed),
            self.rotation.load(Ordering::Relaxed),
        )
    }

    fn inc(counter: &std::sync::atomic::AtomicU64) {
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Process totals across transports, synced into `/metrics`
/// at scrape time (rotation/dropped series).
static OUTBOX_TOTALS: OutboxCounters = OutboxCounters::new();

pub fn outbox_totals() -> (u64, u64, u64, u64) {
    OUTBOX_TOTALS.snapshot()
}

/// One process-wide lock around scan-rotate-write (lab.29
/// lane E integrator): concurrent writers (the portal gate
/// allows 4) must not each scan the same state and then all
/// write past the caps. Mock staging only, so serialising
/// outbox writes process-wide is the named trade-off.
static OUTBOX_WRITE_LOCK: Mutex<()> = Mutex::new(());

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
    counters: OutboxCounters,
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
            counters: OutboxCounters::new(),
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
            counters: OutboxCounters::new(),
        }
    }

    pub fn outbox_dir(&self) -> Option<&std::path::Path> {
        self.outbox_dir.as_deref()
    }

    /// (emitted, written, dropped, rotation) for this
    /// transport's outbox writes; see [`OutboxCounters`].
    pub fn outbox_counters(&self) -> (u64, u64, u64, u64) {
        self.counters.snapshot()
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
            write_outbox_file(dir, &mail, &self.counters)?;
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

fn write_outbox_file(
    dir: &std::path::Path,
    mail: &OutboundMail,
    counters: &OutboxCounters,
) -> Result<(), BrokerError> {
    write_outbox_file_capped(
        dir,
        mail,
        MOCK_MAIL_OUTBOX_FILE_CAP,
        MOCK_MAIL_OUTBOX_BYTE_CAP,
        counters,
    )
}

fn write_outbox_file_capped(
    dir: &std::path::Path,
    mail: &OutboundMail,
    file_cap: usize,
    byte_cap: u64,
    counters: &OutboxCounters,
) -> Result<(), BrokerError> {
    OutboxCounters::inc(&counters.emitted);
    OutboxCounters::inc(&OUTBOX_TOTALS.emitted);
    let result = write_outbox_file_locked(dir, mail, file_cap, byte_cap, counters);
    match &result {
        Ok(()) => {
            OutboxCounters::inc(&counters.written);
            OutboxCounters::inc(&OUTBOX_TOTALS.written);
        }
        Err(_) => {
            OutboxCounters::inc(&counters.dropped);
            OutboxCounters::inc(&OUTBOX_TOTALS.dropped);
        }
    }
    result
}

fn write_outbox_file_locked(
    dir: &std::path::Path,
    mail: &OutboundMail,
    file_cap: usize,
    byte_cap: u64,
    counters: &OutboxCounters,
) -> Result<(), BrokerError> {
    // Scan-rotate-write is one critical section (lab.29 lane
    // E integrator): without it, concurrent writers could
    // each pass the cap check on the same scan and together
    // write past the file/byte caps.
    let _write_guard = OUTBOX_WRITE_LOCK.lock().unwrap();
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
    // symlinks are never followed or deleted here. A scan
    // failure is fail-closed (lab.29 lane E integrator): an
    // unreadable directory/entry/metadata refuses the write
    // and is counted dropped, never treated as empty.
    {
        let mut existing: Vec<(std::time::SystemTime, u64, std::path::PathBuf)> = Vec::new();
        let entries = std::fs::read_dir(dir)
            .map_err(|e| BrokerError::Config(format!("mock mail outbox scan: {e}")))?;
        for entry in entries {
            let entry =
                entry.map_err(|e| BrokerError::Config(format!("mock mail outbox scan: {e}")))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("eml") {
                continue;
            }
            let meta = entry
                .metadata()
                .map_err(|e| BrokerError::Config(format!("mock mail outbox scan: {e}")))?;
            if meta.is_file() {
                existing.push((
                    meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH),
                    meta.len(),
                    path,
                ));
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
                OutboxCounters::inc(&counters.rotation);
                OutboxCounters::inc(&OUTBOX_TOTALS.rotation);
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
    if let Err(e) = file.write_all(content.as_bytes()) {
        // Never leave a truncated .eml behind on write failure.
        drop(file);
        let _ = std::fs::remove_file(&path);
        return Err(BrokerError::Config(format!("mock mail outbox write: {e}")));
    }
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
        let counters = OutboxCounters::new();
        for _ in 0..30 {
            write_outbox_file_capped(&dir, &mail(), 10, 2_000, &counters).unwrap();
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
        assert!(write_outbox_file_capped(&dir, &mail(), 10, 50, &counters).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn disk_eml_count(dir: &std::path::Path) -> u64 {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("eml"))
            .count() as u64
    }

    /// E3 integrator: accounting reconciles exactly,
    /// emitted = retained + dropped + rotation.
    #[test]
    fn outbox_accounting_reconciles() {
        let dir = std::env::temp_dir().join(format!("lab29-mail-acct-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let counters = OutboxCounters::new();
        for _ in 0..30 {
            write_outbox_file_capped(&dir, &mail(), 10, 100_000, &counters).unwrap();
        }
        assert!(write_outbox_file_capped(&dir, &mail(), 10, 50, &counters).is_err());
        let (emitted, written, dropped, rotation) = counters.snapshot();
        let retained = disk_eml_count(&dir);
        assert_eq!((emitted, written, dropped, rotation), (31, 30, 1, 20));
        assert_eq!(emitted, retained + dropped + rotation);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// E3 integrator: exact byte-cap boundary (at cap
    /// writes, one byte under refuses and counts dropped).
    #[test]
    fn outbox_byte_cap_boundary() {
        let dir = std::env::temp_dir().join(format!("lab29-mail-bound-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let counters = OutboxCounters::new();
        write_outbox_file_capped(&dir, &mail(), 10, 100_000, &counters).unwrap();
        let size = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .next()
            .unwrap()
            .metadata()
            .unwrap()
            .len();
        let dir2 = std::env::temp_dir().join(format!("lab29-mail-bound2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir2);
        write_outbox_file_capped(&dir2, &mail(), 10, size, &counters).unwrap();
        assert!(write_outbox_file_capped(&dir2, &mail(), 10, size - 1, &counters).is_err());
        let (emitted, written, dropped, _) = counters.snapshot();
        assert_eq!((emitted, written, dropped), (3, 2, 1));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// E3 integrator: concurrent writers cannot race past
    /// the caps; accounting still reconciles exactly.
    #[test]
    fn outbox_concurrent_writers_hold_caps() {
        let dir = std::env::temp_dir().join(format!("lab29-mail-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let transport = std::sync::Arc::new(MockSmtpTransport::with_outbox_dir(dir.clone()));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let t = transport.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..25 {
                    t.send(mail()).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let (emitted, written, dropped, rotation) = transport.outbox_counters();
        let retained = disk_eml_count(&dir);
        assert_eq!((emitted, written, dropped), (200, 200, 0));
        assert!(
            retained <= MOCK_MAIL_OUTBOX_FILE_CAP as u64,
            "retained {retained}"
        );
        assert_eq!(emitted, retained + dropped + rotation);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
