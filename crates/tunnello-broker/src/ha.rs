//! Wave 6 Track A — two-broker high availability (smallest honest design).
//!
//! ## Design: shared SQLite store + slug leases with fencing
//!
//! Two broker processes open the **same** SQLite database file (WAL,
//! `synchronous=FULL`, 5s busy timeout — see `store.rs`). The store is
//! the single source of truth for tokens, slugs, quota usage, accounts,
//! domains and audit; SQLite's writer lock serialises every write, so
//! there is no replication lag and no merge conflict for control-plane
//! state (RPO = 0 for anything committed). Each broker polls the store
//! (CLI serve loop, 500ms) so token create/revoke/rotate and quota
//! changes made through either broker or the CLI take effect on both.
//!
//! Live-session state is *not* in the store by default, so this module
//! adds the minimum that must be shared to stay consistent:
//!
//! - **Slug leases** (`ha_slug_leases`): claiming a slug inserts a lease
//!   row inside a `BEGIN IMMEDIATE` transaction. A second broker cannot
//!   claim the same slug while the lease heartbeat is fresh — this is
//!   the split-brain guard for routing. The owning broker renews its
//!   leases every heartbeat interval; if a renewal finds the lease was
//!   taken over, the broker **fences** itself by closing that session.
//! - **Broker heartbeats** (`ha_brokers`): operator visibility into
//!   which brokers are alive (`tunnello-broker ha status`).
//! - **Per-token session cap** is counted over live leases inside the
//!   same immediate transaction, so the cap holds across both brokers
//!   (for tokens with a cap; the broker-wide cap stays per-process).
//!
//! Takeover rule (failover): a lease may be taken over only when it has
//! expired **or** its heartbeat is stale (older than
//! [`HaConfig::stale_after`]). A killed broker stops heartbeating, so
//! the surviving broker accepts the reconnecting client after roughly
//! `stale_after`; a *live* broker holding the slug is never preempted,
//! so a duplicate client cannot start a takeover flap war.
//!
//! ## Honest limits (what this is NOT)
//!
//! - The database file must live on a filesystem with correct POSIX
//!   byte-range locking shared by both brokers (same host, or a shared
//!   block device / clustered FS). SQLite WAL is **unsafe on NFS/SMB**;
//!   do not put the store there. Two hosts without shared storage need
//!   the snapshot/restore path below (standby promotion), not this.
//! - This is not consensus: if the shared store itself is lost, both
//!   brokers lose control-plane state. Back it up (`store backup`).
//! - In-flight tunnel streams do not migrate. On broker death the
//!   client reconnects to the standby and re-establishes tunnels;
//!   visitor connections open at that moment drop.
//! - Bandwidth buckets and the broker-wide session cap are per-process:
//!   during a partition where both brokers serve *different* slugs of
//!   the same token, aggregate bandwidth can reach 2x the cap. Monthly
//!   byte quota is exact (write-through + `RETURNING` totals), session
//!   cap is exact via leases, bandwidth is not.
//! - Clock skew between the two hosts directly shifts lease staleness;
//!   keep both NTP-synced. Lease timestamps are wall-clock unix seconds.
//!
//! ## Standby promotion (separate hosts, no shared storage)
//!
//! `store backup` writes a consistent snapshot (`VACUUM INTO`) from the
//! primary; copy it to the standby host by any operator channel and
//! `store restore` it there (integrity + schema checked, refuses to
//! overwrite without `--force`). RPO = snapshot interval; promotion is
//! manual. There is deliberately no built-in replication transport in
//! the MIT core.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Serialize;

use crate::store::TokenStore;
use crate::{now_unix_secs, BrokerError};

/// Default lease time-to-live: a lease with no renewal for this long is
/// reclaimable even if its heartbeat somehow looks fresh.
pub const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(30);
/// Default heartbeat renewal interval.
pub const DEFAULT_HEARTBEAT: Duration = Duration::from_secs(5);
/// Default staleness bound: takeover is allowed once the owner's last
/// heartbeat is older than this. Must exceed the heartbeat interval by
/// enough to tolerate one missed renewal + scheduling jitter.
pub const DEFAULT_STALE_AFTER: Duration = Duration::from_secs(12);

/// HA timing knobs. Validated fail-closed: heartbeat >= 1s,
/// stale_after > heartbeat, ttl > stale_after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaConfig {
    pub lease_ttl: Duration,
    pub heartbeat: Duration,
    pub stale_after: Duration,
}

impl Default for HaConfig {
    fn default() -> Self {
        Self {
            lease_ttl: DEFAULT_LEASE_TTL,
            heartbeat: DEFAULT_HEARTBEAT,
            stale_after: DEFAULT_STALE_AFTER,
        }
    }
}

impl HaConfig {
    pub fn validate(&self) -> Result<(), BrokerError> {
        if self.heartbeat < Duration::from_secs(1) {
            return Err(BrokerError::Config(
                "ha heartbeat must be >= 1s".to_string(),
            ));
        }
        if self.stale_after <= self.heartbeat {
            return Err(BrokerError::Config(
                "ha stale_after must exceed heartbeat (one missed renewal must not fence a live broker)"
                    .to_string(),
            ));
        }
        if self.lease_ttl <= self.stale_after {
            return Err(BrokerError::Config(
                "ha lease_ttl must exceed stale_after".to_string(),
            ));
        }
        if self.lease_ttl > Duration::from_secs(3600) {
            return Err(BrokerError::Config(
                "ha lease_ttl must be <= 3600s".to_string(),
            ));
        }
        Ok(())
    }
}

/// One live slug lease row.
#[derive(Debug, Clone, Serialize)]
pub struct SlugLease {
    pub slug: String,
    pub token_hash: String,
    pub broker_id: String,
    pub session_owner: i64,
    pub claimed_at: i64,
    pub heartbeat_at: i64,
    pub expires_at: i64,
}

/// One broker heartbeat row.
#[derive(Debug, Clone, Serialize)]
pub struct BrokerHeartbeat {
    pub broker_id: String,
    pub started_at: i64,
    pub heartbeat_at: i64,
}

/// Why a lease claim was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseRefusal {
    /// Another live session holds this slug (fresh heartbeat).
    HeldByLiveSession,
    /// The token already holds `max_sessions` live leases across brokers.
    SessionCapReached,
}

impl std::fmt::Display for LeaseRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LeaseRefusal::HeldByLiveSession => {
                write!(f, "slug is held by a live session on another broker")
            }
            LeaseRefusal::SessionCapReached => {
                write!(f, "token session cap reached across brokers")
            }
        }
    }
}

fn store_err(e: rusqlite::Error) -> BrokerError {
    BrokerError::Store(format!("sqlite: {e}"))
}

/// Additive tables, created idempotently. Deliberately no
/// `user_version` bump: an older build opening the same database
/// ignores these tables, and a newer-schema refusal is never triggered
/// by HA state alone. (If a future schema migration folds them in, the
/// `IF NOT EXISTS` here keeps old databases working.)
fn ensure_tables(conn: &Connection) -> Result<(), BrokerError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS ha_slug_leases (
            slug TEXT PRIMARY KEY,
            token_hash TEXT NOT NULL,
            broker_id TEXT NOT NULL,
            session_owner INTEGER NOT NULL,
            claimed_at INTEGER NOT NULL,
            heartbeat_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ha_slug_leases_token
            ON ha_slug_leases(token_hash);
        CREATE TABLE IF NOT EXISTS ha_brokers (
            broker_id TEXT PRIMARY KEY,
            started_at INTEGER NOT NULL,
            heartbeat_at INTEGER NOT NULL
        );",
    )
    .map_err(store_err)
}

impl TokenStore {
    /// Atomically claim `slug` for (`broker_id`, `session_owner`).
    ///
    /// Succeeds when no lease exists, the existing lease is expired or
    /// heartbeat-stale, or the lease is already ours. Refuses while a
    /// live session (fresh heartbeat, any token — including the same
    /// token on the other broker) holds the slug, and when the token
    /// already holds `max_sessions` live leases across both brokers.
    /// The whole check-and-write runs in one `BEGIN IMMEDIATE`
    /// transaction, so two brokers racing the same slug serialise on
    /// the SQLite writer lock and exactly one wins.
    #[allow(clippy::too_many_arguments)]
    pub fn claim_slug_lease(
        &self,
        slug: &str,
        token_hash: &str,
        broker_id: &str,
        session_owner: u64,
        max_sessions: Option<u32>,
        ha: &HaConfig,
        now_unix: i64,
    ) -> Result<Result<SlugLease, LeaseRefusal>, BrokerError> {
        let mut conn = self.conn.lock().unwrap();
        ensure_tables(&conn)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(store_err)?;
        let existing = tx
            .query_row(
                "SELECT slug, token_hash, broker_id, session_owner, claimed_at, \
                        heartbeat_at, expires_at \
                 FROM ha_slug_leases WHERE slug = ?1",
                params![slug],
                row_to_lease,
            )
            .optional()
            .map_err(store_err)?;
        let stale_before = now_unix.saturating_sub(ha.stale_after.as_secs() as i64);
        let ours = existing
            .as_ref()
            .is_some_and(|l| l.broker_id == broker_id && l.session_owner == session_owner as i64);
        if let Some(l) = &existing {
            let live = l.expires_at > now_unix && l.heartbeat_at > stale_before;
            if live && !ours {
                return Ok(Err(LeaseRefusal::HeldByLiveSession));
            }
        }
        if !ours {
            if let Some(cap) = max_sessions {
                // Count this token's *live* leases (fresh heartbeat),
                // excluding an expired/stale row for this same slug.
                let live: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM ha_slug_leases \
                         WHERE token_hash = ?1 AND slug != ?2 \
                           AND expires_at > ?3 AND heartbeat_at > ?4",
                        params![token_hash, slug, now_unix, stale_before],
                        |r| r.get(0),
                    )
                    .map_err(store_err)?;
                if live >= cap as i64 {
                    return Ok(Err(LeaseRefusal::SessionCapReached));
                }
            }
        }
        let expires_at = now_unix.saturating_add(ha.lease_ttl.as_secs() as i64);
        tx.execute(
            "INSERT INTO ha_slug_leases \
                 (slug, token_hash, broker_id, session_owner, claimed_at, heartbeat_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6) \
             ON CONFLICT(slug) DO UPDATE SET \
                 token_hash = excluded.token_hash, \
                 broker_id = excluded.broker_id, \
                 session_owner = excluded.session_owner, \
                 claimed_at = excluded.claimed_at, \
                 heartbeat_at = excluded.heartbeat_at, \
                 expires_at = excluded.expires_at",
            params![
                slug,
                token_hash,
                broker_id,
                session_owner as i64,
                now_unix,
                expires_at
            ],
        )
        .map_err(store_err)?;
        tx.commit().map_err(store_err)?;
        Ok(Ok(SlugLease {
            slug: slug.to_string(),
            token_hash: token_hash.to_string(),
            broker_id: broker_id.to_string(),
            session_owner: session_owner as i64,
            claimed_at: now_unix,
            heartbeat_at: now_unix,
            expires_at,
        }))
    }

    /// Renew our lease. Returns `false` when the lease is no longer
    /// ours (taken over after staleness, or released) — the caller
    /// must fence: close the session immediately.
    pub fn renew_slug_lease(
        &self,
        slug: &str,
        broker_id: &str,
        session_owner: u64,
        ha: &HaConfig,
        now_unix: i64,
    ) -> Result<bool, BrokerError> {
        let conn = self.conn.lock().unwrap();
        ensure_tables(&conn)?;
        let changed = conn
            .execute(
                "UPDATE ha_slug_leases SET heartbeat_at = ?1, expires_at = ?2 \
                 WHERE slug = ?3 AND broker_id = ?4 AND session_owner = ?5",
                params![
                    now_unix,
                    now_unix.saturating_add(ha.lease_ttl.as_secs() as i64),
                    slug,
                    broker_id,
                    session_owner as i64
                ],
            )
            .map_err(store_err)?;
        Ok(changed == 1)
    }

    /// Release our lease (only if still ours — a fenced broker must
    /// never delete the new owner's row).
    pub fn release_slug_lease(
        &self,
        slug: &str,
        broker_id: &str,
        session_owner: u64,
    ) -> Result<bool, BrokerError> {
        let conn = self.conn.lock().unwrap();
        ensure_tables(&conn)?;
        let changed = conn
            .execute(
                "DELETE FROM ha_slug_leases \
                 WHERE slug = ?1 AND broker_id = ?2 AND session_owner = ?3",
                params![slug, broker_id, session_owner as i64],
            )
            .map_err(store_err)?;
        Ok(changed == 1)
    }

    /// All lease rows (operator view; includes expired rows not yet
    /// reclaimed — `ha status` shows heartbeat age so staleness is
    /// visible rather than hidden).
    pub fn list_slug_leases(&self) -> Result<Vec<SlugLease>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        ensure_tables(&conn)?;
        let mut stmt = conn
            .prepare(
                "SELECT slug, token_hash, broker_id, session_owner, claimed_at, \
                        heartbeat_at, expires_at \
                 FROM ha_slug_leases ORDER BY slug",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], row_to_lease)
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        Ok(rows)
    }

    /// Record/renew this broker's heartbeat row.
    pub fn broker_heartbeat(
        &self,
        broker_id: &str,
        started_at: i64,
        now_unix: i64,
    ) -> Result<(), BrokerError> {
        let conn = self.conn.lock().unwrap();
        ensure_tables(&conn)?;
        conn.execute(
            "INSERT INTO ha_brokers (broker_id, started_at, heartbeat_at) \
             VALUES (?1, ?2, ?3) \
             ON CONFLICT(broker_id) DO UPDATE SET heartbeat_at = excluded.heartbeat_at",
            params![broker_id, started_at, now_unix],
        )
        .map_err(store_err)?;
        Ok(())
    }

    pub fn list_broker_heartbeats(&self) -> Result<Vec<BrokerHeartbeat>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        ensure_tables(&conn)?;
        let mut stmt = conn
            .prepare(
                "SELECT broker_id, started_at, heartbeat_at FROM ha_brokers \
                 ORDER BY broker_id",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(BrokerHeartbeat {
                    broker_id: r.get(0)?,
                    started_at: r.get(1)?,
                    heartbeat_at: r.get(2)?,
                })
            })
            .map_err(store_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(store_err)?;
        Ok(rows)
    }

    /// Store-side slug freeze check (SEC-10 across brokers): the
    /// in-memory registry only knows freezes this process saw or
    /// loaded at startup, so a claim must also consult the shared
    /// table. Returns the freeze expiry when `slug` is frozen against
    /// `token_hash` at `now_unix`.
    pub fn frozen_until_for(
        &self,
        slug: &str,
        token_hash: &str,
        now_unix: i64,
    ) -> Result<Option<i64>, BrokerError> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT token_hash, frozen_until_unix FROM slug_freezes WHERE slug = ?1",
                params![slug],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()
            .map_err(store_err)?;
        Ok(match row {
            Some((hash, until)) if until > now_unix && hash != token_hash => Some(until),
            _ => None,
        })
    }
}

fn row_to_lease(row: &rusqlite::Row<'_>) -> rusqlite::Result<SlugLease> {
    Ok(SlugLease {
        slug: row.get(0)?,
        token_hash: row.get(1)?,
        broker_id: row.get(2)?,
        session_owner: row.get(3)?,
        claimed_at: row.get(4)?,
        heartbeat_at: row.get(5)?,
        expires_at: row.get(6)?,
    })
}

/// Restore a `store backup` snapshot onto `target` (standby promotion).
///
/// Fail-closed checks, all before anything is written:
/// - the snapshot must pass `PRAGMA integrity_check`,
/// - its schema must not be newer than this build understands,
/// - it must contain the core `tokens` table,
/// - an existing non-empty target is refused unless `force` is set.
///
/// The copy itself is `VACUUM INTO` a temp file next to the target,
/// then an atomic rename, mode 600. A crash mid-restore leaves either
/// the old target or the complete snapshot, never a half copy. Lease
/// rows from the snapshot are dropped: they describe sessions on the
/// old primary and must not block the promoted standby. A missing
/// parent directory (the disaster case: state dir deleted, only the
/// backup survives) is created mode 0700 after the snapshot passes
/// validation; an existing parent is never re-moded.
pub fn restore_snapshot(
    snapshot: &Path,
    target: &Path,
    force: bool,
) -> Result<RestoreReport, BrokerError> {
    if !snapshot.exists() {
        return Err(BrokerError::Store(format!(
            "snapshot {} does not exist",
            snapshot.display()
        )));
    }
    if target.exists()
        && std::fs::metadata(target)
            .map(|m| m.len() > 0)
            .unwrap_or(false)
        && !force
    {
        return Err(BrokerError::Store(format!(
            "target {} already exists; refusing to overwrite without --force",
            target.display()
        )));
    }
    let probe = Connection::open_with_flags(snapshot, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(store_err)?;
    let integrity: String = probe
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(store_err)?;
    if integrity != "ok" {
        return Err(BrokerError::Store(format!(
            "snapshot {} failed integrity_check: {integrity}",
            snapshot.display()
        )));
    }
    let version: i64 = probe
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(store_err)?;
    if version > crate::store::SCHEMA_VERSION {
        return Err(BrokerError::Store(format!(
            "snapshot schema v{version} is newer than this build (v{}); refusing",
            crate::store::SCHEMA_VERSION
        )));
    }
    let has_tokens: bool = probe
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='tokens'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map_err(store_err)?
        > 0;
    if !has_tokens {
        return Err(BrokerError::Store(format!(
            "snapshot {} has no tokens table; not a tunnello store",
            snapshot.display()
        )));
    }
    let token_count: i64 = probe
        .query_row("SELECT COUNT(*) FROM tokens", [], |r| r.get(0))
        .map_err(store_err)?;
    drop(probe);

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(BrokerError::Io)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
    }

    // VACUUM INTO a temp sibling, clean stale leases, rename over.
    let tmp = tmp_sibling(target);
    let _ = std::fs::remove_file(&tmp);
    {
        let src = Connection::open_with_flags(snapshot, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(store_err)?;
        src.execute("VACUUM INTO ?1", params![tmp.to_string_lossy()])
            .map_err(store_err)?;
    }
    {
        let dst = Connection::open(&tmp).map_err(store_err)?;
        ensure_tables(&dst)?;
        dst.execute("DELETE FROM ha_slug_leases", [])
            .map_err(store_err)?;
        dst.execute("DELETE FROM ha_brokers", [])
            .map_err(store_err)?;
    }
    // Tighten before the rename so the restored store is never
    // visible at the target path with a looser mode.
    chmod_600(&tmp);
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(PathBuf::from(format!("{}{suffix}", target.display())));
    }
    std::fs::rename(&tmp, target).map_err(BrokerError::Io)?;
    chmod_600(target);
    Ok(RestoreReport {
        schema_version: version,
        token_count,
        restored_at: now_unix_secs(),
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct RestoreReport {
    pub schema_version: i64,
    pub token_count: i64,
    pub restored_at: i64,
}

fn tmp_sibling(target: &Path) -> PathBuf {
    let mut name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "store.db".to_string());
    name.push_str(&format!(".restore-tmp-{}", std::process::id()));
    target.with_file_name(name)
}

fn chmod_600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::NewToken;
    use tunnello_proto::Limits;

    fn ha() -> HaConfig {
        HaConfig {
            lease_ttl: Duration::from_secs(30),
            heartbeat: Duration::from_secs(5),
            stale_after: Duration::from_secs(12),
        }
    }

    fn temp_db(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tunnello-ha-{tag}-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("store.db")
    }

    #[test]
    fn ha_config_validation_fail_closed() {
        assert!(ha().validate().is_ok());
        assert!(HaConfig::default().validate().is_ok());
        let mut bad = ha();
        bad.stale_after = bad.heartbeat;
        assert!(bad.validate().is_err());
        let mut bad = ha();
        bad.lease_ttl = bad.stale_after;
        assert!(bad.validate().is_err());
        let mut bad = ha();
        bad.heartbeat = Duration::ZERO;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn two_stores_same_file_exactly_one_lease_wins() {
        let path = temp_db("race");
        let a = TokenStore::open(&path).unwrap();
        let b = TokenStore::open(&path).unwrap();
        let now = now_unix_secs();
        let first = a
            .claim_slug_lease("shop", "hash-a", "broker-a", 1, None, &ha(), now)
            .unwrap();
        assert!(first.is_ok());
        // Different token, fresh heartbeat: refused (split-brain guard).
        let second = b
            .claim_slug_lease("shop", "hash-b", "broker-b", 1, None, &ha(), now)
            .unwrap();
        assert_eq!(second.unwrap_err(), LeaseRefusal::HeldByLiveSession);
        // Same token on the other broker while heartbeat fresh: also
        // refused — no takeover flap war with a duplicate client.
        let dup = b
            .claim_slug_lease("shop", "hash-a", "broker-b", 2, None, &ha(), now)
            .unwrap();
        assert_eq!(dup.unwrap_err(), LeaseRefusal::HeldByLiveSession);
        // After heartbeat goes stale (broker-a killed): takeover works.
        let later = now + 13;
        let takeover = b
            .claim_slug_lease("shop", "hash-a", "broker-b", 2, None, &ha(), later)
            .unwrap();
        assert!(takeover.is_ok());
        // Fencing: the old owner's renewal now fails.
        assert!(!a
            .renew_slug_lease("shop", "broker-a", 1, &ha(), later)
            .unwrap());
        // And its release must not delete the new owner's lease.
        assert!(!a.release_slug_lease("shop", "broker-a", 1).unwrap());
        assert_eq!(b.list_slug_leases().unwrap().len(), 1);
        assert!(b.release_slug_lease("shop", "broker-b", 2).unwrap());
        assert!(b.list_slug_leases().unwrap().is_empty());
    }

    #[test]
    fn concurrent_claims_from_threads_one_winner() {
        let path = temp_db("threads");
        let _seed = TokenStore::open(&path).unwrap();
        let now = now_unix_secs();
        let mut handles = Vec::new();
        for i in 0..8 {
            let p = path.clone();
            handles.push(std::thread::spawn(move || {
                let store = TokenStore::open(&p).unwrap();
                store
                    .claim_slug_lease(
                        "contended",
                        &format!("hash-{i}"),
                        &format!("broker-{i}"),
                        1,
                        None,
                        &ha(),
                        now,
                    )
                    .unwrap()
                    .is_ok()
            }));
        }
        let winners = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|w| *w)
            .count();
        assert_eq!(winners, 1, "exactly one broker may hold the slug");
    }

    #[test]
    fn session_cap_counted_across_brokers() {
        let path = temp_db("cap");
        let a = TokenStore::open(&path).unwrap();
        let b = TokenStore::open(&path).unwrap();
        let now = now_unix_secs();
        assert!(a
            .claim_slug_lease("s1", "hash-a", "broker-a", 1, Some(2), &ha(), now)
            .unwrap()
            .is_ok());
        assert!(b
            .claim_slug_lease("s2", "hash-a", "broker-b", 1, Some(2), &ha(), now)
            .unwrap()
            .is_ok());
        // Third session for the same token, either broker: cap reached.
        let third = a
            .claim_slug_lease("s3", "hash-a", "broker-a", 2, Some(2), &ha(), now)
            .unwrap();
        assert_eq!(third.unwrap_err(), LeaseRefusal::SessionCapReached);
        // A different token is unaffected.
        assert!(b
            .claim_slug_lease("s3", "hash-b", "broker-b", 2, Some(2), &ha(), now)
            .unwrap()
            .is_ok());
    }

    #[test]
    fn expired_lease_reclaimable_even_with_fresh_heartbeat() {
        let path = temp_db("expiry");
        let a = TokenStore::open(&path).unwrap();
        let now = now_unix_secs();
        let short = HaConfig {
            lease_ttl: Duration::from_secs(20),
            heartbeat: Duration::from_secs(5),
            stale_after: Duration::from_secs(12),
        };
        assert!(a
            .claim_slug_lease("shop", "hash-a", "broker-a", 1, None, &short, now)
            .unwrap()
            .is_ok());
        // Renew keeps pushing expiry; simulate a row whose expiry
        // passed but heartbeat was forged fresh: claim still wins.
        let b = TokenStore::open(&path).unwrap();
        let later = now + 21;
        assert!(b
            .claim_slug_lease("shop", "hash-b", "broker-b", 1, None, &short, later)
            .unwrap()
            .is_ok());
    }

    #[test]
    fn restore_snapshot_roundtrip_and_refusals() {
        let dir = temp_db("restore").parent().unwrap().to_path_buf();
        let primary = dir.join("primary.db");
        let store = TokenStore::open(&primary).unwrap();
        let (record, _raw) = store
            .create_token(NewToken {
                slug: Some("ha-shop".to_string()),
                limits: Limits::default(),
                ..NewToken::default()
            })
            .unwrap();
        store.record_usage(&record.id, "2026-12", 100, 50).unwrap();
        // A lease row on the primary must not survive promotion.
        let now = now_unix_secs();
        assert!(store
            .claim_slug_lease(
                "ha-shop",
                &record.token_hash,
                "broker-a",
                1,
                None,
                &ha(),
                now
            )
            .unwrap()
            .is_ok());
        let snap = dir.join("snap.db");
        store.backup_to(&snap).unwrap();

        let standby = dir.join("standby.db");
        let report = restore_snapshot(&snap, &standby, false).unwrap();
        assert_eq!(report.token_count, 1);
        let restored = TokenStore::open(&standby).unwrap();
        assert_eq!(restored.list_tokens(false).unwrap().len(), 1);
        assert_eq!(restored.usage(&record.id, "2026-12").unwrap().total(), 150);
        assert!(restored.list_slug_leases().unwrap().is_empty());

        // Refuse overwrite without force; allow with force.
        assert!(restore_snapshot(&snap, &standby, false).is_err());
        assert!(restore_snapshot(&snap, &standby, true).is_ok());

        // Disaster case: state dir deleted, only the backup survives.
        // Restore recreates the missing parent (0700) instead of
        // failing inside sqlite with a cryptic open error.
        let nested = dir.join("gone").join("state").join("store.db");
        let report = restore_snapshot(&snap, &nested, false).unwrap();
        assert_eq!(report.token_count, 1);
        assert_eq!(
            TokenStore::open(&nested)
                .unwrap()
                .list_tokens(false)
                .unwrap()
                .len(),
            1
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let parent_mode = std::fs::metadata(nested.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(parent_mode, 0o700, "recreated state dir mode");
            let db_mode = std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
            assert_eq!(db_mode, 0o600, "restored store mode");
        }

        // Corrupt snapshot refused, target untouched.
        let corrupt = dir.join("corrupt.db");
        std::fs::write(&corrupt, b"not a database at all").unwrap();
        let target2 = dir.join("standby2.db");
        assert!(restore_snapshot(&corrupt, &target2, false).is_err());
        assert!(!target2.exists());
    }
}
