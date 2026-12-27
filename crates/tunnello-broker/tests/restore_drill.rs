//! Lab.12 Lane A restore-drill regressions (CLI level, sandbox only).
//!
//! The end-to-end drill lives in `scripts/test-restore-drill.sh`
//! (seed -> tunnel -> revoke -> backup -> delete state -> restore ->
//! broker runs again). These tests pin the two real bugs that drill
//! caught at the deterministic CLI level, so they stay caught even
//! when nobody runs the script:
//!
//! 1. A CLI revoke froze the released slug only in the sidecar file
//!    `<db>.slug-freeze.json`, which `store backup` does not carry.
//!    After deleting state and restoring only the backup, the slug
//!    could be re-issued inside its freeze period (SEC-10 hole).
//!    Fix: revoke also merges the freeze into the DB `slug_freezes`
//!    table, and `store backup` first imports any sidecar-only
//!    freezes (revokes made before the fix) into the DB.
//! 2. `store restore` into a deleted state directory failed inside
//!    sqlite ("unable to open database: ...restore-tmp-...") instead
//!    of recreating the parent directory. The unit test for the
//!    parent/mode behaviour lives in `ha.rs`; the CLI shape is
//!    asserted here too.
//!
//! Everything runs in a temp dir with throwaway tokens; raw tokens
//! are captured from stdout and never printed.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_tunnello-broker")
}

fn run(args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("run tunnello-broker")
}

fn run_ok(args: &[&str]) -> Output {
    let out = run(args);
    assert!(
        out.status.success(),
        "command {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-restore-drill-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn created_id(out: &Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr);
    stderr
        .split_whitespace()
        .skip_while(|w| *w != "id")
        .nth(1)
        .expect("token id in create stderr")
        .to_string()
}

fn mode(path: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        0
    }
}

#[test]
fn revoked_slug_stays_frozen_after_backup_delete_state_restore() {
    let dir = temp_dir("freeze");
    let state = dir.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let db = state.join("store.db");
    let db_s = db.to_string_lossy().into_owned();

    let keep = run_ok(&[
        "token",
        "create",
        "--db",
        &db_s,
        "--slug",
        "drillkeep1",
        "--scope",
        "http,tcp",
    ]);
    let _keep_id = created_id(&keep);
    let gone = run_ok(&[
        "token",
        "create",
        "--db",
        &db_s,
        "--slug",
        "drillgone1",
        "--scope",
        "http",
    ]);
    let gone_id = created_id(&gone);
    run_ok(&["token", "revoke", "--db", &db_s, &gone_id]);

    let backup = dir.join("backup.db");
    let backup_s = backup.to_string_lossy().into_owned();
    run_ok(&["store", "backup", "--db", &db_s, "--to", &backup_s]);
    #[cfg(unix)]
    assert_eq!(mode(&backup), 0o600, "backup file mode");

    // Disaster: the whole state dir goes, sidecar freeze file with
    // it. Only the backup (and the client-side token files, not
    // modelled here) survives.
    std::fs::remove_dir_all(&state).unwrap();
    assert!(!db.exists());

    // Restore recreates the missing parent directory.
    run_ok(&["store", "restore", "--from", &backup_s, "--db", &db_s]);
    #[cfg(unix)]
    {
        assert_eq!(mode(&db), 0o600, "restored store mode");
        assert_eq!(mode(&state), 0o700, "recreated state dir mode");
    }

    // The revoked token is still revoked (not resurrected)...
    let list = run_ok(&["token", "list", "--db", &db_s, "--include-revoked"]);
    let list = String::from_utf8_lossy(&list.stdout);
    assert!(
        list.lines()
            .any(|l| l.contains("slug=drillgone1") && l.contains("status=revoked")),
        "revoked token must stay revoked after restore:\n{list}"
    );
    assert!(
        list.lines()
            .any(|l| l.contains("slug=drillkeep1") && l.contains("status=active")),
        "kept token must stay active after restore:\n{list}"
    );

    // ...and its slug is still frozen against re-issue (SEC-10).
    let reissue = run(&[
        "token",
        "create",
        "--db",
        &db_s,
        "--slug",
        "drillgone1",
        "--scope",
        "http",
    ]);
    assert!(
        !reissue.status.success(),
        "frozen slug was re-issued after restore; stderr: {}",
        String::from_utf8_lossy(&reissue.stderr)
    );
    assert!(
        String::from_utf8_lossy(&reissue.stderr).contains("frozen"),
        "refusal should name the freeze: {}",
        String::from_utf8_lossy(&reissue.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn store_backup_imports_sidecar_only_freezes() {
    // A freeze written by a pre-fix CLI revoke exists only in the
    // sidecar file. `store backup` must import it into the DB so the
    // backup alone carries it.
    let dir = temp_dir("sidecar");
    let db = dir.join("store.db");
    let db_s = db.to_string_lossy().into_owned();
    run_ok(&[
        "token",
        "create",
        "--db",
        &db_s,
        "--slug",
        "drillkeep2",
        "--scope",
        "http",
    ]);

    let freeze_path = dir.join("store.db.slug-freeze.json");
    let until = tunnello_broker::now_unix_secs() + 30 * 86_400;
    std::fs::write(
        &freeze_path,
        format!(
            r#"[{{"slug":"legacyfrozen1","token_hash":"{}","frozen_until_unix":{until}}}]"#,
            "a".repeat(64)
        ),
    )
    .unwrap();

    let backup = dir.join("backup.db");
    let backup_s = backup.to_string_lossy().into_owned();
    let out = run_ok(&["store", "backup", "--db", &db_s, "--to", &backup_s]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("imported 1 slug freeze"),
        "backup should report the sidecar import: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Restore onto fresh state without the sidecar file.
    let restored = dir.join("fresh").join("store.db");
    let restored_s = restored.to_string_lossy().into_owned();
    run_ok(&["store", "restore", "--from", &backup_s, "--db", &restored_s]);
    let reissue = run(&[
        "token",
        "create",
        "--db",
        &restored_s,
        "--slug",
        "legacyfrozen1",
        "--scope",
        "http",
    ]);
    assert!(
        !reissue.status.success(),
        "sidecar-only freeze was lost through backup/restore; stderr: {}",
        String::from_utf8_lossy(&reissue.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}
