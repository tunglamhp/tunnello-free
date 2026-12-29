//! Lab.20 lane C regression tests.
//!
//! (1) A token created/rotated by the CLI against a running broker
//! authenticates immediately (reload-on-auth-miss), instead of 401
//! until the serve poll — the client treats 401 as fatal, and the
//! miss used to count toward the brute-force guard. Guessing
//! against an unchanged store must not reload it, and the
//! brute-force lockout itself is unchanged.
//!
//! (2) Unknown/repeated CLI flags refuse fail-closed on every
//! broker command (serve included), before any side effect.
//!
//! Real broker on loopback, DEMO data in temp dirs only. There is
//! deliberately no serve poll here: `start_broker` alone must pick
//! the new token up on the auth miss.

use std::net::SocketAddr;
use std::path::PathBuf;

use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::http::Request;

use tunnello_broker::{
    create_token_record, save_token_store, start_broker, AuthPolicy, BrokerConfig, NewToken,
    TokenStore, TunnelKind,
};
use tunnello_proto::{generate_token, Token};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-lab20c-{name}-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// WS upgrade status only: 101 = authenticated, 401/429 = refused.
async fn upgrade_status(addr: SocketAddr, token: &Token) -> u16 {
    let request = Request::builder()
        .method("GET")
        .uri(format!("ws://{addr}/"))
        .header("Host", addr.to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", generate_key())
        .header("Authorization", format!("Bearer {}", token.as_str()))
        .body(())
        .unwrap();
    match connect_async(request).await {
        Ok((ws, resp)) => {
            drop(ws);
            resp.status().as_u16()
        }
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => resp.status().as_u16(),
        Err(e) => panic!("connect failed: {e}"),
    }
}

fn new_token(slug: &str) -> NewToken {
    NewToken {
        slug: Some(slug.to_string()),
        scopes: vec![TunnelKind::Http],
        ..NewToken::default()
    }
}

/// One counted brute-force failure would lock the source out, so a
/// second successful connect proves the reload-found token was not
/// recorded as a failure.
fn strict_source_policy() -> AuthPolicy {
    AuthPolicy {
        max_failures_per_source: 1,
        ..AuthPolicy::default()
    }
}

#[tokio::test]
async fn db_token_created_after_start_authenticates_without_poll() {
    let dir = temp_dir("db-create");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (_record_a, token_a) = store.create_token(new_token("lane-c-a")).unwrap();
    let broker = start_broker(BrokerConfig {
        tokens: store.list_tokens(false).unwrap(),
        store: Some(store),
        auth_policy: strict_source_policy(),
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");
    assert_eq!(upgrade_status(broker.ws_addr(), &token_a).await, 101);

    // CLI simulation: a second connection creates the token while
    // the broker runs. No poll, no replace_tokens.
    let cli = TokenStore::open(&db).unwrap();
    let (record_b, token_b) = cli.create_token(new_token("lane-c-b")).unwrap();
    assert_eq!(
        upgrade_status(broker.ws_addr(), &token_b).await,
        101,
        "just-created CLI token must not 401 until the poll"
    );
    assert_eq!(
        upgrade_status(broker.ws_addr(), &token_b).await,
        101,
        "reload-found token must not count as a brute-force failure"
    );
    assert!(broker.auth_token_reload_loads() >= 1);

    // Rotation through the CLI is the same shape: new secret works
    // at once, old secret is refused.
    let rotated = cli.rotate_token(&record_b.id).unwrap().expect("rotates");
    assert_eq!(upgrade_status(broker.ws_addr(), &rotated).await, 101);
    assert_eq!(upgrade_status(broker.ws_addr(), &token_b).await, 401);

    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn json_token_created_after_start_authenticates_without_poll() {
    let dir = temp_dir("json-create");
    let path = dir.join("tokens.json");
    let (record_a, token_a) =
        create_token_record(Some("lane-c-json-a".into()), vec![TunnelKind::Http]).unwrap();
    save_token_store(&path, std::slice::from_ref(&record_a)).unwrap();
    let broker = start_broker(BrokerConfig {
        tokens: vec![record_a.clone()],
        token_store_file: Some(path.clone()),
        auth_policy: strict_source_policy(),
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");
    assert_eq!(upgrade_status(broker.ws_addr(), &token_a).await, 101);

    // CLI simulation: rewrite the JSON store with a second token.
    let (record_b, token_b) =
        create_token_record(Some("lane-c-json-b".into()), vec![TunnelKind::Http]).unwrap();
    save_token_store(&path, &[record_a, record_b]).unwrap();
    assert_eq!(
        upgrade_status(broker.ws_addr(), &token_b).await,
        101,
        "just-created CLI token must not 401 until the poll"
    );
    assert_eq!(
        upgrade_status(broker.ws_addr(), &token_b).await,
        101,
        "reload-found token must not count as a brute-force failure"
    );

    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn guessing_against_unchanged_store_does_not_reload_it() {
    let dir = temp_dir("flood");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (_record_a, _token_a) = store.create_token(new_token("lane-c-flood")).unwrap();
    let broker = start_broker(BrokerConfig {
        tokens: store.list_tokens(false).unwrap(),
        store: Some(store),
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");

    // First miss syncs once; further guesses against the unchanged
    // store perform no further loads.
    for _ in 0..3 {
        assert_eq!(
            upgrade_status(broker.ws_addr(), &generate_token()).await,
            401
        );
    }
    assert_eq!(
        broker.auth_token_reload_loads(),
        1,
        "unchanged store must not be reloaded per guess"
    );

    // An operator write is new information: the next miss reloads
    // exactly once, then guesses are gated again.
    let cli = TokenStore::open(&db).unwrap();
    let (_record_b, token_b) = cli.create_token(new_token("lane-c-flood-b")).unwrap();
    assert_eq!(
        upgrade_status(broker.ws_addr(), &generate_token()).await,
        401
    );
    assert_eq!(broker.auth_token_reload_loads(), 2);
    assert_eq!(
        upgrade_status(broker.ws_addr(), &generate_token()).await,
        401
    );
    assert_eq!(broker.auth_token_reload_loads(), 2);
    assert_eq!(upgrade_status(broker.ws_addr(), &token_b).await, 101);

    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn wrong_token_still_locks_out() {
    let dir = temp_dir("lockout");
    let db = dir.join("tokens.db");
    let store = TokenStore::open(&db).unwrap();
    let (_record, _token) = store.create_token(new_token("lane-c-lock")).unwrap();
    let broker = start_broker(BrokerConfig {
        tokens: store.list_tokens(false).unwrap(),
        store: Some(store),
        ..BrokerConfig::default()
    })
    .await
    .expect("broker starts");

    let wrong = generate_token();
    for i in 0..5 {
        assert_eq!(
            upgrade_status(broker.ws_addr(), &wrong).await,
            401,
            "guess {i}"
        );
    }
    assert_eq!(
        upgrade_status(broker.ws_addr(), &wrong).await,
        429,
        "reload-on-miss must not weaken the brute-force lockout"
    );

    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

fn run_cli(args: &[&str]) -> (bool, String) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_tunnello-broker"))
        .args(args)
        .output()
        .expect("broker CLI runs");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn unknown_and_duplicate_flags_refuse_before_side_effects() {
    let dir = temp_dir("cli-flags");
    let db = dir.join("must-not-exist.db");
    let db_arg = db.to_string_lossy().into_owned();

    // serve: unknown flag refuses before the DB is opened/created.
    let (ok, err) = run_cli(&["serve", "--db", &db_arg, "--bogus-flag", "1"]);
    assert!(!ok, "serve --bogus-flag must refuse: {err}");
    assert!(err.contains("unknown flag --bogus-flag"), "{err}");
    assert!(!db.exists(), "refused serve must not create the DB");

    // serve: duplicate non-repeatable flag refuses.
    let (ok, err) = run_cli(&["serve", "--db", &db_arg, "--portal", "--portal"]);
    assert!(!ok && err.contains("more than once"), "{err}");
    assert!(!db.exists(), "refused serve must not create the DB");

    // serve: a flag from another command is unknown here.
    let (ok, err) = run_cli(&["serve", "--db", &db_arg, "--slug", "demo"]);
    assert!(!ok && err.contains("unknown flag --slug"), "{err}");

    // serve: repeatable flags may repeat (this then refuses on the
    // missing TLS pair, proving validation passed them). Needs a
    // non-empty store first: serve checks that before the TLS pair.
    let (ok, err) = run_cli(&["token", "create", "--db", &db_arg, "--slug", "lane-c-cli"]);
    assert!(ok, "token create for repeatable-flag case: {err}");
    let (ok, err) = run_cli(&[
        "serve",
        "--db",
        &db_arg,
        "--tls-expected-name",
        "a.example",
        "--tls-expected-name",
        "b.example",
    ]);
    assert!(!ok && err.contains("--tls-expected-name needs"), "{err}");

    // token create: unknown/duplicate flags create nothing.
    let store_path = dir.join("must-not-exist.json");
    let store_arg = store_path.to_string_lossy().into_owned();
    let (ok, err) = run_cli(&["token", "create", "--store", &store_arg, "--bogus", "1"]);
    assert!(!ok && err.contains("unknown flag --bogus"), "{err}");
    assert!(
        !store_path.exists(),
        "refused create must not write a store"
    );
    let (ok, err) = run_cli(&[
        "token", "create", "--store", &store_arg, "--slug", "one", "--slug", "two",
    ]);
    assert!(!ok && err.contains("more than once"), "{err}");
    assert!(
        !store_path.exists(),
        "refused create must not write a store"
    );

    // Extra positional refuses instead of being ignored.
    let (ok, err) = run_cli(&["token", "list", "--store", &store_arg, "extra"]);
    assert!(!ok && err.contains("positional"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}
