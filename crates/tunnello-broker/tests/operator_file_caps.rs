//! Lab.17 lane A: size caps fail-closed for operator files
//! outside the certificate slots (token store, slug freeze,
//! slug lists, secret/key files, OIDC CA, TOTP files, portal
//! MFA key). Oversized files are rejected from the bounded
//! chunked read alone, errors are fixed categories with no
//! path or content, and legitimate files under the caps still
//! load. Caps are pinned here on purpose: changing one is a
//! deliberate operator-visible decision, not silent drift.

use std::path::PathBuf;

use tunnello_broker::sso::TotpGuard;
use tunnello_broker::{
    load_portal_mfa_key, load_slug_freeze_file, load_slug_list_file, load_token_store,
    read_secret_file, token_store_fingerprint, OidcConfig, TotpConfig,
};

const MARKER: &str = "OVERSIZE-OPERATOR-MARKER";

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-operator-caps-{tag}-{MARKER}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_oversized(path: &std::path::Path, cap: usize) {
    let body = MARKER.repeat(cap / MARKER.len() + 1);
    assert!(body.len() > cap);
    std::fs::write(path, body).unwrap();
}

fn assert_clean(err: &str, expect: &str) {
    assert!(err.contains(expect), "{err}");
    assert!(!err.contains(MARKER), "content leaked: {err}");
    assert!(
        !err.contains("tunnello-operator-caps"),
        "path leaked: {err}"
    );
}

#[test]
fn token_store_and_freeze_and_slug_list_caps() {
    let dir = temp_dir("stores");

    // Token store: 16 MiB cap; fingerprint of an oversized
    // store is empty so the serve poll keeps the previous set.
    let store = dir.join("tokens.json");
    write_oversized(&store, 16 * 1024 * 1024);
    let err = load_token_store(&store).unwrap_err().to_string();
    assert_clean(&err, "token store file exceeds size limit (16777216 bytes)");
    assert_eq!(token_store_fingerprint(&store), "");
    // Legitimate store under the cap still loads.
    std::fs::write(&store, "[]").unwrap();
    assert!(load_token_store(&store).unwrap().is_empty());
    assert_eq!(token_store_fingerprint(&store), "[]");

    // Slug freeze: 4 MiB cap.
    let freeze = dir.join("tokens.json.slug-freeze.json");
    write_oversized(&freeze, 4 * 1024 * 1024);
    let err = load_slug_freeze_file(&freeze).unwrap_err().to_string();
    assert_clean(&err, "slug freeze file exceeds size limit (4194304 bytes)");
    std::fs::write(&freeze, "[]").unwrap();
    assert!(load_slug_freeze_file(&freeze).unwrap().is_empty());

    // Blocked/allowed slug lists: 4 MiB cap.
    let list = dir.join("blocked.txt");
    write_oversized(&list, 4 * 1024 * 1024);
    let err = load_slug_list_file(&list, "blocked-slug")
        .unwrap_err()
        .to_string();
    assert_clean(&err, "blocked-slug file exceeds size limit (4194304 bytes)");
    std::fs::write(&list, "foo\nbar\n").unwrap();
    assert_eq!(
        load_slug_list_file(&list, "blocked-slug").unwrap(),
        vec!["foo".to_string(), "bar".to_string()]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn secret_key_and_ca_caps() {
    let dir = temp_dir("secrets");

    // Generic secret file (admin password hash / OIDC client
    // secret): 64 KiB cap.
    let secret = dir.join("secret");
    write_oversized(&secret, 64 * 1024);
    let err = read_secret_file(&secret, "OIDC client secret")
        .unwrap_err()
        .to_string();
    assert_clean(
        &err,
        "OIDC client secret file exceeds size limit (65536 bytes)",
    );
    std::fs::write(&secret, "s3cr3t-value\n").unwrap();
    assert_eq!(
        read_secret_file(&secret, "OIDC client secret").unwrap(),
        "s3cr3t-value\n"
    );

    // Portal MFA key file: 64 KiB cap, rejected before base64.
    let mfa_key = dir.join("portal-mfa.key");
    write_oversized(&mfa_key, 64 * 1024);
    let err = load_portal_mfa_key(&mfa_key).unwrap_err().to_string();
    assert_clean(&err, "key file exceeds size limit (65536 bytes)");

    // TOTP secret + key files: 64 KiB cap each, MFA never
    // starts silently off.
    let totp_secret = dir.join("totp.json");
    let totp_key = dir.join("totp.key");
    write_oversized(&totp_key, 64 * 1024);
    std::fs::write(&totp_secret, "{}").unwrap();
    let config = TotpConfig {
        secret_file: totp_secret.clone(),
        key_file: totp_key.clone(),
    };
    let err = match TotpGuard::load(&config) {
        Ok(_) => panic!("oversized TOTP key must refuse"),
        Err(e) => e.to_string(),
    };
    assert_clean(&err, "key file exceeds size limit (65536 bytes)");
    // Valid-shaped key (base64 of 32 zero bytes), oversized secret.
    std::fs::write(&totp_key, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n").unwrap();
    write_oversized(&totp_secret, 64 * 1024);
    let err = match TotpGuard::load(&config) {
        Ok(_) => panic!("oversized TOTP secret must refuse"),
        Err(e) => e.to_string(),
    };
    assert_clean(&err, "TOTP secret file exceeds size limit (65536 bytes)");

    // OIDC CA bundle: 1 MiB cap at config validation.
    let ca = dir.join("ca.pem");
    write_oversized(&ca, 1024 * 1024);
    let oidc = OidcConfig {
        issuer: "https://id.example.com".into(),
        client_id: "tunnello-admin".into(),
        client_secret: None,
        redirect_uri: "https://broker.example.com/login/oidc/callback".into(),
        allowed_subjects: vec!["operator-1".into()],
        ca_pem: Some(ca),
        allow_insecure_loopback: false,
    };
    let err = oidc.validate().unwrap_err().to_string();
    assert_clean(&err, "CA file exceeds size limit (1048576 bytes)");

    let _ = std::fs::remove_dir_all(&dir);
}
