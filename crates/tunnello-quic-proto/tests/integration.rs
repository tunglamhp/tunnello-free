use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tunnello_quic_proto::{
    connect_client, echo_once, hash_token_hex, spawn_server, validate_fixed_target, RateLimiter,
    ServerPolicy,
};

const TOKEN: &str = "tnl_wave4-prototype-token-not-a-real-credential";

fn limiter() -> Arc<RateLimiter> {
    Arc::new(RateLimiter::new(100.0, 100.0))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echo_after_auth_and_wrong_token_rejected() {
    let server = spawn_server(
        "127.0.0.1:0".parse().unwrap(),
        hash_token_hex(TOKEN),
        ServerPolicy::default(),
        limiter(),
    )
    .unwrap();
    let client = connect_client(server.addr, &server.cert_der, TOKEN)
        .await
        .unwrap();
    echo_once(&client.conn, b"hello quic").await.unwrap();

    let bad = connect_client(server.addr, &server.cert_der, "tnl_wrong-token-value").await;
    assert!(bad.is_err(), "wrong token must be rejected");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        server
            .rejected_auth
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );
    server.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_stream_before_auth_is_not_served() {
    // Client that skips auth and opens a data stream first: the server
    // treats the first stream as auth, token parse fails, connection is
    // closed and no echo is served.
    let server = spawn_server(
        "127.0.0.1:0".parse().unwrap(),
        hash_token_hex(TOKEN),
        ServerPolicy::default(),
        limiter(),
    )
    .unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(
        tunnello_quic_proto::make_client_config(&server.cert_der).unwrap(),
    );
    let conn = endpoint
        .connect(server.addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let res = tokio::time::timeout(Duration::from_secs(3), echo_once(&conn, b"no-auth")).await;
    assert!(
        res.is_err() || res.unwrap().is_err(),
        "unauthenticated echo must not succeed"
    );
    server.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retry_address_validation_still_connects() {
    let server = spawn_server(
        "127.0.0.1:0".parse().unwrap(),
        hash_token_hex(TOKEN),
        ServerPolicy {
            require_retry: true,
            ..Default::default()
        },
        limiter(),
    )
    .unwrap();
    let client = connect_client(server.addr, &server.cert_der, TOKEN)
        .await
        .unwrap();
    echo_once(&client.conn, b"after retry").await.unwrap();
    assert!(
        server.retried.load(std::sync::atomic::Ordering::Relaxed) >= 1,
        "server must have issued at least one Retry"
    );
    server.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_pinned_cert_is_rejected() {
    let server_a = spawn_server(
        "127.0.0.1:0".parse().unwrap(),
        hash_token_hex(TOKEN),
        ServerPolicy::default(),
        limiter(),
    )
    .unwrap();
    let server_b = spawn_server(
        "127.0.0.1:0".parse().unwrap(),
        hash_token_hex(TOKEN),
        ServerPolicy::default(),
        limiter(),
    )
    .unwrap();
    // Pin B's cert but connect to A: TLS verification must fail.
    let res = tokio::time::timeout(
        Duration::from_secs(5),
        connect_client(server_a.addr, &server_b.cert_der, TOKEN),
    )
    .await;
    assert!(res.is_err() || res.unwrap().is_err());
    server_a.shutdown();
    server_b.shutdown();
}

#[test]
fn rate_limiter_blocks_burst() {
    let rl = RateLimiter::new(3.0, 0.0);
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    assert!(rl.allow(ip));
    assert!(rl.allow(ip));
    assert!(rl.allow(ip));
    assert!(!rl.allow(ip), "fourth handshake in burst must be limited");
    let other: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    assert!(rl.allow(other), "limit is per-IP");
}

#[test]
fn fixed_target_validator() {
    let ok: Vec<SocketAddr> = vec![
        "127.0.0.1:8080".parse().unwrap(),
        "192.168.1.10:80".parse().unwrap(),
        "10.0.0.5:443".parse().unwrap(),
        "[::1]:8080".parse().unwrap(),
        "[fd00::1]:8080".parse().unwrap(),
    ];
    for a in ok {
        assert!(validate_fixed_target(a).is_ok(), "{a} should be allowed");
    }
    let bad: Vec<SocketAddr> = vec![
        "8.8.8.8:53".parse().unwrap(),
        "169.254.169.254:80".parse().unwrap(), // cloud metadata link-local
        "[fe80::1]:80".parse().unwrap(),
        "224.0.0.1:80".parse().unwrap(),
        "0.0.0.0:80".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    ];
    for a in bad {
        assert!(validate_fixed_target(a).is_err(), "{a} should be rejected");
    }
}

#[test]
fn token_hash_matches_wss_model() {
    // SHA-256 hex of the token string, 64 lowercase hex chars; raw token
    // never equals its hash and verification is exact.
    let h = hash_token_hex(TOKEN);
    assert_eq!(h.len(), 64);
    assert!(h
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    assert!(tunnello_quic_proto::verify_token_hash(TOKEN, &h));
    assert!(!tunnello_quic_proto::verify_token_hash("tnl_other", &h));
}
