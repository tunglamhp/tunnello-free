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

// ---------- QC Wave 4 M2: handshake timeout + budgeted windows ----------

/// Poll connect+auth+echo until it succeeds or the deadline passes.
/// Returns elapsed time of the first success.
async fn connect_eventually(
    addr: SocketAddr,
    cert_der: &[u8],
    deadline: Duration,
) -> Option<Duration> {
    let start = std::time::Instant::now();
    while start.elapsed() < deadline {
        if let Ok(Ok(client)) = tokio::time::timeout(
            Duration::from_secs(2),
            connect_client(addr, cert_der, TOKEN),
        )
        .await
        {
            if echo_once(&client.conn, b"m2").await.is_ok() {
                return Some(start.elapsed());
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    None
}

/// A peer that passes Retry address validation but never completes the
/// handshake (proxy forwards Initial + Retry + Initial-with-token, then
/// drops everything) must free its only connection permit after the
/// handshake timeout, not hold it until the 30 s idle timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_handshake_frees_connection_permit() {
    let server = spawn_server(
        "127.0.0.1:0".parse().unwrap(),
        hash_token_hex(TOKEN),
        ServerPolicy {
            max_connections: 1,
            handshake_timeout: Duration::from_millis(1500),
            ..Default::default()
        },
        limiter(),
    )
    .unwrap();

    // UDP proxy that stalls the handshake after address validation.
    let proxy = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let server_addr = server.addr;
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        let mut client_addr: Option<SocketAddr> = None;
        let (mut from_client, mut from_server) = (0usize, 0usize);
        loop {
            let (n, src) = match proxy.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => return,
            };
            if src == server_addr {
                from_server += 1;
                // Forward only the Retry packet; drop the server's
                // handshake flight so the client can never finish.
                if from_server == 1 {
                    if let Some(c) = client_addr {
                        let _ = proxy.send_to(&buf[..n], c).await;
                    }
                }
            } else {
                client_addr = Some(src);
                from_client += 1;
                // Forward Initial and Initial-with-Retry-token; drop
                // retransmissions after that.
                if from_client <= 2 {
                    let _ = proxy.send_to(&buf[..n], server_addr).await;
                }
            }
        }
    });

    // Stalled client: handshake can never complete through the proxy.
    let cert = server.cert_der.clone();
    let stalled = tokio::spawn(async move {
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(tunnello_quic_proto::make_client_config(&cert).unwrap());
        let _ = endpoint.connect(proxy_addr, "localhost").unwrap().await;
    });

    // The stalled handshake holds the only permit: a legit client is
    // refused while it is pending.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let refused = tokio::time::timeout(
        Duration::from_secs(2),
        connect_client(server.addr, &server.cert_der, TOKEN),
    )
    .await;
    assert!(
        matches!(refused, Ok(Err(_))),
        "legit client must be refused while the stalled handshake holds the permit"
    );

    // After the 1.5 s handshake timeout (far below the 30 s idle
    // timeout) the permit is free and the legit client succeeds.
    let elapsed = connect_eventually(server.addr, &server.cert_der, Duration::from_secs(6)).await;
    assert!(
        elapsed.is_some(),
        "permit must be freed by the handshake timeout, not the idle timeout"
    );
    stalled.abort();
    server.shutdown();
}

/// A connection that completes the handshake but never authenticates
/// frees its permit after the auth timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unauthenticated_connection_frees_connection_permit() {
    let server = spawn_server(
        "127.0.0.1:0".parse().unwrap(),
        hash_token_hex(TOKEN),
        ServerPolicy {
            max_connections: 1,
            auth_timeout: Duration::from_millis(600),
            ..Default::default()
        },
        limiter(),
    )
    .unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(
        tunnello_quic_proto::make_client_config(&server.cert_der).unwrap(),
    );
    let _half_open = endpoint
        .connect(server.addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    // No auth stream is ever opened; the permit must come back after
    // the auth timeout, well below the 30 s idle timeout.
    let elapsed = connect_eventually(server.addr, &server.cert_der, Duration::from_secs(5)).await;
    assert!(
        elapsed.is_some(),
        "permit must be freed by the auth timeout"
    );
    server.shutdown();
}

/// Budgeted windows must not deadlock transfers larger than the
/// windows: 4 MiB on one stream (window 1 MiB) and 64 concurrent
/// streams x 256 KiB (echo-buffer semaphore cap is global) complete
/// with concurrent reader/writer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echo_larger_than_budgeted_windows_completes() {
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

    async fn echo_stream(conn: quinn::Connection, total: usize) -> bool {
        let (mut send, mut recv) = match conn.open_bi().await {
            Ok(v) => v,
            Err(_) => return false,
        };
        let writer = tokio::spawn(async move {
            let chunk = vec![0x5au8; 64 * 1024];
            let mut sent = 0usize;
            while sent < total {
                let n = chunk.len().min(total - sent);
                if send.write_all(&chunk[..n]).await.is_err() {
                    return false;
                }
                sent += n;
            }
            send.finish().is_ok()
        });
        let mut got = 0usize;
        let mut buf = vec![0u8; 64 * 1024];
        while got < total {
            match recv.read(&mut buf).await {
                Ok(Some(n)) => {
                    if buf[..n].iter().any(|b| *b != 0x5a) {
                        return false;
                    }
                    got += n;
                }
                _ => return false,
            }
        }
        writer.await.unwrap_or(false) && got == total
    }

    let big = tokio::time::timeout(
        Duration::from_secs(15),
        echo_stream(client.conn.clone(), 4 * 1024 * 1024),
    )
    .await;
    assert!(
        matches!(big, Ok(true)),
        "4 MiB single-stream echo must complete"
    );

    let mut handles = Vec::new();
    for _ in 0..64 {
        let conn = client.conn.clone();
        handles.push(tokio::spawn(echo_stream(conn, 256 * 1024)));
    }
    for h in handles {
        let r = tokio::time::timeout(Duration::from_secs(15), h).await;
        assert!(
            matches!(r, Ok(Ok(true))),
            "concurrent echo streams must complete"
        );
    }
    server.shutdown();
}
