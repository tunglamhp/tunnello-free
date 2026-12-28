//! Lab.13 lane A: certificate hot reload + expiry warning on the
//! real broker (loopback only, test CA, fake base domain
//! `tunnels.test`, no ACME/DNS/token real).
//!
//! Proven here: replacing the cert/key files while the broker runs
//! swaps the serving certificate for new handshakes without a
//! restart and without dropping an already-established TLS
//! connection; broken PEM, an expired candidate, a mismatched key
//! and a wrong-SAN candidate are each rejected with the previous
//! certificate still serving and the listener alive; expiry tiers
//! surface in doctor (45/14/3), the metrics gauge and health.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use tunnello_broker::{
    now_unix_secs, start_broker, BrokerConfig, BrokerHandle, CertReloadOutcome, PublicTlsConfig,
    TlsConfig,
};

const BASE: &str = "tunnels.test";
const SLUG_HOST: &str = "shop-a.tunnels.test";

struct TestCa {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
    dir: PathBuf,
}

struct Leaf {
    der: Vec<u8>,
    cert_pem: String,
    key_pem: String,
}

impl TestCa {
    fn new(tag: &str) -> Self {
        let mut params =
            rcgen::CertificateParams::new(vec!["tunnello-lab13-test-ca".to_string()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "tunnello-cert-reload-{tag}-{}-{}",
            std::process::id(),
            tunnello_proto::generate_slug()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self { cert, key, dir }
    }

    fn leaf(&self, names: &[&str], not_before_unix: i64, not_after_unix: i64) -> Leaf {
        let mut params =
            rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        let epoch = rcgen::date_time_ymd(1970, 1, 1);
        params.not_before = epoch + Duration::from_secs(not_before_unix as u64);
        params.not_after = epoch + Duration::from_secs(not_after_unix as u64);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        Leaf {
            der: cert.der().to_vec(),
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        }
    }

    fn client_config(&self) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.der().clone()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }
}

/// Replace a file the way the ACME export hook does: write a temp
/// file in the same directory, then rename over the target.
fn replace_file(path: &PathBuf, contents: &str) {
    let tmp = path.with_extension("pem.tmp");
    std::fs::write(&tmp, contents).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

fn install_pair(tls: &TlsConfig, leaf: &Leaf) {
    replace_file(&tls.cert_pem, &leaf.cert_pem);
    replace_file(&tls.key_pem, &leaf.key_pem);
}

async fn start_https(ca: &TestCa, initial: &Leaf) -> (BrokerHandle, SocketAddr, TlsConfig) {
    start_https_interval(ca, initial, Duration::from_millis(50)).await
}

async fn start_https_interval(
    ca: &TestCa,
    initial: &Leaf,
    cert_reload_interval: Duration,
) -> (BrokerHandle, SocketAddr, TlsConfig) {
    let tls = TlsConfig {
        cert_pem: ca.dir.join("fullchain.pem"),
        key_pem: ca.dir.join("privkey.pem"),
    };
    install_pair(&tls, initial);
    let config = BrokerConfig {
        base_domain: BASE.to_string(),
        https_bind: Some("127.0.0.1:0".parse().unwrap()),
        https_tls: Some(PublicTlsConfig {
            default_cert: tls.clone(),
            custom_certs: Vec::new(),
        }),
        cert_reload_interval,
        ..BrokerConfig::default()
    };
    let broker = start_broker(config).await.expect("broker starts");
    let addr = broker.https_addr().expect("https listener");
    (broker, addr, tls)
}

/// One verified HTTPS visit; returns (peer leaf DER, HTTP response).
async fn visit(ca: &TestCa, addr: SocketAddr) -> (Vec<u8>, String) {
    let connector = tokio_rustls::TlsConnector::from(ca.client_config());
    let server_name =
        rustls::pki_types::ServerName::try_from(SLUG_HOST.to_string()).expect("server name");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let mut tls = timeout(Duration::from_secs(5), connector.connect(server_name, tcp))
        .await
        .expect("handshake timeout")
        .expect("handshake succeeds");
    let leaf_der = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| cert.as_ref().to_vec())
        .unwrap_or_default();
    let request = format!("GET / HTTP/1.1\r\nHost: {SLUG_HOST}\r\nConnection: close\r\n\r\n");
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = timeout(Duration::from_secs(5), tls.read_to_end(&mut response)).await;
    (leaf_der, String::from_utf8_lossy(&response).into_owned())
}

/// Wait until the https-default slot reaches the wanted reload
/// counts (watcher poll is 50 ms, stable-pair needs two polls).
async fn wait_reloads(broker: &BrokerHandle, ok: u64, failed: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let status = broker
            .cert_status()
            .into_iter()
            .find(|s| s.label == "https-default")
            .expect("https-default slot");
        if status.reloads_ok >= ok && status.reloads_failed >= failed {
            assert_eq!(
                (status.reloads_ok, status.reloads_failed),
                (ok, failed),
                "reload counts overshot: {status:?}"
            );
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for reloads ok={ok} failed={failed}, last {status:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_reload_swaps_and_rejections_keep_previous() {
    let ca = TestCa::new("swap");
    let now = now_unix_secs();
    let names = [BASE, "*.tunnels.test"];
    let v1 = ca.leaf(&names, now - 86_400, now + 90 * 86_400);
    let v2 = ca.leaf(&names, now - 86_400, now + 80 * 86_400);
    let v3 = ca.leaf(&names, now - 86_400, now + 70 * 86_400);
    let (broker, addr, tls) = start_https(&ca, &v1).await;

    let (leaf, response) = visit(&ca, addr).await;
    assert_eq!(leaf, v1.der, "initial certificate serves");
    assert!(response.contains("404"), "no tunnel: {response}");

    // An established TLS connection held across the reload must not
    // be dropped: handshake now (old cert), request after the swap.
    let connector = tokio_rustls::TlsConnector::from(ca.client_config());
    let server_name =
        rustls::pki_types::ServerName::try_from(SLUG_HOST.to_string()).expect("server name");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let mut held = connector
        .connect(server_name, tcp)
        .await
        .expect("held handshake");

    install_pair(&tls, &v2);
    wait_reloads(&broker, 1, 0).await;
    let (leaf, _) = visit(&ca, addr).await;
    assert_eq!(leaf, v2.der, "new handshakes use the renewed certificate");

    held.write_all(
        format!("GET / HTTP/1.1\r\nHost: {SLUG_HOST}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .expect("held connection still writable after reload");
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), held.read_to_end(&mut response))
        .await
        .expect("held connection answers")
        .expect("held connection read");
    assert!(
        String::from_utf8_lossy(&response).contains("404"),
        "held connection served after reload: {}",
        String::from_utf8_lossy(&response)
    );

    // 1) Broken PEM.
    replace_file(
        &tls.cert_pem,
        "-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n",
    );
    wait_reloads(&broker, 1, 1).await;
    let (leaf, _) = visit(&ca, addr).await;
    assert_eq!(leaf, v2.der, "broken PEM keeps previous certificate");

    // 2) Expired candidate (valid pair, wrong time).
    let expired = ca.leaf(&names, now - 10 * 86_400, now - 86_400);
    install_pair(&tls, &expired);
    wait_reloads(&broker, 1, 2).await;
    let (leaf, _) = visit(&ca, addr).await;
    assert_eq!(leaf, v2.der, "expired candidate keeps previous certificate");

    // 3) Mismatched key (v3 cert + v2 key).
    replace_file(&tls.cert_pem, &v3.cert_pem);
    replace_file(&tls.key_pem, &v2.key_pem);
    wait_reloads(&broker, 1, 3).await;
    let (leaf, _) = visit(&ca, addr).await;
    assert_eq!(leaf, v2.der, "mismatched key keeps previous certificate");

    // 4) Wrong SAN candidate (valid pair for another name).
    let wrong_san = ca.leaf(
        &["other.test", "*.other.test"],
        now - 86_400,
        now + 60 * 86_400,
    );
    install_pair(&tls, &wrong_san);
    wait_reloads(&broker, 1, 4).await;
    let (leaf, _) = visit(&ca, addr).await;
    assert_eq!(
        leaf, v2.der,
        "wrong-SAN candidate keeps previous certificate"
    );

    // Doctor names the rejected reload while the old cert serves.
    let report = broker.doctor_report();
    let cert = report.check("cert").expect("cert check");
    assert!(
        cert.detail.contains("reload failed"),
        "doctor detail: {}",
        cert.detail
    );
    let snapshot = broker.metrics_snapshot();
    assert_eq!(snapshot.cert_reloads_ok, 1);
    assert_eq!(snapshot.cert_reloads_failed, 4);

    // 5) A good renewal after failures swaps in and clears the error.
    install_pair(&tls, &v3);
    wait_reloads(&broker, 2, 4).await;
    let (leaf, _) = visit(&ca, addr).await;
    assert_eq!(leaf, v3.der, "recovery renewal serves");
    let status = broker
        .cert_status()
        .into_iter()
        .find(|s| s.label == "https-default")
        .unwrap();
    assert_eq!(status.last_reload_error, None);
    assert_eq!(broker.metrics_snapshot().cert_reloads_ok, 2);

    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expiry_tiers_surface_in_doctor_metrics_health() {
    let ca = TestCa::new("expiry");
    let now = now_unix_secs();
    let names = [BASE, "*.tunnels.test"];

    // 10 days left: doctor Fail (<14), health Warn (still serving),
    // gauge ≈ 10 days.
    let soon = ca.leaf(&names, now - 86_400, now + 10 * 86_400);
    let (broker, _addr, _tls) = start_https(&ca, &soon).await;
    let report = broker.doctor_report();
    let cert = report.check("cert").expect("cert check");
    assert_eq!(cert.status, tunnello_obs::doctor::CheckStatus::Fail);
    assert!(
        cert.detail.contains("renewal is overdue"),
        "{}",
        cert.detail
    );
    let gauge = broker
        .metrics_snapshot()
        .cert_expiry_seconds
        .expect("cert expiry gauge set");
    assert!(
        (9 * 86_400..=10 * 86_400).contains(&gauge),
        "gauge {gauge} not ~10 days"
    );
    assert_eq!(broker.health_body().checks.get("cert"), Some(&"warn"));
    broker.shutdown().await;

    // 90 days left: doctor Pass, health Pass.
    let fresh = ca.leaf(&names, now - 86_400, now + 90 * 86_400);
    let (broker, _addr, _tls) = start_https(&ca, &fresh).await;
    let report = broker.doctor_report();
    assert_eq!(
        report.check("cert").unwrap().status,
        tunnello_obs::doctor::CheckStatus::Pass
    );
    assert_eq!(broker.health_body().checks.get("cert"), Some(&"pass"));
    broker.shutdown().await;
}

/// Lab.14 lane A: explicit reload (the SIGHUP path) with the poll
/// watcher disabled, so only the explicit trigger can swap. Ack =
/// report outcome + generation + metrics; rejection keeps the old
/// certificate and the held connection; an unchanged signal is a
/// terminal no-op, not a counted attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_reload_now_acks_generation_and_fails_closed() {
    let ca = TestCa::new("sighup");
    let now = now_unix_secs();
    let names = [BASE, "*.tunnels.test"];
    let v1 = ca.leaf(&names, now - 86_400, now + 90 * 86_400);
    let v2 = ca.leaf(&names, now - 86_400, now + 80 * 86_400);
    let v3 = ca.leaf(&names, now - 86_400, now + 70 * 86_400);
    let (broker, addr, tls) = start_https_interval(&ca, &v1, Duration::ZERO).await;

    let status = broker.cert_status().remove(0);
    assert_eq!(status.generation, 1, "startup generation");
    assert_eq!(status.last_reload_attempt_unix, None);
    assert_eq!(broker.metrics_snapshot().cert_generation, Some(1));

    // Held connection across the explicit reload.
    let connector = tokio_rustls::TlsConnector::from(ca.client_config());
    let server_name =
        rustls::pki_types::ServerName::try_from(SLUG_HOST.to_string()).expect("server name");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let mut held = connector
        .connect(server_name, tcp)
        .await
        .expect("held handshake");

    // New files alone change nothing: poll is off.
    install_pair(&tls, &v2);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (leaf, _) = visit(&ca, addr).await;
    assert_eq!(leaf, v1.der, "no poll, no swap before the signal");

    let report = broker.reload_certs_now();
    assert_eq!(report.slots.len(), 1);
    assert_eq!(report.slots[0].label, "https-default");
    assert_eq!(report.slots[0].outcome, CertReloadOutcome::Reloaded);
    assert_eq!(report.slots[0].generation, 2);
    assert_eq!(report.slots[0].error, None);
    let (leaf, _) = visit(&ca, addr).await;
    assert_eq!(leaf, v2.der, "explicit reload swaps immediately");
    held.write_all(
        format!("GET / HTTP/1.1\r\nHost: {SLUG_HOST}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .expect("held connection still writable");
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), held.read_to_end(&mut response))
        .await
        .expect("held connection answers")
        .expect("held connection read");
    assert!(String::from_utf8_lossy(&response).contains("404"));

    // Signal again with unchanged files: terminal ack, no counting.
    let report = broker.reload_certs_now();
    assert_eq!(report.slots[0].outcome, CertReloadOutcome::Unchanged);
    assert_eq!(report.slots[0].generation, 2);
    let snapshot = broker.metrics_snapshot();
    assert_eq!(snapshot.cert_generation, Some(2));
    assert_eq!(snapshot.cert_reloads_ok, 1);
    assert_eq!(snapshot.cert_reloads_failed, 0);

    // Broken candidate: rejected ack, old cert keeps serving, and a
    // repeat signal on the same bad files is counted again (each
    // explicit signal gets its own terminal ack).
    replace_file(
        &tls.cert_pem,
        "-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n",
    );
    for expected_failed in [1, 2] {
        let report = broker.reload_certs_now();
        assert_eq!(report.slots[0].outcome, CertReloadOutcome::Rejected);
        assert_eq!(report.slots[0].generation, 2, "generation must not move");
        assert!(report.slots[0].error.is_some(), "ack carries the reason");
        assert_eq!(
            broker.metrics_snapshot().cert_reloads_failed,
            expected_failed
        );
        let (leaf, _) = visit(&ca, addr).await;
        assert_eq!(leaf, v2.der, "rejection keeps previous certificate");
    }
    let status = broker.cert_status().remove(0);
    assert!(status.last_reload_attempt_unix.is_some());
    assert!(status.last_reload_error.is_some());
    let cert = broker.doctor_report().check("cert").unwrap().clone();
    assert!(cert.detail.contains("reload failed"), "{}", cert.detail);

    // Rolling the files back to exactly the serving pair clears the
    // error with an unchanged ack; a good renewal then swaps.
    install_pair(&tls, &v2);
    let report = broker.reload_certs_now();
    assert_eq!(report.slots[0].outcome, CertReloadOutcome::Unchanged);
    assert_eq!(broker.cert_status().remove(0).last_reload_error, None);
    install_pair(&tls, &v3);
    let report = broker.reload_certs_now();
    assert_eq!(report.slots[0].outcome, CertReloadOutcome::Reloaded);
    assert_eq!(report.slots[0].generation, 3);
    let (leaf, _) = visit(&ca, addr).await;
    assert_eq!(leaf, v3.der);
    assert_eq!(broker.metrics_snapshot().cert_generation, Some(3));

    broker.shutdown().await;
}

/// Lab.14 lane A, real process: SIGHUP to a running `tunnello-broker
/// serve` (default 30 s poll) reloads immediately and acks in the
/// log with the new generation; a broken candidate acks `rejected`
/// and the previous certificate keeps serving. Loopback, test CA,
/// throwaway token, no real secret.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sighup_reloads_real_broker_process_and_acks_in_log() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let ca = TestCa::new("sighup-proc");
    let now = now_unix_secs();
    let names = [BASE, "*.tunnels.test"];
    let v1 = ca.leaf(&names, now - 86_400, now + 90 * 86_400);
    let v2 = ca.leaf(&names, now - 86_400, now + 80 * 86_400);
    let tls = TlsConfig {
        cert_pem: ca.dir.join("fullchain.pem"),
        key_pem: ca.dir.join("privkey.pem"),
    };
    install_pair(&tls, &v1);
    let db = ca.dir.join("store.db");
    let bin = env!("CARGO_BIN_EXE_tunnello-broker");
    let created = Command::new(bin)
        .args([
            "token",
            "create",
            "--db",
            db.to_str().unwrap(),
            "--slug",
            "shop-a",
        ])
        .output()
        .expect("token create runs");
    assert!(
        created.status.success(),
        "token create: {}",
        String::from_utf8_lossy(&created.stderr)
    );

    #[allow(clippy::zombie_processes)] // killed + waited below
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--db",
            db.to_str().unwrap(),
            "--ws-bind",
            "127.0.0.1:0",
            "--http-bind",
            "127.0.0.1:0",
            "--base-domain",
            BASE,
            "--https-bind",
            "127.0.0.1:0",
            "--https-tls-cert",
            tls.cert_pem.to_str().unwrap(),
            "--https-tls-key",
            tls.key_pem.to_str().unwrap(),
            "--slug-freeze-days",
            "1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn broker");
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let wait_line = |rx: &std::sync::mpsc::Receiver<String>, needle: &str| -> String {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!remaining.is_zero(), "timed out waiting for {needle:?}");
            match rx.recv_timeout(remaining) {
                Ok(line) if line.contains(needle) => return line,
                Ok(_) => continue,
                Err(e) => panic!("broker log closed waiting for {needle:?}: {e}"),
            }
        }
    };
    let bind_line = wait_line(&rx, "https=");
    let https_addr: SocketAddr = bind_line
        .split_whitespace()
        .find_map(|part| part.strip_prefix("https="))
        .expect("https addr in bind line")
        .parse()
        .expect("https addr parses");
    let (leaf, _) = visit(&ca, https_addr).await;
    assert_eq!(leaf, v1.der, "v1 serves at startup");

    let sighup = |child: &std::process::Child| {
        let status = Command::new("kill")
            .args(["-HUP", &child.id().to_string()])
            .status()
            .expect("kill runs");
        assert!(status.success(), "kill -HUP failed");
    };

    // Export v2 and signal at once: the ack must land far inside the
    // default 30 s poll window (15 s log deadline proves the point,
    // the swap itself is checked by handshake).
    install_pair(&tls, &v2);
    sighup(&child);
    let ack = wait_line(&rx, "SIGHUP cert reload ack");
    assert!(
        ack.contains("https-default=reloaded generation=2"),
        "ack: {ack}"
    );
    let (leaf, _) = visit(&ca, https_addr).await;
    assert_eq!(leaf, v2.der, "SIGHUP swapped the serving certificate");

    // Broken candidate: rejected ack, same generation, old cert up,
    // process alive (SIGHUP must never terminate the broker).
    replace_file(
        &tls.cert_pem,
        "-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n",
    );
    sighup(&child);
    let ack = wait_line(&rx, "SIGHUP cert reload ack");
    assert!(
        ack.contains("https-default=rejected generation=2"),
        "ack: {ack}"
    );
    assert!(child.try_wait().unwrap().is_none(), "broker still running");
    let (leaf, _) = visit(&ca, https_addr).await;
    assert_eq!(leaf, v2.der, "rejected SIGHUP keeps previous certificate");

    // Unchanged signal acks as unchanged.
    install_pair(&tls, &v2);
    sighup(&child);
    let ack = wait_line(&rx, "SIGHUP cert reload ack");
    assert!(
        ack.contains("https-default=unchanged generation=2"),
        "ack: {ack}"
    );

    child.kill().unwrap();
    child.wait().unwrap();
}
