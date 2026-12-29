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
    hash_admin_password, now_unix_secs, start_broker, txt_record_name, txt_record_value,
    BrokerConfig, BrokerHandle, CertReloadOutcome, CustomDomainTlsConfig, DashboardConfig,
    DomainStatus, NewToken, PublicTlsConfig, StaticResolver, TlsConfig, TokenStore, TunnelKind,
    VerificationMethod,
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

/// Install a cert/key pair the careful-hook way (lab.23): write
/// both temp files first, then rename back to back, so the
/// intermediate cert-new/key-old window is two adjacent renames
/// rather than a whole file write. The watcher additionally
/// requires the candidate to stay unchanged across two polls
/// spanning its minimum stable window before counting an attempt,
/// so a scheduling stall between the renames (the ARM64/qemu flake
/// this fixes) cannot be counted as a mismatched-pair rejection.
fn install_files(tls: &TlsConfig, cert_pem: &str, key_pem: &str) {
    let cert_tmp = tls.cert_pem.with_extension("pem.tmp");
    let key_tmp = tls.key_pem.with_extension("pem.tmp");
    std::fs::write(&cert_tmp, cert_pem).unwrap();
    std::fs::write(&key_tmp, key_pem).unwrap();
    std::fs::rename(&cert_tmp, &tls.cert_pem).unwrap();
    std::fs::rename(&key_tmp, &tls.key_pem).unwrap();
}

fn install_pair(tls: &TlsConfig, leaf: &Leaf) {
    install_files(tls, &leaf.cert_pem, &leaf.key_pem);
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
/// counts (watcher poll is 50 ms; a candidate must stay unchanged
/// across two polls spanning the watcher's 2 s minimum stable
/// window, lab.23, so each transition takes ~2 s by design).
async fn wait_reloads(broker: &BrokerHandle, ok: u64, failed: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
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
    install_files(&tls, &v3.cert_pem, &v2.key_pem);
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
// ---------------------------------------------------------------------------
// Lab.14 lane B: per-slot independence on one broker carrying every
// slot at once (ws, https-default, https-custom ×2 tenants, admin).
// Breaking or renewing one slot's files while the broker runs must
// never disturb the others; a parent-wildcard candidate and a sibling
// tenant's exact certificate are both rejected for a custom slot
// (fail-closed tenant scoping, see cert_watch module docs); reload
// errors never contain the operator's file paths.
// ---------------------------------------------------------------------------

const CUSTOM_A: &str = "shop-a.example.com";
const CUSTOM_B: &str = "shop-b.example.com";
const WS_HOST: &str = "ws.tunnels.test";
const ADMIN_HOST: &str = "admin.tunnels.test";

// cert_status() order is the slot load order in start_broker:
// ws, https-default, https-custom (config order), admin. Since
// lab.17 lane B the two custom slots are told apart by their
// configuration-order index label (https-custom-0 / -1); no
// hostname is ever exposed.
const SLOT_WS: usize = 0;
const SLOT_DEFAULT: usize = 1;
const SLOT_CUSTOM_A: usize = 2;
const SLOT_CUSTOM_B: usize = 3;
const SLOT_ADMIN: usize = 4;

fn slot_tls(ca: &TestCa, name: &str) -> TlsConfig {
    TlsConfig {
        cert_pem: ca.dir.join(format!("{name}-cert.pem")),
        key_pem: ca.dir.join(format!("{name}-key.pem")),
    }
}

/// TLS handshake to `addr` with SNI/verification name `name`; returns
/// the peer leaf DER. No HTTP request: the ws listener would wait
/// for an upgrade, and the leaf is the evidence that matters here.
async fn handshake_leaf(ca: &TestCa, addr: SocketAddr, name: &str) -> Vec<u8> {
    let connector = tokio_rustls::TlsConnector::from(ca.client_config());
    let server_name =
        rustls::pki_types::ServerName::try_from(name.to_string()).expect("server name");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let tls = timeout(Duration::from_secs(5), connector.connect(server_name, tcp))
        .await
        .expect("handshake timeout")
        .expect("handshake succeeds");
    tls.get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| cert.as_ref().to_vec())
        .unwrap_or_default()
}

async fn wait_slot(broker: &BrokerHandle, slot: usize, ok: u64, failed: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let status = broker.cert_status()[slot].clone();
        if status.reloads_ok >= ok && status.reloads_failed >= failed {
            assert_eq!(
                (status.reloads_ok, status.reloads_failed),
                (ok, failed),
                "slot {slot} ({}) reload counts overshot: {status:?}",
                status.label
            );
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting slot {slot} ok={ok} failed={failed}, last {status:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn assert_counts(broker: &BrokerHandle, expected: [(u64, u64); 5]) {
    let statuses = broker.cert_status();
    assert_eq!(statuses.len(), 5, "five slots: {statuses:?}");
    for (slot, (ok, failed)) in expected.iter().enumerate() {
        assert_eq!(
            (statuses[slot].reloads_ok, statuses[slot].reloads_failed),
            (*ok, *failed),
            "slot {slot} ({}) counts",
            statuses[slot].label
        );
    }
}

fn assert_error_path_free(broker: &BrokerHandle, slot: usize, ca: &TestCa) {
    let status = broker.cert_status()[slot].clone();
    let error = status
        .last_reload_error
        .unwrap_or_else(|| panic!("slot {slot} must record a reload error"));
    let dir = ca.dir.to_string_lossy().into_owned();
    assert!(
        !error.contains(&dir) && !error.contains(".pem"),
        "slot {slot} reload error leaks a path: {error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_slot_reload_independence_and_cross_tenant_rejection() {
    let ca = TestCa::new("slots");
    let now = now_unix_secs();
    let leaf = |names: &[&str], days: i64| ca.leaf(names, now - 86_400, now + days * 86_400);

    let ws_tls = slot_tls(&ca, "ws");
    let default_tls = slot_tls(&ca, "default");
    let custom_a_tls = slot_tls(&ca, "custom-a");
    let custom_b_tls = slot_tls(&ca, "custom-b");
    let admin_tls = slot_tls(&ca, "admin");

    let ws_v1 = leaf(&[WS_HOST], 90);
    let ws_v2 = leaf(&[WS_HOST], 80);
    let default_v1 = leaf(&[BASE, "*.tunnels.test"], 90);
    let default_v2 = leaf(&[BASE, "*.tunnels.test"], 80);
    let a_v1 = leaf(&[CUSTOM_A], 90);
    let a_v2 = leaf(&[CUSTOM_A], 70);
    let b_v1 = leaf(&[CUSTOM_B], 85);
    let b_v2 = leaf(&[CUSTOM_B], 65);
    let admin_v1 = leaf(&[ADMIN_HOST], 90);
    let admin_v2 = leaf(&[ADMIN_HOST], 80);
    install_pair(&ws_tls, &ws_v1);
    install_pair(&default_tls, &default_v1);
    install_pair(&custom_a_tls, &a_v1);
    install_pair(&custom_b_tls, &b_v1);
    install_pair(&admin_tls, &admin_v1);

    // Two tenants with verified custom domains (mock resolver, the
    // sni_matrix fixture shape) so both custom slots are routable.
    let store = TokenStore::open_in_memory().expect("store");
    let (token_a, _raw_a) = store
        .create_token(NewToken {
            tenant: Some("DEMO khách A".into()),
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .expect("token A");
    let (token_b, _raw_b) = store
        .create_token(NewToken {
            tenant: Some("DEMO khách B".into()),
            slug: Some("shop-b".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .expect("token B");
    let resolver = Arc::new(StaticResolver::new());
    let mut dashboard = DashboardConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        hash_admin_password("lab14-lane-b-test-password").unwrap(),
    );
    dashboard.tls = Some(admin_tls.clone());
    let config = BrokerConfig {
        base_domain: BASE.to_string(),
        tls: Some(ws_tls.clone()),
        tokens: vec![token_a.clone(), token_b.clone()],
        store: Some(store.clone()),
        dns_resolver: Some(resolver.clone()),
        https_bind: Some("127.0.0.1:0".parse().unwrap()),
        https_tls: Some(PublicTlsConfig {
            default_cert: default_tls.clone(),
            custom_certs: vec![
                CustomDomainTlsConfig {
                    domain: CUSTOM_A.to_string(),
                    tls: custom_a_tls.clone(),
                },
                CustomDomainTlsConfig {
                    domain: CUSTOM_B.to_string(),
                    tls: custom_b_tls.clone(),
                },
            ],
        }),
        dashboard: Some(dashboard),
        cert_reload_interval: Duration::from_millis(50),
        ..BrokerConfig::default()
    };
    let broker = start_broker(config).await.expect("broker starts");
    for (token_id, domain) in [(&token_a.id, CUSTOM_A), (&token_b.id, CUSTOM_B)] {
        let row = broker
            .register_domain(token_id, domain, VerificationMethod::Txt)
            .expect("register");
        resolver.set_txt(
            &txt_record_name(domain),
            vec![txt_record_value(&row.challenge)],
        );
        let row = broker.verify_domain(token_id, domain).expect("verify");
        assert_eq!(row.status, DomainStatus::Verified);
    }
    let ws_addr = broker.ws_addr();
    let https_addr = broker.https_addr().expect("https listener");
    let admin_addr = broker.admin_addr().expect("admin listener");

    let labels: Vec<String> = broker
        .cert_status()
        .iter()
        .map(|s| s.label.clone())
        .collect();
    assert_eq!(
        labels,
        [
            "ws",
            "https-default",
            "https-custom-0",
            "https-custom-1",
            "admin"
        ]
    );
    assert_counts(&broker, [(0, 0); 5]);
    assert_eq!(handshake_leaf(&ca, ws_addr, WS_HOST).await, ws_v1.der);
    assert_eq!(
        handshake_leaf(&ca, https_addr, SLUG_HOST).await,
        default_v1.der
    );
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_A).await, a_v1.der);
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_B).await, b_v1.der);
    assert_eq!(
        handshake_leaf(&ca, admin_addr, ADMIN_HOST).await,
        admin_v1.der
    );

    // 1) Break ws only: ws keeps v1, every other slot untouched.
    replace_file(
        &ws_tls.cert_pem,
        "-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n",
    );
    wait_slot(&broker, SLOT_WS, 0, 1).await;
    assert_error_path_free(&broker, SLOT_WS, &ca);
    assert_counts(&broker, [(0, 1), (0, 0), (0, 0), (0, 0), (0, 0)]);
    assert_eq!(handshake_leaf(&ca, ws_addr, WS_HOST).await, ws_v1.der);
    assert_eq!(
        handshake_leaf(&ca, admin_addr, ADMIN_HOST).await,
        admin_v1.der
    );
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_A).await, a_v1.der);

    // Renew ws only.
    install_pair(&ws_tls, &ws_v2);
    wait_slot(&broker, SLOT_WS, 1, 1).await;
    assert_eq!(handshake_leaf(&ca, ws_addr, WS_HOST).await, ws_v2.der);
    assert_eq!(
        handshake_leaf(&ca, https_addr, SLUG_HOST).await,
        default_v1.der
    );
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_B).await, b_v1.der);

    // 2) Expired admin candidate: admin keeps v1, ws stays on v2.
    let admin_expired = ca.leaf(&[ADMIN_HOST], now - 10 * 86_400, now - 86_400);
    install_pair(&admin_tls, &admin_expired);
    wait_slot(&broker, SLOT_ADMIN, 0, 1).await;
    assert_counts(&broker, [(1, 1), (0, 0), (0, 0), (0, 0), (0, 1)]);
    assert_eq!(
        handshake_leaf(&ca, admin_addr, ADMIN_HOST).await,
        admin_v1.der
    );
    assert_eq!(handshake_leaf(&ca, ws_addr, WS_HOST).await, ws_v2.der);
    install_pair(&admin_tls, &admin_v2);
    wait_slot(&broker, SLOT_ADMIN, 1, 1).await;
    assert_eq!(
        handshake_leaf(&ca, admin_addr, ADMIN_HOST).await,
        admin_v2.der
    );
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_A).await, a_v1.der);

    // 3) Custom A: a parent-wildcard pair is rejected (fail-closed
    // tenant scoping) and so is tenant B's exact pair installed into
    // A's slot; A keeps v1 and B is never disturbed.
    let wildcard = leaf(&["*.example.com"], 60);
    install_pair(&custom_a_tls, &wildcard);
    wait_slot(&broker, SLOT_CUSTOM_A, 0, 1).await;
    assert_error_path_free(&broker, SLOT_CUSTOM_A, &ca);
    let error = broker.cert_status()[SLOT_CUSTOM_A]
        .last_reload_error
        .clone()
        .unwrap();
    assert!(
        error.contains("SAN"),
        "wildcard rejection names SAN: {error}"
    );
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_A).await, a_v1.der);
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_B).await, b_v1.der);

    install_pair(&custom_a_tls, &b_v1);
    wait_slot(&broker, SLOT_CUSTOM_A, 0, 2).await;
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_A).await, a_v1.der);
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_B).await, b_v1.der);
    assert_counts(&broker, [(1, 1), (0, 0), (0, 2), (0, 0), (1, 1)]);

    // Renew A with its own exact pair: A moves, B/default stay.
    install_pair(&custom_a_tls, &a_v2);
    wait_slot(&broker, SLOT_CUSTOM_A, 1, 2).await;
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_A).await, a_v2.der);
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_B).await, b_v1.der);
    assert_eq!(
        handshake_leaf(&ca, https_addr, SLUG_HOST).await,
        default_v1.der
    );

    // 4) Custom B mismatched key (B cert + A key): B keeps v1, A on v2.
    install_files(&custom_b_tls, &b_v2.cert_pem, &a_v2.key_pem);
    wait_slot(&broker, SLOT_CUSTOM_B, 0, 1).await;
    assert_error_path_free(&broker, SLOT_CUSTOM_B, &ca);
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_B).await, b_v1.der);
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_A).await, a_v2.der);
    install_pair(&custom_b_tls, &b_v2);
    wait_slot(&broker, SLOT_CUSTOM_B, 1, 1).await;
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_B).await, b_v2.der);
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_A).await, a_v2.der);

    // 5) ws cert file deleted mid-run: counted once, error carries
    // no path, ws keeps serving v2; restoring the exact serving
    // pair clears the error without a spurious reload count.
    std::fs::remove_file(&ws_tls.cert_pem).unwrap();
    wait_slot(&broker, SLOT_WS, 1, 2).await;
    assert_error_path_free(&broker, SLOT_WS, &ca);
    let error = broker.cert_status()[SLOT_WS]
        .last_reload_error
        .clone()
        .unwrap();
    assert!(
        error.contains("cannot read cert file"),
        "missing-file error is a fixed category: {error}"
    );
    assert_eq!(handshake_leaf(&ca, ws_addr, WS_HOST).await, ws_v2.der);
    assert_eq!(
        handshake_leaf(&ca, admin_addr, ADMIN_HOST).await,
        admin_v2.der
    );
    install_pair(&ws_tls, &ws_v2);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while broker.cert_status()[SLOT_WS].last_reload_error.is_some() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "restoring the serving pair must clear the ws reload error"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_counts(&broker, [(1, 2), (0, 0), (1, 2), (1, 1), (1, 1)]);

    // 6) Break https-default last: customs/ws/admin keep serving,
    // then the default renews alone.
    replace_file(
        &default_tls.key_pem,
        "-----BEGIN PRIVATE KEY-----\nnot-base64!!\n-----END PRIVATE KEY-----\n",
    );
    wait_slot(&broker, SLOT_DEFAULT, 0, 1).await;
    assert_error_path_free(&broker, SLOT_DEFAULT, &ca);
    assert_eq!(
        handshake_leaf(&ca, https_addr, SLUG_HOST).await,
        default_v1.der
    );
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_A).await, a_v2.der);
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_B).await, b_v2.der);
    assert_eq!(handshake_leaf(&ca, ws_addr, WS_HOST).await, ws_v2.der);
    install_pair(&default_tls, &default_v2);
    wait_slot(&broker, SLOT_DEFAULT, 1, 1).await;
    assert_eq!(
        handshake_leaf(&ca, https_addr, SLUG_HOST).await,
        default_v2.der
    );
    assert_eq!(handshake_leaf(&ca, https_addr, CUSTOM_A).await, a_v2.der);

    assert_counts(&broker, [(1, 2), (1, 1), (1, 2), (1, 1), (1, 1)]);
    let snapshot = broker.metrics_snapshot();
    assert_eq!(snapshot.cert_reloads_ok, 5);
    assert_eq!(snapshot.cert_reloads_failed, 7);
    // Per-slot generation gauge (lab.17 lane B): every slot swapped
    // exactly once, custom slots distinguished by index, and the
    // aggregate gauge remains the sum for the export hook.
    let slot_generations: Vec<(&str, u64)> = snapshot
        .cert_slot_generations
        .iter()
        .map(|s| (s.slot.as_str(), s.generation))
        .collect();
    assert_eq!(
        slot_generations,
        [
            ("ws", 2),
            ("https-default", 2),
            ("https-custom-0", 2),
            ("https-custom-1", 2),
            ("admin", 2)
        ]
    );
    assert_eq!(snapshot.cert_generation, Some(10));
    assert!(
        broker
            .cert_status()
            .iter()
            .all(|s| s.last_reload_error.is_none()),
        "all slots recovered: {:?}",
        broker.cert_status()
    );

    broker.shutdown().await;
}

/// Lab.15 lane A: cert/key PEM reads are size-capped fail-closed
/// (cert 256 KiB, key 64 KiB). An oversized candidate — even one
/// whose PEM prefix is a perfectly valid renewal — is rejected
/// from the bounded read alone, the previous certificate keeps
/// serving (generation does not move), and the recorded error is
/// the fixed size-limit category with no path or file content.
/// A valid pair padded well under the caps still swaps in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_cert_and_key_rejected_previous_keeps_serving() {
    // Caps pinned here on purpose: changing them is a deliberate
    // operator-visible decision, not a silent drift.
    const CERT_CAP: usize = 256 * 1024;
    const KEY_CAP: usize = 64 * 1024;
    let marker = "OVERSIZE-PADDING-MARKER";
    fn pad_to(pem: &str, marker: &str, target: usize) -> String {
        let mut out = pem.to_string();
        while out.len() < target {
            out.push_str(&format!("# {marker} padding\n"));
        }
        out
    }

    let ca = TestCa::new("oversize");
    let now = now_unix_secs();
    let names = [BASE, "*.tunnels.test"];
    let v1 = ca.leaf(&names, now - 86_400, now + 90 * 86_400);
    let v2 = ca.leaf(&names, now - 86_400, now + 80 * 86_400);
    let (broker, addr, tls) = start_https(&ca, &v1).await;
    let (leaf, _) = visit(&ca, addr).await;
    assert_eq!(leaf, v1.der, "initial certificate serves");

    let status = |broker: &BrokerHandle| {
        broker
            .cert_status()
            .into_iter()
            .find(|s| s.label == "https-default")
            .expect("https-default slot")
    };

    // 1) Valid v2 cert padded past the cert cap + matching v2 key:
    // rejected on size alone, v1 keeps serving, no swap.
    install_files(
        &tls,
        &pad_to(&v2.cert_pem, marker, CERT_CAP + 1),
        &v2.key_pem,
    );
    wait_reloads(&broker, 0, 1).await;
    let (leaf, _) = visit(&ca, addr).await;
    assert_eq!(leaf, v1.der, "oversized cert keeps previous certificate");
    let st = status(&broker);
    assert_eq!(st.generation, 1, "no swap on oversized cert: {st:?}");
    let err = st.last_reload_error.clone().expect("rejection recorded");
    assert!(err.contains("cert file exceeds size limit"), "{err}");
    assert!(!err.contains(marker), "file content leaked: {err}");
    assert!(
        !err.contains(&*ca.dir.to_string_lossy()),
        "path leaked: {err}"
    );
    assert!(!err.contains(".pem"), "path leaked: {err}");

    // 2) Plain v2 cert + valid v2 key padded past the (tighter)
    // key cap: rejected on size alone, v1 still serving.
    install_files(
        &tls,
        &v2.cert_pem,
        &pad_to(&v2.key_pem, marker, KEY_CAP + 1),
    );
    wait_reloads(&broker, 0, 2).await;
    let (leaf, _) = visit(&ca, addr).await;
    assert_eq!(leaf, v1.der, "oversized key keeps previous certificate");
    let st = status(&broker);
    assert_eq!(st.generation, 1, "no swap on oversized key: {st:?}");
    let err = st.last_reload_error.clone().expect("rejection recorded");
    assert!(err.contains("key file exceeds size limit"), "{err}");
    assert!(!err.contains(marker), "file content leaked: {err}");
    assert!(!err.contains(".pem"), "path leaked: {err}");

    // 3) The same v2 pair padded well under both caps (cert
    // ~100 KiB, key ~10 KiB — far above a real fullchain/key)
    // loads and swaps normally, clearing the error.
    install_files(
        &tls,
        &pad_to(&v2.cert_pem, marker, 100 * 1024),
        &pad_to(&v2.key_pem, marker, 10 * 1024),
    );
    wait_reloads(&broker, 1, 2).await;
    let (leaf, _) = visit(&ca, addr).await;
    assert_eq!(leaf, v2.der, "valid pair under the caps swaps in");
    let st = status(&broker);
    assert_eq!(st.generation, 2, "exactly one swap: {st:?}");
    assert_eq!(st.last_reload_error, None);
    let snapshot = broker.metrics_snapshot();
    assert_eq!(snapshot.cert_reloads_ok, 1);
    assert_eq!(snapshot.cert_reloads_failed, 2);

    broker.shutdown().await;
}

/// Lab.17 lane B: ws/admin slots with operator-configured expected
/// names check SAN on reload. A wrong-SAN candidate is rejected
/// fail-closed (previous certificate keeps serving, generation
/// does not move, per-slot gauge does not move) on the explicit
/// SIGHUP path; exact and single-label-wildcard SANs covering the
/// expected name swap in. Expected names without the slot's TLS
/// pair, or malformed names, refuse startup instead of silently
/// doing nothing or rejecting every renewal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_admin_expected_names_san_check_fails_closed() {
    let ca = TestCa::new("ws-admin-san");
    let now = now_unix_secs();
    let leaf = |names: &[&str], days: i64| ca.leaf(names, now - 86_400, now + days * 86_400);

    let ws_tls = slot_tls(&ca, "ws-san");
    let admin_tls = slot_tls(&ca, "admin-san");
    let ws_v1 = leaf(&[WS_HOST], 90);
    let admin_v1 = leaf(&[ADMIN_HOST], 90);
    install_pair(&ws_tls, &ws_v1);
    install_pair(&admin_tls, &admin_v1);

    let mut dashboard = DashboardConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        hash_admin_password("lab17-lane-b-test-password").unwrap(),
    );
    dashboard.tls = Some(admin_tls.clone());
    dashboard.tls_expected_names = vec![ADMIN_HOST.to_string()];
    let config = BrokerConfig {
        base_domain: BASE.to_string(),
        tls: Some(ws_tls.clone()),
        // Case + trailing dot must normalise to the expected name.
        ws_tls_expected_names: vec!["WS.Tunnels.Test.".to_string()],
        dashboard: Some(dashboard),
        cert_reload_interval: Duration::ZERO,
        ..BrokerConfig::default()
    };
    let broker = start_broker(config).await.expect("broker starts");
    let ws_addr = broker.ws_addr();
    let admin_addr = broker.admin_addr().expect("admin listener");
    assert_eq!(handshake_leaf(&ca, ws_addr, WS_HOST).await, ws_v1.der);
    assert_eq!(
        handshake_leaf(&ca, admin_addr, ADMIN_HOST).await,
        admin_v1.der
    );
    let slot_generations = |broker: &BrokerHandle| {
        broker
            .metrics_snapshot()
            .cert_slot_generations
            .iter()
            .map(|s| (s.slot.clone(), s.generation))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        slot_generations(&broker),
        [("ws".to_string(), 1), ("admin".to_string(), 1)]
    );

    // 1) Wrong-SAN ws candidate: rejected, ws keeps v1 at
    // generation 1, admin untouched.
    let ws_wrong = leaf(&["other.tunnels.test"], 80);
    install_pair(&ws_tls, &ws_wrong);
    let report = broker.reload_certs_now();
    assert_eq!(report.slots.len(), 2);
    assert_eq!(report.slots[0].label, "ws");
    assert_eq!(report.slots[0].outcome, CertReloadOutcome::Rejected);
    assert_eq!(report.slots[0].generation, 1, "generation must not move");
    let error = report.slots[0].error.clone().expect("rejection reason");
    assert!(error.contains("SAN"), "rejection names SAN: {error}");
    assert!(
        !error.contains("other.tunnels.test") && !error.contains(WS_HOST),
        "error must not carry hostnames: {error}"
    );
    assert_eq!(report.slots[1].label, "admin");
    assert_eq!(report.slots[1].outcome, CertReloadOutcome::Unchanged);
    assert_eq!(handshake_leaf(&ca, ws_addr, WS_HOST).await, ws_v1.der);
    assert_eq!(
        slot_generations(&broker),
        [("ws".to_string(), 1), ("admin".to_string(), 1)],
        "per-slot gauge must not move on rejection"
    );

    // 2) Single-label wildcard covering the ws expected name swaps
    // in (TLS client validation), generation 2.
    let ws_wildcard = leaf(&["*.tunnels.test"], 80);
    install_pair(&ws_tls, &ws_wildcard);
    let report = broker.reload_certs_now();
    assert_eq!(report.slots[0].outcome, CertReloadOutcome::Reloaded);
    assert_eq!(report.slots[0].generation, 2);
    assert_eq!(handshake_leaf(&ca, ws_addr, WS_HOST).await, ws_wildcard.der);

    // 3) Admin candidate carrying the ws name (sibling slot's
    // certificate): rejected, admin keeps v1, ws stays generation 2.
    let admin_wrong = leaf(&[WS_HOST], 80);
    install_pair(&admin_tls, &admin_wrong);
    let report = broker.reload_certs_now();
    assert_eq!(report.slots[0].outcome, CertReloadOutcome::Unchanged);
    assert_eq!(report.slots[0].generation, 2);
    assert_eq!(report.slots[1].outcome, CertReloadOutcome::Rejected);
    assert_eq!(report.slots[1].generation, 1);
    assert_eq!(
        handshake_leaf(&ca, admin_addr, ADMIN_HOST).await,
        admin_v1.der
    );
    assert_eq!(
        slot_generations(&broker),
        [("ws".to_string(), 2), ("admin".to_string(), 1)]
    );
    assert_eq!(broker.metrics_snapshot().cert_generation, Some(3));

    // 4) Exact admin renewal swaps in and clears the error.
    let admin_v2 = leaf(&[ADMIN_HOST], 70);
    install_pair(&admin_tls, &admin_v2);
    let report = broker.reload_certs_now();
    assert_eq!(report.slots[1].outcome, CertReloadOutcome::Reloaded);
    assert_eq!(report.slots[1].generation, 2);
    assert_eq!(
        handshake_leaf(&ca, admin_addr, ADMIN_HOST).await,
        admin_v2.der
    );
    assert!(
        broker
            .cert_status()
            .iter()
            .all(|s| s.last_reload_error.is_none()),
        "errors cleared after good renewals: {:?}",
        broker.cert_status()
    );
    broker.shutdown().await;

    // 5) Configuration refusals: expected names are never silently
    // inert and malformed names never reach the reload path.
    let no_tls = BrokerConfig {
        base_domain: BASE.to_string(),
        ws_tls_expected_names: vec![WS_HOST.to_string()],
        ..BrokerConfig::default()
    };
    match start_broker(no_tls).await {
        Ok(broker) => {
            broker.shutdown().await;
            panic!("ws expected names without TLS must refuse startup");
        }
        Err(e) => assert!(
            e.to_string().contains("ws_tls_expected_names"),
            "refusal names the setting: {e}"
        ),
    }

    let mut dashboard = DashboardConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        hash_admin_password("lab17-lane-b-test-password").unwrap(),
    );
    dashboard.tls_expected_names = vec![ADMIN_HOST.to_string()];
    let admin_no_tls = BrokerConfig {
        base_domain: BASE.to_string(),
        dashboard: Some(dashboard),
        ..BrokerConfig::default()
    };
    match start_broker(admin_no_tls).await {
        Ok(broker) => {
            broker.shutdown().await;
            panic!("admin expected names without TLS must refuse startup");
        }
        Err(e) => assert!(
            e.to_string().contains("tls_expected_names"),
            "refusal names the setting: {e}"
        ),
    }

    let malformed = BrokerConfig {
        base_domain: BASE.to_string(),
        tls: Some(ws_tls.clone()),
        ws_tls_expected_names: vec!["*.tunnels.test".to_string()],
        ..BrokerConfig::default()
    };
    match start_broker(malformed).await {
        Ok(broker) => {
            broker.shutdown().await;
            panic!("wildcard expected name must refuse startup");
        }
        Err(e) => assert!(
            e.to_string().contains("expected name"),
            "refusal names the rule: {e}"
        ),
    }
}
