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
    BrokerConfig, BrokerHandle, CustomDomainTlsConfig, DashboardConfig, DomainStatus, NewToken,
    PublicTlsConfig, StaticResolver, TlsConfig, TokenStore, TunnelKind, VerificationMethod,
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
        cert_reload_interval: Duration::from_millis(50),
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
// ws, https-default, https-custom (config order), admin. The two
// custom slots share the fixed label "https-custom" (no hostname is
// ever exposed), so they are told apart by position + expiry below.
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
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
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

    let labels: Vec<&str> = broker.cert_status().iter().map(|s| s.label).collect();
    assert_eq!(
        labels,
        [
            "ws",
            "https-default",
            "https-custom",
            "https-custom",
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
    replace_file(&custom_b_tls.cert_pem, &b_v2.cert_pem);
    replace_file(&custom_b_tls.key_pem, &a_v2.key_pem);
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
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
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
