//! Lab.12 Lane C: TLS SNI matrix on the real broker (loopback only).
//!
//! A test CA issues the default wildcard pair for the fake base
//! domain `tunnels.test` and one pair per custom domain
//! (`*.example.com` — reserved example names, no DNS is ever
//! queried; ownership proof uses the mock resolver). No ACME, no
//! real DNS, no real token: every credential here is generated in
//! the test and dies with it.
//!
//! Matrix (chairman D2, 10 cases) plus the cross-tenant pairings:
//! apex, live slug, unknown slug, verified custom domain,
//! unverified/revoked/frozen custom domain, foreign SNI, no SNI,
//! case/trailing-dot normalisation, near-expiry certificate, and
//! renewed certificate after restart. Fail-closed means: unknown
//! or unroutable SNI aborts the handshake (no fallback
//! certificate), and a Host that differs from the SNI name gets
//! the same generic 404 as an unknown host.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::http::Request;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

use tunnello_broker::{
    now_unix_secs, start_broker, txt_record_name, txt_record_value, BrokerConfig, BrokerHandle,
    CustomDomainTlsConfig, DnssecStatus, DomainStatus, NewToken, PublicTlsConfig, StaticResolver,
    TlsConfig, TokenRecord, TokenStore, TunnelKind, VerificationMethod,
};
use tunnello_proto::{Frame, Hello, HelloAck, Opcode, PingPong, Token, TunnelRequest};

const BASE: &str = "tunnels.test";
const CUSTOM_A: &str = "shop-a.example.com";
const CUSTOM_B: &str = "shop-b.example.com";
const PENDING: &str = "pending.example.com";
const NO_CERT: &str = "nocert.example.com";

// ---------------------------------------------------------------------------
// Test CA + leaves
// ---------------------------------------------------------------------------

struct TestCa {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
    dir: PathBuf,
}

struct Leaf {
    tls: TlsConfig,
    der: Vec<u8>,
}

impl TestCa {
    fn new(tag: &str) -> Self {
        let mut params =
            rcgen::CertificateParams::new(vec!["tunnello-lab12-test-ca".to_string()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "tunnello-sni-{tag}-{}-{}",
            std::process::id(),
            tunnello_proto::generate_slug()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self { cert, key, dir }
    }

    /// Leaf for `names`, valid from yesterday until `not_after_unix`.
    fn leaf(&self, name: &str, names: &[&str], not_after_unix: i64) -> Leaf {
        let mut params =
            rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        let epoch = rcgen::date_time_ymd(1970, 1, 1);
        params.not_before = epoch + Duration::from_secs((now_unix_secs() - 86_400) as u64);
        params.not_after = epoch + Duration::from_secs(not_after_unix as u64);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        let cert_pem = self.dir.join(format!("{name}-cert.pem"));
        let key_pem = self.dir.join(format!("{name}-key.pem"));
        std::fs::write(&cert_pem, cert.pem()).unwrap();
        std::fs::write(&key_pem, key.serialize_pem()).unwrap();
        Leaf {
            tls: TlsConfig { cert_pem, key_pem },
            der: cert.der().to_vec(),
        }
    }

    fn client_config(&self, enable_sni: bool) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.der().clone()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.enable_sni = enable_sni;
        Arc::new(config)
    }
}

// ---------------------------------------------------------------------------
// Tunnel client (same shape as the custom-domain tests)
// ---------------------------------------------------------------------------

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Client {
    write: futures_util::stream::SplitSink<Ws, Message>,
    read: futures_util::stream::SplitStream<Ws>,
}

impl Client {
    async fn send(&mut self, frame: Frame) {
        self.write
            .send(Message::Binary(frame.encode().unwrap().into()))
            .await
            .expect("send frame");
    }

    async fn recv(&mut self) -> Option<Frame> {
        loop {
            let msg = timeout(Duration::from_secs(10), self.read.next())
                .await
                .expect("recv timed out")?;
            match msg {
                Ok(Message::Binary(data)) => {
                    let frame = Frame::decode_exact(&data).expect("valid frame");
                    // Credit/close bookkeeping for earlier streams
                    // is not the frame serve_one waits for.
                    if matches!(
                        frame.opcode,
                        Opcode::WindowUpdate | Opcode::Close | Opcode::HalfClose
                    ) {
                        continue;
                    }
                    if frame.opcode == Opcode::Ping {
                        let ping: PingPong = frame.parse_json().unwrap();
                        self.send(
                            Frame::json(
                                Opcode::Pong,
                                0,
                                &PingPong {
                                    nonce: ping.nonce,
                                    ts_ms: ping.ts_ms,
                                },
                            )
                            .unwrap(),
                        )
                        .await;
                        continue;
                    }
                    return Some(frame);
                }
                Ok(Message::Ping(payload)) => {
                    let _ = self.write.send(Message::Pong(payload)).await;
                }
                Ok(Message::Close(_)) | Err(_) => return None,
                Ok(_) => {}
            }
        }
    }

    async fn hello_http(&mut self) -> HelloAck {
        self.send(
            Frame::json(
                Opcode::Hello,
                0,
                &Hello {
                    versions: vec![2],
                    capabilities: vec!["http".to_string()],
                    client_name: "sni-matrix-test/0.1.0".to_string(),
                    tunnels: vec![TunnelRequest {
                        kind: TunnelKind::Http,
                        name: None,
                    }],
                },
            )
            .unwrap(),
        )
        .await;
        let frame = self.recv().await.expect("HelloAck");
        assert_eq!(frame.opcode, Opcode::HelloAck);
        frame.parse_json().unwrap()
    }

    async fn serve_one(&mut self, marker: &str) -> String {
        let open = self.recv().await.expect("Open frame");
        assert_eq!(open.opcode, Opcode::Open);
        let stream_id = open.stream_id;
        self.send(
            Frame::json(
                Opcode::OpenAck,
                stream_id,
                &tunnello_proto::OpenAck {
                    ok: true,
                    error: None,
                },
            )
            .unwrap(),
        )
        .await;
        let data = self.recv().await.expect("request head Data");
        assert_eq!(data.opcode, Opcode::Data);
        let head = String::from_utf8_lossy(&data.payload).into_owned();
        self.send(
            Frame::data(
                stream_id,
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    marker.len(),
                    marker
                )
                .into_bytes(),
            )
            .unwrap(),
        )
        .await;
        self.send(Frame::new(Opcode::HalfClose, stream_id, Vec::new()).unwrap())
            .await;
        head
    }
}

async fn connect_client(addr: SocketAddr, token: &Token) -> Client {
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
    let (ws, _) = connect_async(request).await.expect("ws connect");
    let (write, read) = ws.split();
    Client { write, read }
}

// ---------------------------------------------------------------------------
// HTTPS visitor
// ---------------------------------------------------------------------------

enum Visit {
    /// Handshake completed; peer leaf DER + HTTP response text.
    Served { leaf_der: Vec<u8>, response: String },
    /// Handshake aborted (no certificate fallback / unverifiable).
    HandshakeFailed,
}

/// One HTTPS visitor request. `sni: None` sends no SNI extension
/// (the verification name is still the base domain, as a browser
/// connecting by IP would have no name to verify).
async fn visit(ca: &TestCa, addr: SocketAddr, sni: Option<&str>, host: &str) -> Visit {
    let connector = tokio_rustls::TlsConnector::from(ca.client_config(sni.is_some()));
    let server_name = rustls::pki_types::ServerName::try_from(sni.unwrap_or(BASE).to_string())
        .expect("valid server name");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let mut tls = match timeout(Duration::from_secs(5), connector.connect(server_name, tcp)).await {
        Ok(Ok(stream)) => stream,
        _ => return Visit::HandshakeFailed,
    };
    let leaf_der = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| cert.as_ref().to_vec())
        .unwrap_or_default();
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    if tls.write_all(request.as_bytes()).await.is_err() {
        return Visit::HandshakeFailed;
    }
    let mut response = Vec::new();
    let _ = timeout(Duration::from_secs(5), tls.read_to_end(&mut response)).await;
    Visit::Served {
        leaf_der,
        response: String::from_utf8_lossy(&response).into_owned(),
    }
}

fn served(visit: Visit) -> (Vec<u8>, String) {
    match visit {
        Visit::Served { leaf_der, response } => (leaf_der, response),
        Visit::HandshakeFailed => panic!("expected a completed handshake"),
    }
}

fn assert_handshake_failed(visit: Visit, what: &str) {
    assert!(
        matches!(visit, Visit::HandshakeFailed),
        "{what}: handshake must abort, no fallback certificate"
    );
}

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

struct Fixture {
    broker: BrokerHandle,
    store: TokenStore,
    resolver: Arc<StaticResolver>,
    token_a: TokenRecord,
    raw_a: Token,
    token_b: TokenRecord,
    raw_b: Token,
    https: SocketAddr,
}

async fn start(ca: &TestCa, default_leaf: &Leaf, custom: Vec<CustomDomainTlsConfig>) -> Fixture {
    let store = TokenStore::open_in_memory().expect("store");
    let (token_a, raw_a) = store
        .create_token(NewToken {
            tenant: Some("DEMO khách A".into()),
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .expect("token A");
    let (token_b, raw_b) = store
        .create_token(NewToken {
            tenant: Some("DEMO khách B".into()),
            slug: Some("shop-b".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .expect("token B");
    let resolver = Arc::new(StaticResolver::new());
    let config = BrokerConfig {
        tokens: vec![token_a.clone(), token_b.clone()],
        store: Some(store.clone()),
        base_domain: BASE.to_string(),
        dns_resolver: Some(resolver.clone()),
        https_bind: Some("127.0.0.1:0".parse().unwrap()),
        https_tls: Some(PublicTlsConfig {
            default_cert: default_leaf.tls.clone(),
            custom_certs: custom,
        }),
        ..BrokerConfig::default()
    };
    let broker = start_broker(config).await.expect("broker starts");
    let https = broker.https_addr().expect("https listener");
    let _ = ca;
    Fixture {
        broker,
        store,
        resolver,
        token_a,
        raw_a,
        token_b,
        raw_b,
        https,
    }
}

fn verified_domain(fx: &Fixture, token_id: &str, domain: &str) {
    let row = fx
        .broker
        .register_domain(token_id, domain, VerificationMethod::Txt)
        .expect("register");
    fx.resolver.set_txt(
        &txt_record_name(domain),
        vec![txt_record_value(&row.challenge)],
    );
    let row = fx.broker.verify_domain(token_id, domain).expect("verify");
    assert_eq!(row.status, DomainStatus::Verified);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sni_matrix_10_cases() {
    let ca = TestCa::new("matrix");
    let now = now_unix_secs();
    // Case 9 material: the default pair is inside the <45-day
    // warning window (10 days left) and must still serve; expiry
    // alerting/renewal is the ACME doctor's job, not a reason to
    // break live tunnels early.
    let default_leaf = ca.leaf("default", &[BASE, "*.tunnels.test"], now + 10 * 86_400);
    let leaf_a = ca.leaf("custom-a", &[CUSTOM_A], now + 90 * 86_400);
    let leaf_b = ca.leaf("custom-b", &[CUSTOM_B], now + 90 * 86_400);
    let leaf_pending = ca.leaf("pending", &[PENDING], now + 90 * 86_400);
    assert_ne!(default_leaf.der, leaf_a.der);
    assert_ne!(leaf_a.der, leaf_b.der);

    let fx = start(
        &ca,
        &default_leaf,
        vec![
            CustomDomainTlsConfig {
                domain: CUSTOM_A.to_string(),
                tls: leaf_a.tls.clone(),
            },
            CustomDomainTlsConfig {
                domain: CUSTOM_B.to_string(),
                tls: leaf_b.tls.clone(),
            },
            // A certificate on file is not enough: PENDING is never
            // verified, so its SNI must still abort.
            CustomDomainTlsConfig {
                domain: PENDING.to_string(),
                tls: leaf_pending.tls.clone(),
            },
        ],
    )
    .await;
    verified_domain(&fx, &fx.token_a.id, CUSTOM_A);
    verified_domain(&fx, &fx.token_b.id, CUSTOM_B);
    verified_domain(&fx, &fx.token_a.id, NO_CERT);
    fx.broker
        .register_domain(&fx.token_a.id, PENDING, VerificationMethod::Txt)
        .expect("register pending");

    let mut client_a = connect_client(fx.broker.ws_addr(), &fx.raw_a).await;
    client_a.hello_http().await;
    let mut client_b = connect_client(fx.broker.ws_addr(), &fx.raw_b).await;
    client_b.hello_http().await;

    // Case 1: apex — default certificate, generic 404 (no tunnel
    // is bound to the bare base domain).
    let (der, response) = served(visit(&ca, fx.https, Some(BASE), BASE).await);
    assert_eq!(der, default_leaf.der, "apex gets the default pair");
    assert!(response.contains("404"), "{response}");
    assert!(response.contains("no tunnel for this host"), "{response}");

    // Case 2: live slug — wildcard pair, tunnel end to end, and
    // the origin sees X-Forwarded-Proto: https.
    let visit_task = tokio::spawn({
        let config = ca.client_config(true);
        let addr = fx.https;
        async move {
            let connector = tokio_rustls::TlsConnector::from(config);
            let name = rustls::pki_types::ServerName::try_from(format!("shop-a.{BASE}")).unwrap();
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut tls = connector.connect(name, tcp).await.unwrap();
            let der = tls
                .get_ref()
                .1
                .peer_certificates()
                .unwrap()
                .first()
                .unwrap()
                .as_ref()
                .to_vec();
            tls.write_all(
                format!("GET / HTTP/1.1\r\nHost: shop-a.{BASE}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            let mut response = Vec::new();
            tls.read_to_end(&mut response).await.unwrap();
            (der, String::from_utf8_lossy(&response).into_owned())
        }
    });
    let head = client_a.serve_one("from-a-slug").await;
    let (der, response) = visit_task.await.unwrap();
    assert_eq!(der, default_leaf.der);
    assert!(response.ends_with("from-a-slug"), "{response}");
    assert!(head.contains("X-Forwarded-Proto: https"), "{head}");

    // Case 3: unknown slug — wildcard still matches TLS, generic
    // 404 identical to the apex body (no slug oracle).
    let (der, response) = served(
        visit(
            &ca,
            fx.https,
            Some("khong-co.tunnels.test"),
            "khong-co.tunnels.test",
        )
        .await,
    );
    assert_eq!(der, default_leaf.der);
    assert!(response.contains("404"), "{response}");
    assert!(response.contains("no tunnel for this host"), "{response}");

    // Case 4: verified custom domains — each tenant gets its own
    // certificate and its own tunnel, never the other's.
    for (domain, leaf, marker) in [
        (CUSTOM_A, &leaf_a, "from-a-custom"),
        (CUSTOM_B, &leaf_b, "from-b-custom"),
    ] {
        let config = ca.client_config(true);
        let addr = fx.https;
        let domain_owned = domain.to_string();
        let visit_task = tokio::spawn(async move {
            let connector = tokio_rustls::TlsConnector::from(config);
            let name = rustls::pki_types::ServerName::try_from(domain_owned.clone()).unwrap();
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut tls = connector.connect(name, tcp).await.unwrap();
            let der = tls
                .get_ref()
                .1
                .peer_certificates()
                .unwrap()
                .first()
                .unwrap()
                .as_ref()
                .to_vec();
            tls.write_all(
                format!("GET / HTTP/1.1\r\nHost: {domain_owned}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            let mut response = Vec::new();
            tls.read_to_end(&mut response).await.unwrap();
            (der, String::from_utf8_lossy(&response).into_owned())
        });
        let client = if domain == CUSTOM_A {
            &mut client_a
        } else {
            &mut client_b
        };
        let _head = client.serve_one(marker).await;
        let (der, response) = visit_task.await.unwrap();
        assert_eq!(der, leaf.der, "{domain} must present its own pair");
        assert!(response.ends_with(marker), "{domain}: {response}");
    }

    // Cross-tenant pairings: SNI of one tenant + Host of another
    // (slug↔custom, custom↔custom) is a generic 404, and neither
    // tunnel is reached.
    for (sni, host) in [
        (CUSTOM_A, CUSTOM_B),
        (CUSTOM_B, CUSTOM_A),
        ("shop-a.tunnels.test", CUSTOM_B),
        (CUSTOM_A, "shop-b.tunnels.test"),
    ] {
        let (_der, response) = served(visit(&ca, fx.https, Some(sni), host).await);
        assert!(
            response.contains("404") && response.contains("no tunnel for this host"),
            "SNI {sni} + Host {host} must not route: {response}"
        );
    }

    // Case 5: unverified (pending, certificate on file), verified
    // but no certificate configured, and a subdomain of a verified
    // custom domain — all abort the handshake.
    assert_handshake_failed(
        visit(&ca, fx.https, Some(PENDING), PENDING).await,
        "pending custom domain",
    );
    assert_handshake_failed(
        visit(&ca, fx.https, Some(NO_CERT), NO_CERT).await,
        "verified custom domain without a configured certificate",
    );
    assert_handshake_failed(
        visit(
            &ca,
            fx.https,
            Some("www.shop-a.example.com"),
            "www.shop-a.example.com",
        )
        .await,
        "subdomain of verified custom domain",
    );

    // Case 6: foreign SNI and a multi-label name the wildcard does
    // not cover — abort, no default-certificate leak.
    assert_handshake_failed(
        visit(&ca, fx.https, Some("evil.example.org"), "evil.example.org").await,
        "foreign SNI",
    );
    assert_handshake_failed(
        visit(&ca, fx.https, Some("a.b.tunnels.test"), "a.b.tunnels.test").await,
        "multi-label under base domain",
    );

    // Case 7: no SNI at all — abort, broker stays up.
    assert_handshake_failed(visit(&ca, fx.https, None, BASE).await, "missing SNI");

    // Case 8: case + trailing dot in Host normalise to the SNI
    // name and route to the same tunnel as case 2.
    let config = ca.client_config(true);
    let addr = fx.https;
    let visit_task = tokio::spawn(async move {
        let connector = tokio_rustls::TlsConnector::from(config);
        let name = rustls::pki_types::ServerName::try_from(format!("shop-a.{BASE}")).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        tls.write_all(b"GET / HTTP/1.1\r\nHost: SHOP-A.TUNNELS.TEST.\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        tls.read_to_end(&mut response).await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    });
    let head = client_a.serve_one("from-a-normalised").await;
    let response = visit_task.await.unwrap();
    assert!(response.ends_with("from-a-normalised"), "{response}");
    assert!(
        head.contains("X-Forwarded-Host: shop-a.tunnels.test"),
        "{head}"
    );

    // Case 5b: routing freeze (DNSSEC bogus at re-verification)
    // closes the certificate too; recovery re-opens both.
    let row_b = fx.store.get_domain(CUSTOM_B).unwrap().unwrap();
    let due = row_b.next_reverify_at.expect("reverify scheduled");
    fx.resolver
        .set_dnssec(&txt_record_name(CUSTOM_B), DnssecStatus::Bogus);
    let report = fx.broker.reverify_due_domains_at(due).expect("sweep");
    assert_eq!(report.frozen, 1, "{report:?}");
    assert_handshake_failed(
        visit(&ca, fx.https, Some(CUSTOM_B), CUSTOM_B).await,
        "frozen custom domain",
    );
    // Tenant A is unaffected by B's freeze.
    let (der, _response) =
        served(visit(&ca, fx.https, Some(CUSTOM_A), "unknown.example.com").await);
    assert_eq!(der, leaf_a.der);
    fx.resolver
        .set_dnssec(&txt_record_name(CUSTOM_B), DnssecStatus::Insecure);
    let row_b = fx.store.get_domain(CUSTOM_B).unwrap().unwrap();
    let retry = row_b.next_reverify_at.expect("retry scheduled");
    let report = fx.broker.reverify_due_domains_at(retry).expect("sweep");
    assert_eq!(report.recovered, 1, "{report:?}");
    let (der, _response) =
        served(visit(&ca, fx.https, Some(CUSTOM_B), "unknown.example.com").await);
    assert_eq!(der, leaf_b.der, "recovered domain presents its pair again");

    // Case 5c: revocation closes the certificate immediately.
    assert!(fx.broker.revoke_domain(&fx.token_b.id, CUSTOM_B).unwrap());
    assert_handshake_failed(
        visit(&ca, fx.https, Some(CUSTOM_B), CUSTOM_B).await,
        "revoked custom domain",
    );

    fx.broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&ca.dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewed_certificate_after_restart() {
    // Case 10: renewal = replace files + restart (no hot reload).
    // The new pair is presented and the tunnel reconnects.
    let ca = TestCa::new("renew");
    let now = now_unix_secs();
    let v1 = ca.leaf("default-v1", &[BASE, "*.tunnels.test"], now + 10 * 86_400);
    let fx = start(&ca, &v1, Vec::new()).await;
    let (der, _response) = served(visit(&ca, fx.https, Some(BASE), BASE).await);
    assert_eq!(der, v1.der);
    fx.broker.shutdown().await;

    let v2 = ca.leaf("default-v2", &[BASE, "*.tunnels.test"], now + 90 * 86_400);
    assert_ne!(v1.der, v2.der);
    let fx = start(&ca, &v2, Vec::new()).await;
    let mut client = connect_client(fx.broker.ws_addr(), &fx.raw_a).await;
    client.hello_http().await;
    let config = ca.client_config(true);
    let addr = fx.https;
    let visit_task = tokio::spawn(async move {
        let connector = tokio_rustls::TlsConnector::from(config);
        let name = rustls::pki_types::ServerName::try_from(format!("shop-a.{BASE}")).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        let der = tls
            .get_ref()
            .1
            .peer_certificates()
            .unwrap()
            .first()
            .unwrap()
            .as_ref()
            .to_vec();
        tls.write_all(
            format!("GET / HTTP/1.1\r\nHost: shop-a.{BASE}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut response = Vec::new();
        tls.read_to_end(&mut response).await.unwrap();
        (der, String::from_utf8_lossy(&response).into_owned())
    });
    let _head = client.serve_one("after-renewal").await;
    let (der, response) = visit_task.await.unwrap();
    assert_eq!(der, v2.der, "restart presents the renewed pair");
    assert!(response.ends_with("after-renewal"), "{response}");
    fx.broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&ca.dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_default_certificate_fails_closed() {
    // An expired pair is never silently usable: a verifying
    // client aborts. (The broker still loads it — expiry alerting
    // belongs to the ACME doctor — but no visitor can be served
    // over a certificate their client rejects.)
    let ca = TestCa::new("expired");
    let expired = ca.leaf(
        "default-expired",
        &[BASE, "*.tunnels.test"],
        now_unix_secs() - 86_400,
    );
    let fx = start(&ca, &expired, Vec::new()).await;
    assert_handshake_failed(
        visit(&ca, fx.https, Some(BASE), BASE).await,
        "expired default certificate",
    );
    fx.broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&ca.dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_config_validation_fails_closed() {
    let ca = TestCa::new("config");
    let now = now_unix_secs();
    let default_leaf = ca.leaf("default", &[BASE, "*.tunnels.test"], now + 90 * 86_400);
    let leaf_a = ca.leaf("custom-a", &[CUSTOM_A], now + 90 * 86_400);
    let other_key = ca.leaf("other", &[CUSTOM_B], now + 90 * 86_400);

    let base_config = |custom: Vec<CustomDomainTlsConfig>| BrokerConfig {
        base_domain: BASE.to_string(),
        https_bind: Some("127.0.0.1:0".parse().unwrap()),
        https_tls: Some(PublicTlsConfig {
            default_cert: default_leaf.tls.clone(),
            custom_certs: custom,
        }),
        ..BrokerConfig::default()
    };

    // Bind without TLS material (and vice versa) refuses startup.
    let mut config = base_config(Vec::new());
    config.https_tls = None;
    assert!(start_broker(config).await.is_err());
    let mut config = base_config(Vec::new());
    config.https_bind = None;
    assert!(start_broker(config).await.is_err());

    // Duplicate custom domain, base-domain overlap and reserved
    // names refuse startup.
    for custom in [
        vec![
            CustomDomainTlsConfig {
                domain: CUSTOM_A.to_string(),
                tls: leaf_a.tls.clone(),
            },
            CustomDomainTlsConfig {
                domain: CUSTOM_A.to_uppercase(),
                tls: leaf_a.tls.clone(),
            },
        ],
        vec![CustomDomainTlsConfig {
            domain: format!("shop.{BASE}"),
            tls: leaf_a.tls.clone(),
        }],
        vec![CustomDomainTlsConfig {
            domain: "shop.example.test".to_string(),
            tls: leaf_a.tls.clone(),
        }],
    ] {
        assert!(
            start_broker(base_config(custom)).await.is_err(),
            "invalid custom cert config must refuse startup"
        );
    }

    // A cert/key mismatch refuses startup instead of serving a
    // certificate whose key the broker does not hold.
    let mismatched = vec![CustomDomainTlsConfig {
        domain: CUSTOM_A.to_string(),
        tls: TlsConfig {
            cert_pem: leaf_a.tls.cert_pem.clone(),
            key_pem: other_key.tls.key_pem.clone(),
        },
    }];
    assert!(start_broker(base_config(mismatched)).await.is_err());

    let _ = std::fs::remove_dir_all(&ca.dir);
}
