//! Wave 4 Track B integration tests: customer custom domains.
//! Ownership proof (TXT/CNAME via mock resolver — no real domain is
//! ever queried), anti-takeover/race/scope, Host-header spoofing,
//! mock ACME HTTP-01/DNS-01, dashboard + CLI management, audit
//! redaction and the v2→v3 schema migration. DEMO data only.

use std::net::SocketAddr;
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
    hash_admin_password, start_broker, txt_record_name, txt_record_value, AcmeChallenge,
    AcmeChallengeType, AcmeHttpFetcher, BrokerConfig, BrokerHandle, CertStatus, DashboardConfig,
    DnsError, DnsResolver, DomainStatus, NewToken, StaticResolver, TokenRecord, TokenStore,
    TunnelKind, VerificationMethod, DOMAIN_REVOKE_FREEZE_SECS,
};
use tunnello_proto::{Frame, Hello, HelloAck, Opcode, PingPong, Token, TunnelRequest};

const BASE: &str = "tunnels.example.net";
const ADMIN_PASSWORD: &str = "demo-admin-password-123";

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
                    client_name: "custom-domain-test/0.1.0".to_string(),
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

    /// Serve one routed HTTP request with a marker body; returns the
    /// request head the broker forwarded.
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

struct Fixture {
    broker: BrokerHandle,
    store: TokenStore,
    resolver: Arc<StaticResolver>,
    token_a: TokenRecord,
    raw_a: Token,
    token_b: TokenRecord,
    raw_b: Token,
}

async fn start() -> Fixture {
    start_with(|_| {}).await
}

async fn start_with(tune: impl FnOnce(&mut BrokerConfig)) -> Fixture {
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
    let mut config = BrokerConfig {
        tokens: vec![token_a.clone(), token_b.clone()],
        store: Some(store.clone()),
        base_domain: BASE.to_string(),
        dns_resolver: Some(resolver.clone()),
        ..BrokerConfig::default()
    };
    tune(&mut config);
    let broker = start_broker(config).await.expect("broker starts");
    Fixture {
        broker,
        store,
        resolver,
        token_a,
        raw_a,
        token_b,
        raw_b,
    }
}

/// Register + publish TXT proof + verify through the broker handle.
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

/// One raw visitor request; returns the full response text. Only for
/// requests that must NOT reach a tunnel client (404/400/challenge).
async fn visitor(addr: SocketAddr, raw: &str) -> String {
    let mut sock = TcpStream::connect(addr).await.expect("connect http");
    sock.write_all(raw.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), sock.read_to_end(&mut response))
        .await
        .expect("visitor read timeout")
        .unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

fn get(host: &str) -> String {
    format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
}

/// Visitor request expected to route to `client`, which answers with
/// `marker`. Returns (response, forwarded head).
async fn routed(fx: &Fixture, client: &mut Client, raw: String, marker: &str) -> (String, String) {
    let addr = fx.broker.http_addr();
    let visitor_task = tokio::spawn(async move { visitor(addr, &raw).await });
    let head = client.serve_one(marker).await;
    let response = visitor_task.await.unwrap();
    (response, head)
}

// ---------------------------------------------------------------------------
// Registration / verification / routing
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn txt_verified_domain_routes_to_owning_session_only() {
    let fx = start().await;
    verified_domain(&fx, &fx.token_a.id, "shop.example.com");
    let mut client_a = connect_client(fx.broker.ws_addr(), &fx.raw_a).await;
    client_a.hello_http().await;
    let mut client_b = connect_client(fx.broker.ws_addr(), &fx.raw_b).await;
    client_b.hello_http().await;

    let (response, head) = routed(&fx, &mut client_a, get("shop.example.com"), "from-a").await;
    assert!(response.contains("200 OK"), "{response}");
    assert!(response.ends_with("from-a"), "{response}");
    assert!(
        head.contains("X-Forwarded-Host: shop.example.com"),
        "{head}"
    );
    // Slug routing still works alongside the custom domain.
    let (response, _) = routed(&fx, &mut client_b, get(&format!("shop-b.{BASE}")), "from-b").await;
    assert!(response.ends_with("from-b"), "{response}");
    fx.broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cname_verified_domain_routes() {
    let fx = start().await;
    let row = fx
        .broker
        .register_domain(
            &fx.token_a.id,
            "blog.example.com",
            VerificationMethod::Cname,
        )
        .unwrap();
    fx.resolver.set_cname(
        &txt_record_name("blog.example.com"),
        vec![format!("{}.verify.{}", row.challenge, BASE)],
    );
    let row = fx
        .broker
        .verify_domain(&fx.token_a.id, "blog.example.com")
        .unwrap();
    assert_eq!(row.status, DomainStatus::Verified);
    let mut client = connect_client(fx.broker.ws_addr(), &fx.raw_a).await;
    client.hello_http().await;
    let (response, _) = routed(&fx, &mut client, get("blog.example.com"), "blog-a").await;
    assert!(response.ends_with("blog-a"), "{response}");
    fx.broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_failed_and_unknown_domains_get_generic_404() {
    let fx = start().await;
    let mut client = connect_client(fx.broker.ws_addr(), &fx.raw_a).await;
    client.hello_http().await;
    // Pending: registered, no DNS proof yet.
    fx.broker
        .register_domain(
            &fx.token_a.id,
            "pending.example.com",
            VerificationMethod::Txt,
        )
        .unwrap();
    // Failed: proof present but wrong.
    fx.broker
        .register_domain(
            &fx.token_a.id,
            "failed.example.com",
            VerificationMethod::Txt,
        )
        .unwrap();
    fx.resolver.set_txt(
        &txt_record_name("failed.example.com"),
        vec!["tunnello-verify=deadbeef".into()],
    );
    let row = fx
        .broker
        .verify_domain(&fx.token_a.id, "failed.example.com")
        .unwrap();
    assert_eq!(row.status, DomainStatus::Failed);
    assert_eq!(row.last_error.as_deref(), Some("dns_mismatch"));

    for host in [
        "pending.example.com",
        "failed.example.com",
        "unknown.example.com",
        "sub.pending.example.com",
    ] {
        let response = visitor(fx.broker.http_addr(), &get(host)).await;
        assert!(response.contains("404"), "{host}: {response}");
        assert!(
            response.contains("no tunnel for this host"),
            "{host}: {response}"
        );
    }
    fx.broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verified_domain_without_owner_session_is_404() {
    let fx = start().await;
    verified_domain(&fx, &fx.token_a.id, "shop.example.com");
    // Only B is connected: A's domain must not route to B.
    let mut client_b = connect_client(fx.broker.ws_addr(), &fx.raw_b).await;
    client_b.hello_http().await;
    let response = visitor(fx.broker.http_addr(), &get("shop.example.com")).await;
    assert!(response.contains("404"), "{response}");
    fx.broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subdomain_of_verified_domain_does_not_inherit_routing() {
    let fx = start().await;
    verified_domain(&fx, &fx.token_a.id, "example.com");
    let mut client = connect_client(fx.broker.ws_addr(), &fx.raw_a).await;
    client.hello_http().await;
    let response = visitor(fx.broker.http_addr(), &get("www.example.com")).await;
    assert!(response.contains("404"), "{response}");
    let (response, _) = routed(&fx, &mut client, get("example.com"), "apex").await;
    assert!(response.ends_with("apex"), "{response}");
    fx.broker.shutdown().await;
}

// ---------------------------------------------------------------------------
// Anti-takeover / race / scope
// ---------------------------------------------------------------------------

#[test]
fn verified_domain_cannot_be_registered_by_another_token() {
    let store = TokenStore::open_in_memory().unwrap();
    let (a, _) = store.create_token(NewToken::default()).unwrap();
    let (b, _) = store.create_token(NewToken::default()).unwrap();
    let resolver = StaticResolver::new();
    let row = store
        .register_domain(&a.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&a.id, "shop.example.com", BASE, &resolver)
        .unwrap();
    let err = store
        .register_domain(&b.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .expect_err("takeover must be refused");
    assert!(err.to_string().contains("another token"), "{err}");
    // Even the owner cannot double-register while it stands.
    assert!(store
        .register_domain(&a.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .is_err());
}

#[test]
fn concurrent_registration_exactly_one_wins() {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-domain-race-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    let store = TokenStore::open(&db).unwrap();
    let (a, _) = store.create_token(NewToken::default()).unwrap();
    let (b, _) = store.create_token(NewToken::default()).unwrap();
    drop(store);

    // Two separate store handles (two connections, like CLI vs
    // dashboard processes) racing the same domain.
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for token_id in [a.id.clone(), b.id.clone()] {
        let db = db.clone();
        let barrier = barrier.clone();
        handles.push(std::thread::spawn(move || {
            let store = TokenStore::open(&db).unwrap();
            barrier.wait();
            store
                .register_domain(&token_id, "race.example.com", VerificationMethod::Txt, BASE)
                .is_ok()
        }));
    }
    let wins: Vec<bool> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(wins.iter().filter(|w| **w).count(), 1, "exactly one winner");
    let store = TokenStore::open(&db).unwrap();
    assert_eq!(store.list_domains(None, false).unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stale_pending_claim_can_be_taken_over_but_verified_cannot() {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-domain-stale-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    let store = TokenStore::open(&db).unwrap();
    let (a, _) = store.create_token(NewToken::default()).unwrap();
    let (b, _) = store.create_token(NewToken::default()).unwrap();
    store
        .register_domain(&a.id, "squat.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    // Fresh pending claim blocks B.
    assert!(store
        .register_domain(&b.id, "squat.example.com", VerificationMethod::Txt, BASE)
        .is_err());
    // Age the claim past the pending TTL directly in the DB.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE custom_domains SET updated_at = updated_at - ?1",
            rusqlite::params![tunnello_broker::PENDING_CLAIM_TTL_SECS + 60],
        )
        .unwrap();
    }
    let row = store
        .register_domain(&b.id, "squat.example.com", VerificationMethod::Txt, BASE)
        .expect("stale pending claim is claimable");
    assert_eq!(row.token_id, b.id);
    assert_eq!(row.status, DomainStatus::Pending);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scope_rules_token_must_exist_be_active_and_hold_http() {
    let store = TokenStore::open_in_memory().unwrap();
    let (tcp_only, _) = store
        .create_token(NewToken {
            scopes: vec![TunnelKind::Tcp],
            ..NewToken::default()
        })
        .unwrap();
    let (revoked, _) = store.create_token(NewToken::default()).unwrap();
    store.revoke_token(&revoked.id).unwrap();
    for (token_id, why) in [
        (tcp_only.id.as_str(), "tcp-only scope"),
        (revoked.id.as_str(), "revoked token"),
        ("tok-does-not-exist", "unknown token"),
    ] {
        assert!(
            store
                .register_domain(token_id, "shop.example.com", VerificationMethod::Txt, BASE)
                .is_err(),
            "{why} must be refused"
        );
    }
}

#[test]
fn wrong_token_cannot_verify_revoke_or_acme() {
    let store = TokenStore::open_in_memory().unwrap();
    let (a, _) = store.create_token(NewToken::default()).unwrap();
    let (b, _) = store.create_token(NewToken::default()).unwrap();
    let resolver = StaticResolver::new();
    let row = store
        .register_domain(&a.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    assert!(store
        .verify_domain(&b.id, "shop.example.com", BASE, &resolver)
        .is_err());
    assert!(!store.revoke_domain(&b.id, "shop.example.com").unwrap());
    assert!(store
        .begin_acme_mock(&b.id, "shop.example.com", AcmeChallengeType::Dns01)
        .is_err());
    // A's domain is untouched: still pending, then verifiable by A.
    assert_eq!(
        store
            .get_domain("shop.example.com")
            .unwrap()
            .unwrap()
            .status,
        DomainStatus::Pending
    );
    store
        .verify_domain(&a.id, "shop.example.com", BASE, &resolver)
        .unwrap();
    // Scoped listing: B sees none of A's domains.
    assert!(store.list_domains(Some(&b.id), true).unwrap().is_empty());
    assert_eq!(store.list_domains(Some(&a.id), true).unwrap().len(), 1);
}

#[test]
fn reserved_and_internal_domains_refused_at_registration() {
    let store = TokenStore::open_in_memory().unwrap();
    let (a, _) = store.create_token(NewToken::default()).unwrap();
    for bad in [
        "localhost",
        "foo.local",
        "db.internal",
        "x.onion",
        "shop.tunnels.example.net",
        "tunnels.example.net",
        "example.net",
        "*.example.com",
        "192.168.1.1",
    ] {
        assert!(
            store
                .register_domain(&a.id, bad, VerificationMethod::Txt, BASE)
                .is_err(),
            "{bad} must be refused"
        );
    }
}

#[test]
fn per_token_domain_cap_enforced() {
    let store = TokenStore::open_in_memory().unwrap();
    let (a, _) = store.create_token(NewToken::default()).unwrap();
    for i in 0..tunnello_broker::MAX_DOMAINS_PER_TOKEN {
        store
            .register_domain(
                &a.id,
                &format!("shop{i}.example.com"),
                VerificationMethod::Txt,
                BASE,
            )
            .unwrap();
    }
    assert!(store
        .register_domain(&a.id, "one-more.example.com", VerificationMethod::Txt, BASE)
        .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_domain_closes_routing_and_freezes_takeover() {
    let fx = start().await;
    verified_domain(&fx, &fx.token_a.id, "shop.example.com");
    let mut client = connect_client(fx.broker.ws_addr(), &fx.raw_a).await;
    client.hello_http().await;
    let (response, _) = routed(&fx, &mut client, get("shop.example.com"), "before").await;
    assert!(response.ends_with("before"), "{response}");

    assert!(fx
        .broker
        .revoke_domain(&fx.token_a.id, "shop.example.com")
        .unwrap());
    // Routing closed immediately (no poll wait).
    let response = visitor(fx.broker.http_addr(), &get("shop.example.com")).await;
    assert!(response.contains("404"), "{response}");
    // Another token cannot grab it during the freeze…
    assert!(fx
        .broker
        .register_domain(&fx.token_b.id, "shop.example.com", VerificationMethod::Txt)
        .is_err());
    // …but the same token can re-register, back to pending, and the
    // old DNS proof does not verify the fresh challenge.
    let row = fx
        .broker
        .register_domain(&fx.token_a.id, "shop.example.com", VerificationMethod::Txt)
        .unwrap();
    assert_eq!(row.status, DomainStatus::Pending);
    let row = fx
        .broker
        .verify_domain(&fx.token_a.id, "shop.example.com")
        .unwrap();
    assert_eq!(
        row.status,
        DomainStatus::Failed,
        "old proof must not verify"
    );
    fx.broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_revoke_cascades_domain_routing_closed() {
    let fx = start().await;
    verified_domain(&fx, &fx.token_a.id, "shop.example.com");
    let mut client = connect_client(fx.broker.ws_addr(), &fx.raw_a).await;
    client.hello_http().await;
    assert!(fx.broker.revoke_token(&fx.token_a.id));
    fx.broker.refresh_custom_domains().unwrap();
    let response = visitor(fx.broker.http_addr(), &get("shop.example.com")).await;
    assert!(response.contains("404"), "{response}");
    let row = fx.store.get_domain("shop.example.com").unwrap().unwrap();
    assert!(row.is_revoked(), "domain row revoked with its token");
    fx.broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recheck_without_dns_proof_demotes_verified_domain() {
    let fx = start().await;
    verified_domain(&fx, &fx.token_a.id, "shop.example.com");
    fx.resolver.clear(&txt_record_name("shop.example.com"));
    let row = fx
        .broker
        .verify_domain(&fx.token_a.id, "shop.example.com")
        .unwrap();
    assert_eq!(row.status, DomainStatus::Failed);
    let mut client = connect_client(fx.broker.ws_addr(), &fx.raw_a).await;
    client.hello_http().await;
    let response = visitor(fx.broker.http_addr(), &get("shop.example.com")).await;
    assert!(response.contains("404"), "{response}");
    fx.broker.shutdown().await;
}

// ---------------------------------------------------------------------------
// Host-header spoofing
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_spoofing_shapes_never_route() {
    let fx = start().await;
    verified_domain(&fx, &fx.token_a.id, "shop.example.com");
    let mut client = connect_client(fx.broker.ws_addr(), &fx.raw_a).await;
    client.hello_http().await;
    let addr = fx.broker.http_addr();

    // Duplicate Host = 400 (existing smuggling guard).
    let response = visitor(
        addr,
        "GET / HTTP/1.1\r\nHost: shop.example.com\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("400"), "{response}");
    // Absolute-form authority disagreeing with Host = 400.
    let response = visitor(
        addr,
        "GET http://evil.example.com/ HTTP/1.1\r\nHost: shop.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("400"), "{response}");
    // Userinfo / underscore / garbage port / suffix tricks = 404.
    for host in [
        "shop.example.com@evil.example.com",
        "shop_example.com",
        "shop.example.com:abc",
        "shop.example.com.evil.example.com",
        "evilshop.example.com",
        "shop.example.com..",
    ] {
        let response = visitor(addr, &get(host)).await;
        assert!(response.contains("404"), "{host}: {response}");
    }
    // X-Forwarded-Host spoof does not reroute: Host is an unknown
    // domain, XFH claims the verified one.
    let response = visitor(
        addr,
        "GET / HTTP/1.1\r\nHost: unknown.example.com\r\nX-Forwarded-Host: shop.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("404"), "{response}");
    fx.broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_case_port_and_trailing_dot_route_normalised() {
    let fx = start().await;
    verified_domain(&fx, &fx.token_a.id, "shop.example.com");
    let mut client = connect_client(fx.broker.ws_addr(), &fx.raw_a).await;
    client.hello_http().await;
    let (response, head) = routed(
        &fx,
        &mut client,
        "GET / HTTP/1.1\r\nHost: SHOP.Example.COM.:8080\r\nX-Forwarded-Host: evil.example.com\r\nConnection: close\r\n\r\n".to_string(),
        "normalised",
    )
    .await;
    assert!(response.ends_with("normalised"), "{response}");
    assert!(
        head.contains("X-Forwarded-Host: shop.example.com"),
        "forwarded host must be normalised, head: {head}"
    );
    assert!(!head.contains("evil.example.com"), "{head}");
    fx.broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn base_domain_space_never_custom_routes() {
    // Defence in depth: even a hand-inserted verified row for a base
    // subdomain must not route as a custom domain.
    let dir = std::env::temp_dir().join(format!(
        "tunnello-domain-base-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    let store = TokenStore::open(&db).unwrap();
    let (a, raw_a) = store
        .create_token(NewToken {
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "INSERT INTO custom_domains(domain, token_id, status, method, challenge, \
             cert_status, created_at, updated_at) \
             VALUES(?1, ?2, 'verified', 'txt', 'x', 'none', 0, 0)",
            rusqlite::params![format!("sneaky.{BASE}"), a.id],
        )
        .unwrap();
    }
    let config = BrokerConfig {
        tokens: vec![a],
        store: Some(store),
        base_domain: BASE.to_string(),
        ..BrokerConfig::default()
    };
    let broker = start_broker(config).await.unwrap();
    let mut client = connect_client(broker.ws_addr(), &raw_a).await;
    client.hello_http().await;
    let response = visitor(broker.http_addr(), &get(&format!("sneaky.{BASE}"))).await;
    assert!(response.contains("404"), "{response}");
    broker.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Mock ACME
// ---------------------------------------------------------------------------

struct BrokerFetcher {
    http_addr: std::sync::Mutex<Option<SocketAddr>>,
}

impl AcmeHttpFetcher for BrokerFetcher {
    fn fetch(&self, domain: &str, path: &str) -> Result<String, String> {
        use std::io::{Read, Write};
        let addr = self.http_addr.lock().unwrap().ok_or("fetcher not armed")?;
        let mut stream = std::net::TcpStream::connect(addr).map_err(|e| e.to_string())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n"
        )
        .map_err(|e| e.to_string())?;
        let mut raw = String::new();
        stream.read_to_string(&mut raw).map_err(|e| e.to_string())?;
        let (_, body) = raw.split_once("\r\n\r\n").ok_or("bad http response")?;
        Ok(body.to_string())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acme_http01_mock_challenge_served_only_for_bound_host() {
    let fetcher = Arc::new(BrokerFetcher {
        http_addr: std::sync::Mutex::new(None),
    });
    let fx = start_with(|config| {
        config.acme_http_fetcher = Some(fetcher.clone());
    })
    .await;
    *fetcher.http_addr.lock().unwrap() = Some(fx.broker.http_addr());
    verified_domain(&fx, &fx.token_a.id, "shop.example.com");

    let challenge = fx
        .broker
        .begin_acme_mock(
            &fx.token_a.id,
            "shop.example.com",
            AcmeChallengeType::Http01,
        )
        .unwrap();
    let path = format!("/.well-known/acme-challenge/{}", challenge.token);
    // Correct host gets the key authorization…
    let response = visitor(
        fx.broker.http_addr(),
        &format!("GET {path} HTTP/1.1\r\nHost: shop.example.com\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(response.contains("200 OK"), "{response}");
    assert!(
        response.ends_with(&challenge.key_authorization),
        "{response}"
    );
    // …any other host (including a slug host) gets a plain 404.
    for host in ["evil.example.com", &format!("shop-a.{BASE}")] {
        let response = visitor(
            fx.broker.http_addr(),
            &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(response.contains("404"), "{host}: {response}");
        assert!(!response.contains(&challenge.key_authorization));
    }
    // Completion through the injected fetcher stamps issued_mock.
    let row = fx
        .broker
        .complete_acme_mock(&fx.token_a.id, "shop.example.com")
        .unwrap();
    assert_eq!(row.cert_status, CertStatus::IssuedMock);
    assert!(row.cert_not_after.is_some());
    fx.broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acme_dns01_mock_and_failure_paths() {
    let fx = start().await;
    // ACME on a pending domain is refused.
    fx.broker
        .register_domain(
            &fx.token_a.id,
            "pending.example.com",
            VerificationMethod::Txt,
        )
        .unwrap();
    assert!(fx
        .broker
        .begin_acme_mock(
            &fx.token_a.id,
            "pending.example.com",
            AcmeChallengeType::Dns01
        )
        .is_err());

    verified_domain(&fx, &fx.token_a.id, "shop.example.com");
    // Wrong TXT -> completion fails, cert_status=failed.
    let challenge = fx
        .broker
        .begin_acme_mock(&fx.token_a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    fx.resolver
        .set_txt(&challenge.txt_name, vec!["wrong-value".into()]);
    assert!(fx
        .broker
        .complete_acme_mock(&fx.token_a.id, "shop.example.com")
        .is_err());
    let row = fx.store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.cert_status, CertStatus::Failed);
    // Correct TXT -> issued_mock.
    let challenge = fx
        .broker
        .begin_acme_mock(&fx.token_a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    fx.resolver
        .set_txt(&challenge.txt_name, vec![challenge.txt_value.clone()]);
    let row = fx
        .broker
        .complete_acme_mock(&fx.token_a.id, "shop.example.com")
        .unwrap();
    assert_eq!(row.cert_status, CertStatus::IssuedMock);
    fx.broker.shutdown().await;
}

/// Lab.30 D4: completing a mock ACME challenge is idempotent
/// under retry. The caller that hit the domain-task deadline
/// (503) while the blocking completion landed late retries and
/// must observe the same issued_mock result, not a "no pending
/// challenge" error; two concurrent completions of one
/// challenge both observe success with exactly one issuance
/// audit row. Mock only: no Pebble, no real CA.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acme_complete_retry_and_concurrent_double_complete_are_idempotent() {
    let fx = start().await;
    verified_domain(&fx, &fx.token_a.id, "shop.example.com");
    let challenge = fx
        .broker
        .begin_acme_mock(&fx.token_a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    fx.resolver
        .set_txt(&challenge.txt_name, vec![challenge.txt_value.clone()]);
    let first = fx
        .broker
        .complete_acme_mock(&fx.token_a.id, "shop.example.com")
        .unwrap();
    assert_eq!(first.cert_status, CertStatus::IssuedMock);
    // Retry without a new begin (the deadline-503 retry shape).
    let retry = fx
        .broker
        .complete_acme_mock(&fx.token_a.id, "shop.example.com")
        .expect("retry after issued_mock must be idempotent success");
    assert_eq!(retry.cert_status, CertStatus::IssuedMock);
    assert_eq!(retry.cert_not_after, first.cert_not_after);
    let issued_audits = fx
        .store
        .list_audit(100)
        .unwrap()
        .iter()
        .filter(|e| e.event == "domain_acme_issued_mock")
        .count();
    assert_eq!(issued_audits, 1, "retry must not re-issue or re-audit");

    // Concurrent double-complete of one challenge.
    verified_domain(&fx, &fx.token_a.id, "race.example.com");
    let challenge = fx
        .broker
        .begin_acme_mock(&fx.token_a.id, "race.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    fx.resolver
        .set_txt(&challenge.txt_name, vec![challenge.txt_value.clone()]);
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut joins = Vec::new();
    for _ in 0..2 {
        let store = fx.store.clone();
        let resolver = fx.resolver.clone();
        let token_id = fx.token_a.id.clone();
        let barrier = barrier.clone();
        joins.push(std::thread::spawn(move || {
            barrier.wait();
            store.complete_acme_mock(&token_id, "race.example.com", resolver.as_ref(), None)
        }));
    }
    for join in joins {
        let row = join
            .join()
            .unwrap()
            .expect("both concurrent completions observe success");
        assert_eq!(row.cert_status, CertStatus::IssuedMock);
    }
    let issued_audits = fx
        .store
        .list_audit(100)
        .unwrap()
        .iter()
        .filter(|e| e.event == "domain_acme_issued_mock")
        .count();
    assert_eq!(issued_audits, 2, "exactly one issuance audit per challenge");
    fx.broker.shutdown().await;
}

/// Lab.31 D residual (b): retrying `complete_acme_mock` after
/// the `issued_mock` has EXPIRED must not return the expired
/// cert and must not silently re-issue: it fails with a named
/// expired error telling the caller to begin a fresh challenge,
/// audit counts stay put, another token learns nothing, and a
/// fresh begin + complete then re-issues exactly once (second
/// issuance audit), after which retry is idempotent again.
/// Mock only: no Pebble, no real CA.
#[test]
fn acme_complete_retry_after_issued_mock_expired_needs_fresh_begin() {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-acme-expired-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    let store = TokenStore::open(&db).unwrap();
    let (a, _) = store
        .create_token(NewToken {
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let (b, _) = store
        .create_token(NewToken {
            slug: Some("shop-b".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let resolver = StaticResolver::new();
    let row = store
        .register_domain(&a.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&a.id, "shop.example.com", BASE, &resolver)
        .unwrap();
    let audit_count = |store: &TokenStore, event: &str| {
        store
            .list_audit(100)
            .unwrap()
            .iter()
            .filter(|e| e.event == event)
            .count()
    };

    let first_challenge = store
        .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    resolver.set_txt(
        &first_challenge.txt_name,
        vec![first_challenge.txt_value.clone()],
    );
    let issued = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(issued.cert_status, CertStatus::IssuedMock);
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 1);
    assert_eq!(audit_count(&store, "domain_acme_begin"), 1);

    // Age the mock cert past expiry directly in the DB.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let changed = conn
            .execute(
                "UPDATE custom_domains SET cert_not_after = 1 WHERE domain = ?1",
                rusqlite::params!["shop.example.com"],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }

    // Retry without a fresh begin: named expired error, no
    // expired cert returned, no silent re-issue, no new audit.
    let err = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .expect_err("expired issued_mock must not be returned as success");
    assert!(
        err.to_string().contains("expired"),
        "error must name the expiry: {err}"
    );
    assert!(
        err.to_string().contains("begin"),
        "error must tell the caller to begin again: {err}"
    );
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.cert_status, CertStatus::IssuedMock);
    assert_eq!(row.cert_not_after, Some(1), "no silent re-issue on retry");
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 1);
    assert_eq!(audit_count(&store, "domain_acme_begin"), 1);

    // Another token gets no expiry detail about A's domain.
    let err = store
        .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
        .expect_err("another token cannot complete A's domain");
    assert!(
        !err.to_string().contains("expired"),
        "wrong token must not learn expiry state: {err}"
    );

    // Fresh begin (new challenge) + complete re-issues once.
    let second_challenge = store
        .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    assert_ne!(second_challenge.token, first_challenge.token);
    resolver.set_txt(
        &second_challenge.txt_name,
        vec![second_challenge.txt_value.clone()],
    );
    let reissued = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(reissued.cert_status, CertStatus::IssuedMock);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        reissued.cert_not_after.is_some_and(|t| t > now),
        "re-issued cert is unexpired: {:?}",
        reissued.cert_not_after
    );
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 2);
    assert_eq!(audit_count(&store, "domain_acme_begin"), 2);

    // Retry of the fresh issuance is idempotent again.
    let retry = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .expect("retry after fresh issued_mock is idempotent");
    assert_eq!(retry.cert_not_after, reissued.cert_not_after);
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// lab.32 D residual: a corrupt `issued_mock` row whose
/// `cert_not_after` is NULL must fail closed with a named
/// missing-validity error (never returned as success, never
/// silently re-issued, no extra audit), another token learns
/// nothing, and a fresh begin + complete re-issues exactly once.
/// Mock only: no Pebble, no real CA.
#[test]
fn acme_complete_retry_issued_mock_missing_validity_needs_fresh_begin() {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-acme-missing-validity-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    let store = TokenStore::open(&db).unwrap();
    let (a, _) = store
        .create_token(NewToken {
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let (b, _) = store
        .create_token(NewToken {
            slug: Some("shop-b".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let resolver = StaticResolver::new();
    let row = store
        .register_domain(&a.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&a.id, "shop.example.com", BASE, &resolver)
        .unwrap();
    let audit_count = |store: &TokenStore, event: &str| {
        store
            .list_audit(100)
            .unwrap()
            .iter()
            .filter(|e| e.event == event)
            .count()
    };

    let first_challenge = store
        .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    resolver.set_txt(
        &first_challenge.txt_name,
        vec![first_challenge.txt_value.clone()],
    );
    let issued = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(issued.cert_status, CertStatus::IssuedMock);
    assert!(issued.cert_not_after.is_some());
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 1);
    assert_eq!(audit_count(&store, "domain_acme_begin"), 1);

    // Corrupt the row: issued_mock with no validity stamp.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let changed = conn
            .execute(
                "UPDATE custom_domains SET cert_not_after = NULL WHERE domain = ?1",
                rusqlite::params!["shop.example.com"],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }

    // Retry without a fresh begin: named missing-validity error,
    // corrupt row not returned, no silent re-issue, no new audit.
    let err = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .expect_err("issued_mock without validity must not be returned as success");
    assert!(
        err.to_string().contains("validity missing"),
        "error must name the missing validity: {err}"
    );
    assert!(
        err.to_string().contains("begin"),
        "error must tell the caller to begin again: {err}"
    );
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.cert_status, CertStatus::IssuedMock);
    assert_eq!(row.cert_not_after, None, "no silent re-issue on retry");
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 1);
    assert_eq!(audit_count(&store, "domain_acme_begin"), 1);

    // Another token gets no validity detail about A's domain.
    let err = store
        .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
        .expect_err("another token cannot complete A's domain");
    assert!(
        !err.to_string().contains("validity")
            && !err.to_string().contains("missing")
            && !err.to_string().contains("expired"),
        "wrong token must not learn validity state: {err}"
    );

    // Fresh begin (new challenge) + complete re-issues once.
    let second_challenge = store
        .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    assert_ne!(second_challenge.token, first_challenge.token);
    resolver.set_txt(
        &second_challenge.txt_name,
        vec![second_challenge.txt_value.clone()],
    );
    let reissued = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(reissued.cert_status, CertStatus::IssuedMock);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        reissued.cert_not_after.is_some_and(|t| t > now),
        "re-issued cert is unexpired: {:?}",
        reissued.cert_not_after
    );
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 2);
    assert_eq!(audit_count(&store, "domain_acme_begin"), 2);

    // Retry of the fresh issuance is idempotent again.
    let retry = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .expect("retry after fresh issued_mock is idempotent");
    assert_eq!(retry.cert_not_after, reissued.cert_not_after);
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Resolver that parks the losing completion inside
/// `check_acme_challenge` (after it read the pending challenge,
/// before its UPDATE) until the test releases it, so the
/// `changed == 0` race branch is hit deterministically, not by
/// timing luck. Mock only: no network.
struct BlockingTxtResolver {
    txt_value: String,
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl DnsResolver for BlockingTxtResolver {
    fn txt(&self, _name: &str) -> Result<Vec<String>, DnsError> {
        let _ = self.entered.send(());
        // Bounded park: if the test body panics before release,
        // this thread still finishes instead of hanging the suite.
        let _ = self
            .release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(30));
        Ok(vec![self.txt_value.clone()])
    }

    fn cname(&self, _name: &str) -> Result<Vec<String>, DnsError> {
        Err(DnsError::NotFound)
    }
}

/// lab.33 D residual: the `changed == 0` race branch (a
/// concurrent completion wins, then the row's validity is
/// corrupted to NULL before the loser UPDATEs) must fail closed
/// with the same named missing-validity error as the plain
/// retry path (lab.32) — never the generic "challenge changed"
/// error, never success, no re-issue, no extra audit. The loser
/// is parked inside challenge checking while the winner
/// completes and the row is corrupted, so the loser provably
/// takes the `changed == 0` branch rather than the
/// no-pending-challenge branch. Mock only: no Pebble, no real CA.
#[test]
fn acme_complete_race_loser_issued_mock_missing_validity_needs_fresh_begin() {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-acme-race-missing-validity-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    let store = TokenStore::open(&db).unwrap();
    let (a, _) = store
        .create_token(NewToken {
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let (b, _) = store
        .create_token(NewToken {
            slug: Some("shop-b".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let resolver = StaticResolver::new();
    let row = store
        .register_domain(&a.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&a.id, "shop.example.com", BASE, &resolver)
        .unwrap();
    let audit_count = |store: &TokenStore, event: &str| {
        store
            .list_audit(100)
            .unwrap()
            .iter()
            .filter(|e| e.event == event)
            .count()
    };

    let challenge = store
        .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    resolver.set_txt(&challenge.txt_name, vec![challenge.txt_value.clone()]);

    // Loser: reads the pending challenge, then parks inside the
    // DNS check before its UPDATE.
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let blocking = BlockingTxtResolver {
        txt_value: challenge.txt_value.clone(),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    };
    let loser_store = store.clone();
    let loser_token = a.id.clone();
    let loser = std::thread::spawn(move || {
        loser_store.complete_acme_mock(&loser_token, "shop.example.com", &blocking, None)
    });
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("loser must reach the DNS check with the challenge still pending");

    // Winner completes the same challenge while the loser is
    // parked, then the issued row is corrupted to NULL validity.
    let issued = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(issued.cert_status, CertStatus::IssuedMock);
    assert!(issued.cert_not_after.is_some());
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let changed = conn
            .execute(
                "UPDATE custom_domains SET cert_not_after = NULL WHERE domain = ?1",
                rusqlite::params!["shop.example.com"],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }

    // Release the loser: its UPDATE matches no pending row
    // (changed == 0) and it must observe the corrupt row.
    release_tx.send(()).unwrap();
    let err = loser
        .join()
        .unwrap()
        .expect_err("race loser over a NULL-validity row must not succeed");
    assert!(
        err.to_string().contains("validity missing"),
        "changed == 0 branch must name the missing validity: {err}"
    );
    assert!(
        err.to_string().contains("begin"),
        "error must tell the caller to begin again: {err}"
    );
    assert!(
        !err.to_string().contains("challenge changed") && !err.to_string().contains("no pending"),
        "named error must replace both generic race/retry errors: {err}"
    );
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.cert_status, CertStatus::IssuedMock);
    assert_eq!(row.cert_not_after, None, "loser must not re-issue");
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 1);
    assert_eq!(audit_count(&store, "domain_acme_begin"), 1);

    // Another token still learns nothing about the corrupt row.
    let err = store
        .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
        .expect_err("another token cannot complete A's domain");
    assert!(
        !err.to_string().contains("validity")
            && !err.to_string().contains("missing")
            && !err.to_string().contains("expired"),
        "wrong token must not learn validity state: {err}"
    );

    // Fresh begin + complete re-issues exactly once; retry of
    // the fresh issuance is idempotent again.
    let second_challenge = store
        .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    assert_ne!(second_challenge.token, challenge.token);
    resolver.set_txt(
        &second_challenge.txt_name,
        vec![second_challenge.txt_value.clone()],
    );
    let reissued = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(reissued.cert_status, CertStatus::IssuedMock);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        reissued.cert_not_after.is_some_and(|t| t > now),
        "re-issued cert is unexpired: {:?}",
        reissued.cert_not_after
    );
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 2);
    assert_eq!(audit_count(&store, "domain_acme_begin"), 2);
    let retry = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .expect("retry after fresh issued_mock is idempotent");
    assert_eq!(retry.cert_not_after, reissued.cert_not_after);
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// lab.34 D residual: the `changed == 0` race branch with an
/// EXPIRED `issued_mock` (concurrent completion wins, then the
/// row ages past expiry before the loser UPDATEs) must fail
/// closed with the same named expired error as the plain retry
/// path (lab.31) — never the generic "challenge changed" error,
/// never success, no re-issue, no extra audit. The loser is
/// parked inside challenge checking while the winner completes
/// and the row is aged, so the loser provably takes the
/// `changed == 0` branch rather than the no-pending branch.
/// Mock only: no Pebble, no real CA.
#[test]
fn acme_complete_race_loser_issued_mock_expired_needs_fresh_begin() {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-acme-race-expired-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    let store = TokenStore::open(&db).unwrap();
    let (a, _) = store
        .create_token(NewToken {
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let (b, _) = store
        .create_token(NewToken {
            slug: Some("shop-b".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let resolver = StaticResolver::new();
    let row = store
        .register_domain(&a.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&a.id, "shop.example.com", BASE, &resolver)
        .unwrap();
    let audit_count = |store: &TokenStore, event: &str| {
        store
            .list_audit(100)
            .unwrap()
            .iter()
            .filter(|e| e.event == event)
            .count()
    };

    let challenge = store
        .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    resolver.set_txt(&challenge.txt_name, vec![challenge.txt_value.clone()]);

    // Loser: reads the pending challenge, then parks inside the
    // DNS check before its UPDATE.
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let blocking = BlockingTxtResolver {
        txt_value: challenge.txt_value.clone(),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    };
    let loser_store = store.clone();
    let loser_token = a.id.clone();
    let loser = std::thread::spawn(move || {
        loser_store.complete_acme_mock(&loser_token, "shop.example.com", &blocking, None)
    });
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("loser must reach the DNS check with the challenge still pending");

    // Winner completes the same challenge while the loser is
    // parked, then the issued row ages past expiry.
    let issued = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(issued.cert_status, CertStatus::IssuedMock);
    assert!(issued.cert_not_after.is_some());
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let changed = conn
            .execute(
                "UPDATE custom_domains SET cert_not_after = 1 WHERE domain = ?1",
                rusqlite::params!["shop.example.com"],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }

    // Release the loser: its UPDATE matches no pending row
    // (changed == 0) and it must observe the expired row.
    release_tx.send(()).unwrap();
    let err = loser
        .join()
        .unwrap()
        .expect_err("race loser over an expired row must not succeed");
    assert!(
        err.to_string().contains("expired"),
        "changed == 0 branch must name the expiry: {err}"
    );
    assert!(
        err.to_string().contains("begin"),
        "error must tell the caller to begin again: {err}"
    );
    assert!(
        !err.to_string().contains("challenge changed")
            && !err.to_string().contains("no pending")
            && !err.to_string().contains("validity missing"),
        "named expired error must replace both generic errors: {err}"
    );
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.cert_status, CertStatus::IssuedMock);
    assert_eq!(row.cert_not_after, Some(1), "loser must not re-issue");
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 1);
    assert_eq!(audit_count(&store, "domain_acme_begin"), 1);

    // Another token still learns nothing about the expired row.
    let err = store
        .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
        .expect_err("another token cannot complete A's domain");
    assert!(
        !err.to_string().contains("expired")
            && !err.to_string().contains("validity")
            && !err.to_string().contains("missing"),
        "wrong token must not learn expiry state: {err}"
    );

    // Fresh begin + complete re-issues exactly once; retry of
    // the fresh issuance is idempotent again.
    let second_challenge = store
        .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    assert_ne!(second_challenge.token, challenge.token);
    resolver.set_txt(
        &second_challenge.txt_name,
        vec![second_challenge.txt_value.clone()],
    );
    let reissued = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(reissued.cert_status, CertStatus::IssuedMock);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        reissued.cert_not_after.is_some_and(|t| t > now),
        "re-issued cert is unexpired: {:?}",
        reissued.cert_not_after
    );
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 2);
    assert_eq!(audit_count(&store, "domain_acme_begin"), 2);
    let retry = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .expect("retry after fresh issued_mock is idempotent");
    assert_eq!(retry.cert_not_after, reissued.cert_not_after);
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// lab.35 D residual: the `changed == 0` race branch with a
/// REVOKED domain (concurrent completion wins, then the owner
/// revokes before the loser UPDATEs) must fail closed with a
/// named revoked error and the re-register/verify recovery —
/// never the generic "challenge changed" error, never success,
/// no re-issue, no extra ACME audit. The loser is parked inside
/// challenge checking while the winner completes and the domain
/// is revoked, so the loser provably takes the `changed == 0`
/// branch rather than the no-pending branch (which is then also
/// checked by name on a plain retry). Mock only: no Pebble, no
/// real CA.
#[test]
fn acme_complete_race_loser_revoked_domain_needs_reregister() {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-acme-race-revoked-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    let store = TokenStore::open(&db).unwrap();
    let (a, _) = store
        .create_token(NewToken {
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let (b, _) = store
        .create_token(NewToken {
            slug: Some("shop-b".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let resolver = StaticResolver::new();
    let row = store
        .register_domain(&a.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&a.id, "shop.example.com", BASE, &resolver)
        .unwrap();
    let audit_count = |store: &TokenStore, event: &str| {
        store
            .list_audit(100)
            .unwrap()
            .iter()
            .filter(|e| e.event == event)
            .count()
    };

    let challenge = store
        .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    resolver.set_txt(&challenge.txt_name, vec![challenge.txt_value.clone()]);

    // Loser: reads the pending challenge, then parks inside the
    // DNS check before its UPDATE.
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let blocking = BlockingTxtResolver {
        txt_value: challenge.txt_value.clone(),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    };
    let loser_store = store.clone();
    let loser_token = a.id.clone();
    let loser = std::thread::spawn(move || {
        loser_store.complete_acme_mock(&loser_token, "shop.example.com", &blocking, None)
    });
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("loser must reach the DNS check with the challenge still pending");

    // Winner completes the same challenge while the loser is
    // parked, then the owner revokes the domain.
    let issued = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(issued.cert_status, CertStatus::IssuedMock);
    assert!(store.revoke_domain(&a.id, "shop.example.com").unwrap());

    // Release the loser: its UPDATE matches no pending,
    // non-revoked row (changed == 0) and it must observe the
    // revocation by name.
    release_tx.send(()).unwrap();
    let err = loser
        .join()
        .unwrap()
        .expect_err("race loser over a revoked row must not succeed");
    assert!(
        err.to_string().contains("revoked"),
        "changed == 0 branch must name the revocation: {err}"
    );
    assert!(
        err.to_string().contains("re-register"),
        "error must name the re-register recovery: {err}"
    );
    assert!(
        !err.to_string().contains("challenge changed")
            && !err.to_string().contains("no pending")
            && !err.to_string().contains("expired")
            && !err.to_string().contains("validity"),
        "named revoked error must replace both generic errors: {err}"
    );
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert!(row.is_revoked(), "loser must not un-revoke");
    assert_eq!(row.cert_status, CertStatus::None);
    assert_eq!(row.cert_not_after, None, "loser must not re-issue");
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 1);
    assert_eq!(audit_count(&store, "domain_acme_begin"), 1);
    assert_eq!(audit_count(&store, "domain_revoke"), 1);

    // Plain retry (no-pending branch) names the revocation too,
    // and a fresh begin on the revoked row still refuses.
    let err = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .expect_err("retry over a revoked row must not succeed");
    assert!(
        err.to_string().contains("revoked") && !err.to_string().contains("no pending"),
        "no-pending branch must name the revocation: {err}"
    );
    assert!(
        store
            .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
            .is_err(),
        "begin on a revoked row must refuse"
    );
    assert_eq!(audit_count(&store, "domain_acme_begin"), 1);

    // Another token still learns nothing about the revoked row.
    let err = store
        .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
        .expect_err("another token cannot complete A's domain");
    assert!(
        !err.to_string().contains("revoked")
            && !err.to_string().contains("expired")
            && !err.to_string().contains("validity"),
        "wrong token must not learn revocation state: {err}"
    );

    // Recovery exactly as named: same token re-registers,
    // re-verifies with the fresh challenge, then begin +
    // complete re-issues exactly once; retry is idempotent.
    let row = store
        .register_domain(&a.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    assert_eq!(row.status, DomainStatus::Pending);
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&a.id, "shop.example.com", BASE, &resolver)
        .unwrap();
    let second_challenge = store
        .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    assert_ne!(second_challenge.token, challenge.token);
    resolver.set_txt(
        &second_challenge.txt_name,
        vec![second_challenge.txt_value.clone()],
    );
    let reissued = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(reissued.cert_status, CertStatus::IssuedMock);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        reissued.cert_not_after.is_some_and(|t| t > now),
        "re-issued cert is unexpired: {:?}",
        reissued.cert_not_after
    );
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 2);
    assert_eq!(audit_count(&store, "domain_acme_begin"), 2);
    let retry = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .expect("retry after fresh issued_mock is idempotent");
    assert_eq!(retry.cert_not_after, reissued.cert_not_after);
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// lab.36 D residual: the `changed == 0` race branch with a
/// FAILED challenge (the concurrent completion's validation
/// fails while the loser is parked inside its own DNS check)
/// must name the failed validation and the fresh `begin`, the
/// same outcome the completing caller saw — never the generic
/// "challenge changed" error, never success, no re-issue, no
/// extra audit. Another token still learns nothing. The loser
/// is parked inside challenge checking while the winner fails,
/// so the loser provably takes the `changed == 0` branch
/// rather than the no-pending branch. Mock only: no Pebble,
/// no real CA.
#[test]
fn acme_complete_race_loser_failed_challenge_needs_fresh_begin() {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-acme-race-failed-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    let store = TokenStore::open(&db).unwrap();
    let (a, _) = store
        .create_token(NewToken {
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let (b, _) = store
        .create_token(NewToken {
            slug: Some("shop-b".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let resolver = StaticResolver::new();
    let row = store
        .register_domain(&a.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&a.id, "shop.example.com", BASE, &resolver)
        .unwrap();
    let audit_count = |store: &TokenStore, event: &str| {
        store
            .list_audit(100)
            .unwrap()
            .iter()
            .filter(|e| e.event == event)
            .count()
    };

    let challenge = store
        .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    // The winner sees a wrong TXT and fails the challenge; the
    // loser's blocking resolver still returns the correct value.
    resolver.set_txt(&challenge.txt_name, vec!["wrong-value".into()]);

    // Loser: reads the pending challenge, then parks inside the
    // DNS check before its UPDATE.
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let blocking = BlockingTxtResolver {
        txt_value: challenge.txt_value.clone(),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    };
    let loser_store = store.clone();
    let loser_token = a.id.clone();
    let loser = std::thread::spawn(move || {
        loser_store.complete_acme_mock(&loser_token, "shop.example.com", &blocking, None)
    });
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("loser must reach the DNS check with the challenge still pending");

    // Winner completes the same challenge while the loser is
    // parked and its validation fails.
    let err = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .expect_err("wrong TXT must fail the winner's completion");
    assert!(
        err.to_string().contains("validation failed"),
        "winner observes the named failure: {err}"
    );
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.cert_status, CertStatus::Failed);
    assert_eq!(row.cert_not_after, None);
    assert_eq!(audit_count(&store, "domain_acme_failed"), 1);

    // Release the loser: its UPDATE matches no pending row
    // (changed == 0) and it must observe the failed challenge
    // by name, not the generic race error.
    release_tx.send(()).unwrap();
    let err = loser
        .join()
        .unwrap()
        .expect_err("race loser over a failed challenge must not succeed");
    assert!(
        err.to_string().contains("validation failed"),
        "changed == 0 branch must name the failed validation: {err}"
    );
    assert!(
        err.to_string().contains("begin"),
        "error must tell the caller to begin again: {err}"
    );
    assert!(
        !err.to_string().contains("challenge changed")
            && !err.to_string().contains("no pending")
            && !err.to_string().contains("revoked")
            && !err.to_string().contains("expired")
            && !err.to_string().contains("validity"),
        "named failed error must replace both generic errors: {err}"
    );
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.cert_status, CertStatus::Failed);
    assert_eq!(row.cert_not_after, None, "loser must not re-issue");
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 0);
    assert_eq!(audit_count(&store, "domain_acme_begin"), 1);
    assert_eq!(audit_count(&store, "domain_acme_failed"), 1);

    // Plain retry (no-pending branch) names the failure too.
    let err = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .expect_err("retry over a failed challenge must not succeed");
    assert!(
        err.to_string().contains("validation failed")
            && err.to_string().contains("begin")
            && !err.to_string().contains("no pending"),
        "no-pending branch must name the failure: {err}"
    );

    // Another token still learns nothing about the failed row.
    let err = store
        .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
        .expect_err("another token cannot complete A's domain");
    assert!(
        !err.to_string().contains("failed")
            && !err.to_string().contains("validation")
            && !err.to_string().contains("revoked")
            && !err.to_string().contains("expired")
            && !err.to_string().contains("validity"),
        "wrong token must not learn failure state: {err}"
    );

    // Recovery exactly as named: fresh begin + correct TXT
    // re-issues exactly once; retry is idempotent.
    let second_challenge = store
        .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    assert_ne!(second_challenge.token, challenge.token);
    resolver.set_txt(
        &second_challenge.txt_name,
        vec![second_challenge.txt_value.clone()],
    );
    let reissued = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(reissued.cert_status, CertStatus::IssuedMock);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        reissued.cert_not_after.is_some_and(|t| t > now),
        "re-issued cert is unexpired: {:?}",
        reissued.cert_not_after
    );
    assert_eq!(audit_count(&store, "domain_acme_begin"), 2);
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 1);
    assert_eq!(audit_count(&store, "domain_acme_failed"), 1);
    let retry = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .expect("retry after fresh issued_mock is idempotent");
    assert_eq!(retry.cert_not_after, reissued.cert_not_after);
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// lab.36 D residual: the `changed == 0` race branch when the
/// row has changed hands — the loser read its own pending
/// challenge, then (while it is parked inside the DNS check)
/// the owner revokes, the anti-takeover freeze elapses, another
/// token reclaims/verifies/begins/completes and finally revokes
/// the domain. The released loser must get only the generic
/// race error: naming the other token's revoked state would
/// leak it and would mislead the loser into a re-register the
/// freeze refuses. No re-issue, no ownership disturbance, no
/// extra audit; the new owner recovers exactly as its own
/// revoked error names. Mock only: no Pebble, no real CA.
#[test]
fn acme_complete_race_loser_other_token_revoked_row_stays_generic() {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-acme-race-other-token-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    let store = TokenStore::open(&db).unwrap();
    let (a, _) = store
        .create_token(NewToken {
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let (b, _) = store
        .create_token(NewToken {
            slug: Some("shop-b".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let resolver = StaticResolver::new();
    let row = store
        .register_domain(&a.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&a.id, "shop.example.com", BASE, &resolver)
        .unwrap();
    let audit_count = |store: &TokenStore, event: &str| {
        store
            .list_audit(100)
            .unwrap()
            .iter()
            .filter(|e| e.event == event)
            .count()
    };

    let challenge = store
        .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    resolver.set_txt(&challenge.txt_name, vec![challenge.txt_value.clone()]);

    // Loser (token A): reads the pending challenge, then parks
    // inside the DNS check before its UPDATE.
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let blocking = BlockingTxtResolver {
        txt_value: challenge.txt_value.clone(),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    };
    let loser_store = store.clone();
    let loser_token = a.id.clone();
    let loser = std::thread::spawn(move || {
        loser_store.complete_acme_mock(&loser_token, "shop.example.com", &blocking, None)
    });
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("loser must reach the DNS check with the challenge still pending");

    // While the loser is parked: A revokes, the freeze elapses
    // (backdated, the same time compression the expiry tests
    // use), B reclaims, re-verifies, begins, completes, revokes.
    assert!(store.revoke_domain(&a.id, "shop.example.com").unwrap());
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let changed = conn
            .execute(
                "UPDATE custom_domains SET revoked_at = revoked_at - ?1 \
                 WHERE domain = ?2",
                rusqlite::params![DOMAIN_REVOKE_FREEZE_SECS + 60, "shop.example.com"],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }
    let row = store
        .register_domain(&b.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    assert_eq!(row.token_id, b.id);
    assert_eq!(row.status, DomainStatus::Pending);
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&b.id, "shop.example.com", BASE, &resolver)
        .unwrap();
    let b_challenge = store
        .begin_acme_mock(&b.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    resolver.set_txt(&b_challenge.txt_name, vec![b_challenge.txt_value.clone()]);
    let issued = store
        .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(issued.cert_status, CertStatus::IssuedMock);
    assert!(store.revoke_domain(&b.id, "shop.example.com").unwrap());
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.token_id, b.id);
    assert!(row.is_revoked());

    // Release the loser: its UPDATE matches no pending row of
    // token A (changed == 0). The error must stay the generic
    // race error — B's revoked state must not leak, and A must
    // not be sent to a re-register the freeze would refuse.
    release_tx.send(()).unwrap();
    let err = loser
        .join()
        .unwrap()
        .expect_err("race loser over another token's row must not succeed");
    assert!(
        err.to_string()
            .contains("challenge changed during completion"),
        "changed == 0 branch must stay generic for another token's row: {err}"
    );
    assert!(
        !err.to_string().contains("revoked")
            && !err.to_string().contains("re-register")
            && !err.to_string().contains("expired")
            && !err.to_string().contains("validity")
            && !err.to_string().contains("failed")
            && !err.to_string().contains("validation")
            && !err.to_string().contains("issued")
            && !err.to_string().contains("begin"),
        "loser must not learn the other token's row state: {err}"
    );
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.token_id, b.id, "loser must not disturb ownership");
    assert!(row.is_revoked(), "loser must not un-revoke B's row");
    assert_eq!(row.cert_status, CertStatus::None);
    assert_eq!(row.cert_not_after, None, "loser must not re-issue");
    assert_eq!(audit_count(&store, "domain_acme_begin"), 2);
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 1);
    assert_eq!(audit_count(&store, "domain_acme_failed"), 0);
    assert_eq!(audit_count(&store, "domain_revoke"), 2);

    // Plain retry by A (no-pending branch) is generic too, and
    // a fresh begin by A refuses without naming B's state in
    // the completion error above.
    let err = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .expect_err("retry over another token's row must not succeed");
    assert!(
        err.to_string().contains("no pending")
            && !err.to_string().contains("revoked")
            && !err.to_string().contains("re-register")
            && !err.to_string().contains("failed")
            && !err.to_string().contains("validation")
            && !err.to_string().contains("expired")
            && !err.to_string().contains("validity"),
        "no-pending branch must stay generic for another token's row: {err}"
    );
    assert!(
        store
            .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
            .is_err(),
        "begin by the former owner must refuse"
    );
    assert_eq!(audit_count(&store, "domain_acme_begin"), 2);

    // The current owner recovers exactly as its own revoked
    // error names: re-register, re-verify, begin, complete.
    let row = store
        .register_domain(&b.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    assert_eq!(row.status, DomainStatus::Pending);
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&b.id, "shop.example.com", BASE, &resolver)
        .unwrap();
    let second_challenge = store
        .begin_acme_mock(&b.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    assert_ne!(second_challenge.token, b_challenge.token);
    resolver.set_txt(
        &second_challenge.txt_name,
        vec![second_challenge.txt_value.clone()],
    );
    let reissued = store
        .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(reissued.cert_status, CertStatus::IssuedMock);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        reissued.cert_not_after.is_some_and(|t| t > now),
        "re-issued cert is unexpired: {:?}",
        reissued.cert_not_after
    );
    assert_eq!(audit_count(&store, "domain_acme_begin"), 3);
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 2);
    assert_eq!(audit_count(&store, "domain_revoke"), 2);
    let retry = store
        .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
        .expect("retry after fresh issued_mock is idempotent");
    assert_eq!(retry.cert_not_after, reissued.cert_not_after);
    assert_eq!(audit_count(&store, "domain_acme_issued_mock"), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// lab.37 D residual: the `changed == 0` race branch when the
/// row has changed hands to ANOTHER token and sits in a named
/// state (issued / expired / NULL-validity / failed) at the
/// loser's UPDATE. The lab.36 revoked variant proved the
/// token-scope mechanism for one state; each state below is
/// measured separately: the parked loser (former owner) must
/// get exactly the generic race error, learn nothing about the
/// other token's row, and never observe it as success, while
/// the current owner still observes its own state by name (or
/// idempotent success for unexpired issued_mock). Mock only:
/// no Pebble, no real CA.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OtherTokenRowState {
    Issued,
    Expired,
    MissingValidity,
    Failed,
}

fn assert_no_acme_state_leak(err: &str, context: &str) {
    for word in [
        "revoked",
        "re-register",
        "expired",
        "validity",
        "failed",
        "validation",
        "issued",
        "begin",
    ] {
        assert!(
            !err.contains(word),
            "{context} must not leak '{word}' about another token's row: {err}"
        );
    }
}

fn acme_race_loser_other_token_row_state_stays_generic(state: OtherTokenRowState) {
    let label = match state {
        OtherTokenRowState::Issued => "issued",
        OtherTokenRowState::Expired => "expired",
        OtherTokenRowState::MissingValidity => "missing-validity",
        OtherTokenRowState::Failed => "failed",
    };
    let dir = std::env::temp_dir().join(format!(
        "tunnello-acme-race-other-token-{label}-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    let store = TokenStore::open(&db).unwrap();
    let (a, _) = store
        .create_token(NewToken {
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let (b, _) = store
        .create_token(NewToken {
            slug: Some("shop-b".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let resolver = StaticResolver::new();
    let row = store
        .register_domain(&a.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&a.id, "shop.example.com", BASE, &resolver)
        .unwrap();
    let audit_count = |store: &TokenStore, event: &str| {
        store
            .list_audit(100)
            .unwrap()
            .iter()
            .filter(|e| e.event == event)
            .count()
    };

    let challenge = store
        .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    resolver.set_txt(&challenge.txt_name, vec![challenge.txt_value.clone()]);

    // Loser (token A): reads the pending challenge, then parks
    // inside the DNS check before its UPDATE.
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let blocking = BlockingTxtResolver {
        txt_value: challenge.txt_value.clone(),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    };
    let loser_store = store.clone();
    let loser_id = a.id.clone();
    let loser = std::thread::spawn(move || {
        loser_store.complete_acme_mock(&loser_id, "shop.example.com", &blocking, None)
    });
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("loser must reach the DNS check with the challenge still pending");

    // While the loser is parked: A revokes, the freeze elapses
    // (backdated, the same time compression the expiry tests
    // use), B reclaims, re-verifies, begins, and its row lands
    // in the state under test.
    assert!(store.revoke_domain(&a.id, "shop.example.com").unwrap());
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let changed = conn
            .execute(
                "UPDATE custom_domains SET revoked_at = revoked_at - ?1 \
                 WHERE domain = ?2",
                rusqlite::params![DOMAIN_REVOKE_FREEZE_SECS + 60, "shop.example.com"],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }
    let row = store
        .register_domain(&b.id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    assert_eq!(row.token_id, b.id);
    assert_eq!(row.status, DomainStatus::Pending);
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&b.id, "shop.example.com", BASE, &resolver)
        .unwrap();
    let b_challenge = store
        .begin_acme_mock(&b.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    match state {
        OtherTokenRowState::Failed => {
            resolver.set_txt(&b_challenge.txt_name, vec!["wrong-value".into()]);
            let err = store
                .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
                .expect_err("wrong TXT must fail B's completion");
            assert!(
                err.to_string().contains("validation failed"),
                "owner observes the named failure: {err}"
            );
        }
        _ => {
            resolver.set_txt(&b_challenge.txt_name, vec![b_challenge.txt_value.clone()]);
            let issued = store
                .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
                .unwrap();
            assert_eq!(issued.cert_status, CertStatus::IssuedMock);
            assert!(issued.cert_not_after.is_some());
            let corrupt = match state {
                OtherTokenRowState::Expired => {
                    Some("UPDATE custom_domains SET cert_not_after = 1 WHERE domain = ?1")
                }
                OtherTokenRowState::MissingValidity => {
                    Some("UPDATE custom_domains SET cert_not_after = NULL WHERE domain = ?1")
                }
                _ => None,
            };
            if let Some(sql) = corrupt {
                let conn = rusqlite::Connection::open(&db).unwrap();
                let changed = conn
                    .execute(sql, rusqlite::params!["shop.example.com"])
                    .unwrap();
                assert_eq!(changed, 1);
            }
        }
    }
    // The state really is present on B's row before the loser
    // UPDATEs, so a generic loser error is evidence, not luck.
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.token_id, b.id);
    assert_eq!(row.status, DomainStatus::Verified);
    assert!(!row.is_revoked());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    match state {
        OtherTokenRowState::Issued => {
            assert_eq!(row.cert_status, CertStatus::IssuedMock);
            assert!(row.cert_not_after.is_some_and(|t| t > now));
        }
        OtherTokenRowState::Expired => {
            assert_eq!(row.cert_status, CertStatus::IssuedMock);
            assert_eq!(row.cert_not_after, Some(1));
        }
        OtherTokenRowState::MissingValidity => {
            assert_eq!(row.cert_status, CertStatus::IssuedMock);
            assert_eq!(row.cert_not_after, None);
        }
        OtherTokenRowState::Failed => {
            assert_eq!(row.cert_status, CertStatus::Failed);
            assert_eq!(row.cert_not_after, None);
        }
    }
    let issued_audits = usize::from(state != OtherTokenRowState::Failed);
    let failed_audits = usize::from(state == OtherTokenRowState::Failed);
    assert_eq!(audit_count(&store, "domain_acme_begin"), 2);
    assert_eq!(
        audit_count(&store, "domain_acme_issued_mock"),
        issued_audits
    );
    assert_eq!(audit_count(&store, "domain_acme_failed"), failed_audits);
    assert_eq!(audit_count(&store, "domain_revoke"), 1);

    // Release the loser: its UPDATE matches no pending row of
    // token A (changed == 0). Exactly the generic race error —
    // B's state must not leak and B's issued row must not be
    // returned to A as success.
    release_tx.send(()).unwrap();
    let err = loser
        .join()
        .unwrap()
        .expect_err("race loser over another token's row must not succeed")
        .to_string();
    assert!(
        err.contains("challenge changed during completion") && !err.contains("no pending"),
        "changed == 0 branch must stay generic for another token's {label} row: {err}"
    );
    assert_no_acme_state_leak(&err, "changed == 0 loser error");
    let row_after = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row_after.token_id, b.id, "loser must not disturb ownership");
    assert_eq!(row_after.cert_status, row.cert_status);
    assert_eq!(
        row_after.cert_not_after, row.cert_not_after,
        "loser must not re-issue or clear validity"
    );
    assert_eq!(audit_count(&store, "domain_acme_begin"), 2);
    assert_eq!(
        audit_count(&store, "domain_acme_issued_mock"),
        issued_audits
    );
    assert_eq!(audit_count(&store, "domain_acme_failed"), failed_audits);

    // Plain retry by A (no-pending branch) is generic too.
    let err = store
        .complete_acme_mock(&a.id, "shop.example.com", &resolver, None)
        .expect_err("retry over another token's row must not succeed")
        .to_string();
    assert!(
        err.contains("no pending") && !err.contains("challenge changed"),
        "no-pending branch must stay generic for another token's {label} row: {err}"
    );
    assert_no_acme_state_leak(&err, "no-pending retry error");
    assert!(
        store
            .begin_acme_mock(&a.id, "shop.example.com", AcmeChallengeType::Dns01)
            .is_err(),
        "begin by the former owner must refuse"
    );
    assert_eq!(audit_count(&store, "domain_acme_begin"), 2);

    // The current owner still observes its own state exactly:
    // idempotent success when issued, the named error otherwise.
    match state {
        OtherTokenRowState::Issued => {
            let retry = store
                .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
                .expect("owner retry after issued_mock is idempotent");
            assert_eq!(retry.token_id, b.id);
            assert_eq!(retry.cert_not_after, row.cert_not_after);
        }
        OtherTokenRowState::Expired => {
            let err = store
                .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
                .expect_err("owner over an expired row must not succeed")
                .to_string();
            assert!(
                err.contains("expired") && err.contains("begin") && !err.contains("no pending"),
                "owner keeps the named expired error: {err}"
            );
        }
        OtherTokenRowState::MissingValidity => {
            let err = store
                .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
                .expect_err("owner over a NULL-validity row must not succeed")
                .to_string();
            assert!(
                err.contains("validity missing")
                    && err.contains("begin")
                    && !err.contains("no pending"),
                "owner keeps the named missing-validity error: {err}"
            );
        }
        OtherTokenRowState::Failed => {
            let err = store
                .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
                .expect_err("owner over a failed challenge must not succeed")
                .to_string();
            assert!(
                err.contains("validation failed")
                    && err.contains("begin")
                    && !err.contains("no pending"),
                "owner keeps the named failed error: {err}"
            );
        }
    }
    assert_eq!(audit_count(&store, "domain_acme_begin"), 2);
    assert_eq!(
        audit_count(&store, "domain_acme_issued_mock"),
        issued_audits
    );
    assert_eq!(audit_count(&store, "domain_acme_failed"), failed_audits);

    // Owner recovery exactly as named: fresh begin + correct
    // TXT re-issues exactly once; retry is idempotent.
    let second_challenge = store
        .begin_acme_mock(&b.id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    assert_ne!(second_challenge.token, b_challenge.token);
    resolver.set_txt(
        &second_challenge.txt_name,
        vec![second_challenge.txt_value.clone()],
    );
    let reissued = store
        .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(reissued.cert_status, CertStatus::IssuedMock);
    assert!(reissued.cert_not_after.is_some_and(|t| t > now));
    assert_eq!(audit_count(&store, "domain_acme_begin"), 3);
    assert_eq!(
        audit_count(&store, "domain_acme_issued_mock"),
        issued_audits + 1
    );
    assert_eq!(audit_count(&store, "domain_acme_failed"), failed_audits);
    let retry = store
        .complete_acme_mock(&b.id, "shop.example.com", &resolver, None)
        .expect("retry after fresh issued_mock is idempotent");
    assert_eq!(retry.cert_not_after, reissued.cert_not_after);
    assert_eq!(
        audit_count(&store, "domain_acme_issued_mock"),
        issued_audits + 1
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn acme_complete_race_loser_other_token_issued_row_stays_generic() {
    acme_race_loser_other_token_row_state_stays_generic(OtherTokenRowState::Issued);
}

#[test]
fn acme_complete_race_loser_other_token_expired_row_stays_generic() {
    acme_race_loser_other_token_row_state_stays_generic(OtherTokenRowState::Expired);
}

#[test]
fn acme_complete_race_loser_other_token_missing_validity_row_stays_generic() {
    acme_race_loser_other_token_row_state_stays_generic(OtherTokenRowState::MissingValidity);
}

#[test]
fn acme_complete_race_loser_other_token_failed_row_stays_generic() {
    acme_race_loser_other_token_row_state_stays_generic(OtherTokenRowState::Failed);
}

/// lab.38 D residual: the three `changed == 0` race shapes left
/// unmeasured by lab.37 — row changes hands twice while the
/// loser is parked, another token's row is `challenge_pending`
/// at the loser UPDATE, and the loser is parked past its
/// challenge expiry before its UPDATE — plus the adjacent
/// stale-challenge shape the expiry guard must also close (the
/// owner re-begins while the loser is parked, so the loser's
/// proof belongs to a superseded challenge). The parked loser
/// must never succeed, never learn another token's state, and
/// the current owner must recover exactly as its own error
/// names. Mock only: no Pebble, no real CA.
fn acme_audit_count(store: &TokenStore, event: &str) -> usize {
    store
        .list_audit(100)
        .unwrap()
        .iter()
        .filter(|e| e.event == event)
        .count()
}

#[allow(clippy::type_complexity)]
fn acme_race_setup(
    label: &str,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    TokenStore,
    String,
    String,
    String,
    StaticResolver,
    AcmeChallenge,
) {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-acme-race38-{label}-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    let store = TokenStore::open(&db).unwrap();
    let mut ids = Vec::new();
    for slug in ["shop-a", "shop-b", "shop-c"] {
        let (token, _) = store
            .create_token(NewToken {
                slug: Some(slug.into()),
                scopes: vec![TunnelKind::Http],
                ..NewToken::default()
            })
            .unwrap();
        ids.push(token.id);
    }
    let resolver = StaticResolver::new();
    let row = store
        .register_domain(&ids[0], "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&ids[0], "shop.example.com", BASE, &resolver)
        .unwrap();
    let challenge = store
        .begin_acme_mock(&ids[0], "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    resolver.set_txt(&challenge.txt_name, vec![challenge.txt_value.clone()]);
    let c = ids.pop().unwrap();
    let b = ids.pop().unwrap();
    let a = ids.pop().unwrap();
    (dir, db, store, a, b, c, resolver, challenge)
}

#[allow(clippy::type_complexity)]
fn park_acme_loser(
    store: &TokenStore,
    token_id: &str,
    challenge: &AcmeChallenge,
) -> (
    std::sync::mpsc::Sender<()>,
    std::thread::JoinHandle<Result<(String, CertStatus, Option<i64>), String>>,
) {
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let blocking = BlockingTxtResolver {
        txt_value: challenge.txt_value.clone(),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    };
    let loser_store = store.clone();
    let loser_id = token_id.to_string();
    let loser = std::thread::spawn(move || {
        loser_store
            .complete_acme_mock(&loser_id, "shop.example.com", &blocking, None)
            .map(|row| (row.token_id, row.cert_status, row.cert_not_after))
            .map_err(|e| e.to_string())
    });
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("loser must reach the DNS check with the challenge still pending");
    (release_tx, loser)
}

/// Revoke `from_id`, let the freeze elapse (backdated), reclaim
/// for `to_id`, re-verify, and begin a fresh challenge whose TXT
/// proof is published. Returns the new owner's challenge.
fn reclaim_acme_begin(
    store: &TokenStore,
    db: &std::path::Path,
    resolver: &StaticResolver,
    from_id: &str,
    to_id: &str,
) -> AcmeChallenge {
    assert!(store.revoke_domain(from_id, "shop.example.com").unwrap());
    {
        let conn = rusqlite::Connection::open(db).unwrap();
        let changed = conn
            .execute(
                "UPDATE custom_domains SET revoked_at = revoked_at - ?1 \
                 WHERE domain = ?2",
                rusqlite::params![DOMAIN_REVOKE_FREEZE_SECS + 60, "shop.example.com"],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }
    let row = store
        .register_domain(to_id, "shop.example.com", VerificationMethod::Txt, BASE)
        .unwrap();
    assert_eq!(row.token_id, to_id);
    assert_eq!(row.status, DomainStatus::Pending);
    resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(to_id, "shop.example.com", BASE, resolver)
        .unwrap();
    let challenge = store
        .begin_acme_mock(to_id, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    resolver.set_txt(&challenge.txt_name, vec![challenge.txt_value.clone()]);
    challenge
}

#[test]
fn acme_complete_race_loser_row_changes_hands_twice_stays_generic() {
    let (dir, db, store, a, b, c, resolver, challenge) = acme_race_setup("two-hands");
    let (release_tx, loser) = park_acme_loser(&store, &a, &challenge);

    // While A is parked the row changes hands twice: A -> B
    // (B completes) -> C (C completes and holds issued_mock).
    let _b_challenge = reclaim_acme_begin(&store, &db, &resolver, &a, &b);
    let issued_b = store
        .complete_acme_mock(&b, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(issued_b.cert_status, CertStatus::IssuedMock);
    let _c_challenge = reclaim_acme_begin(&store, &db, &resolver, &b, &c);
    let issued_c = store
        .complete_acme_mock(&c, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(issued_c.token_id, c);
    assert_eq!(issued_c.cert_status, CertStatus::IssuedMock);
    assert_eq!(acme_audit_count(&store, "domain_acme_begin"), 3);
    assert_eq!(acme_audit_count(&store, "domain_acme_issued_mock"), 2);
    assert_eq!(acme_audit_count(&store, "domain_revoke"), 2);

    // Release A: exactly the generic race error; C's issued row
    // is never returned to A as success and nothing leaks.
    release_tx.send(()).unwrap();
    let err = loser
        .join()
        .unwrap()
        .expect_err("race loser after two handovers must not succeed");
    assert!(
        err.contains("challenge changed during completion") && !err.contains("no pending"),
        "changed == 0 branch must stay generic after two handovers: {err}"
    );
    assert_no_acme_state_leak(&err, "two-handover loser error");
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.token_id, c, "loser must not disturb ownership");
    assert_eq!(row.cert_status, CertStatus::IssuedMock);
    assert_eq!(row.cert_not_after, issued_c.cert_not_after);
    assert_eq!(acme_audit_count(&store, "domain_acme_begin"), 3);
    assert_eq!(acme_audit_count(&store, "domain_acme_issued_mock"), 2);

    // Both former owners retry generically and cannot begin.
    for former in [&a, &b] {
        let err = store
            .complete_acme_mock(former, "shop.example.com", &resolver, None)
            .expect_err("former owner must not complete C's domain")
            .to_string();
        assert!(
            err.contains("no pending") && !err.contains("challenge changed"),
            "no-pending branch must stay generic for a former owner: {err}"
        );
        assert_no_acme_state_leak(&err, "former-owner retry error");
        assert!(
            store
                .begin_acme_mock(former, "shop.example.com", AcmeChallengeType::Dns01)
                .is_err(),
            "begin by a former owner must refuse"
        );
    }
    assert_eq!(acme_audit_count(&store, "domain_acme_begin"), 3);

    // Current owner C still observes its own issuance
    // idempotently, with no re-issue and no extra audit.
    let retry = store
        .complete_acme_mock(&c, "shop.example.com", &resolver, None)
        .expect("owner retry after issued_mock is idempotent");
    assert_eq!(retry.token_id, c);
    assert_eq!(retry.cert_not_after, issued_c.cert_not_after);
    assert_eq!(acme_audit_count(&store, "domain_acme_issued_mock"), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn acme_complete_race_loser_other_token_pending_row_stays_generic() {
    let (dir, db, store, a, b, _c, resolver, challenge) = acme_race_setup("other-pending");
    let (release_tx, loser) = park_acme_loser(&store, &a, &challenge);

    // While A is parked: A -> B, and B's row sits in
    // challenge_pending (begun, not completed) at A's UPDATE.
    let _b_challenge = reclaim_acme_begin(&store, &db, &resolver, &a, &b);
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.token_id, b);
    assert_eq!(row.status, DomainStatus::Verified);
    assert!(!row.is_revoked());
    assert_eq!(row.cert_status, CertStatus::ChallengePending);
    assert_eq!(row.cert_not_after, None);
    assert_eq!(acme_audit_count(&store, "domain_acme_begin"), 2);
    assert_eq!(acme_audit_count(&store, "domain_acme_issued_mock"), 0);

    // Release A: generic race error, no hint that B has a
    // challenge in flight, and B's pending row is untouched
    // (A's stale proof must not stamp it issued).
    release_tx.send(()).unwrap();
    let err = loser
        .join()
        .unwrap()
        .expect_err("race loser over another token's pending row must not succeed");
    assert!(
        err.contains("challenge changed during completion") && !err.contains("no pending"),
        "changed == 0 branch must stay generic for a pending row: {err}"
    );
    assert_no_acme_state_leak(&err, "other-token pending loser error");
    assert!(
        !err.contains("pending"),
        "loser must not learn another token has a challenge pending: {err}"
    );
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.token_id, b, "loser must not disturb ownership");
    assert_eq!(
        row.cert_status,
        CertStatus::ChallengePending,
        "loser must not stamp another token's pending row"
    );
    assert_eq!(row.cert_not_after, None);
    assert_eq!(acme_audit_count(&store, "domain_acme_issued_mock"), 0);
    assert_eq!(acme_audit_count(&store, "domain_acme_failed"), 0);

    // Plain retry by A is generic too; A cannot begin.
    let err = store
        .complete_acme_mock(&a, "shop.example.com", &resolver, None)
        .expect_err("retry over another token's pending row must not succeed")
        .to_string();
    assert!(
        err.contains("no pending") && !err.contains("challenge changed"),
        "no-pending branch must stay generic: {err}"
    );
    assert_no_acme_state_leak(&err, "other-token pending retry error");
    assert!(
        store
            .begin_acme_mock(&a, "shop.example.com", AcmeChallengeType::Dns01)
            .is_err(),
        "begin by the former owner must refuse"
    );
    assert_eq!(acme_audit_count(&store, "domain_acme_begin"), 2);

    // Owner B completes its own pending challenge exactly once;
    // retry is idempotent and A still learns nothing.
    let issued = store
        .complete_acme_mock(&b, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(issued.token_id, b);
    assert_eq!(issued.cert_status, CertStatus::IssuedMock);
    assert_eq!(acme_audit_count(&store, "domain_acme_issued_mock"), 1);
    let retry = store
        .complete_acme_mock(&b, "shop.example.com", &resolver, None)
        .expect("owner retry after issued_mock is idempotent");
    assert_eq!(retry.cert_not_after, issued.cert_not_after);
    assert_eq!(acme_audit_count(&store, "domain_acme_issued_mock"), 1);
    let err = store
        .complete_acme_mock(&a, "shop.example.com", &resolver, None)
        .expect_err("former owner must not complete B's domain")
        .to_string();
    assert_no_acme_state_leak(&err, "former-owner retry after B issued");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn acme_complete_parked_past_challenge_expiry_needs_fresh_begin() {
    let (dir, db, store, a, b, _c, resolver, challenge) = acme_race_setup("parked-expiry");
    let (release_tx, loser) = park_acme_loser(&store, &a, &challenge);

    // The challenge TTL elapses while the loser is parked inside
    // the DNS check (backdated expiry, the same time compression
    // the freeze/expiry tests use): the proof returns after the
    // challenge has expired, so it must not stamp issued_mock.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let changed = conn
            .execute(
                "UPDATE custom_domains SET acme_expires_at = 1 WHERE domain = ?1",
                rusqlite::params!["shop.example.com"],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }
    release_tx.send(()).unwrap();
    let err = loser
        .join()
        .unwrap()
        .expect_err("proof returned after challenge expiry must not issue");
    assert!(
        err.contains("expired") && err.contains("begin"),
        "owner error must name the expiry and the fresh begin: {err}"
    );
    assert!(
        !err.contains("challenge changed") && !err.contains("no pending"),
        "named expiry error must replace both generic errors: {err}"
    );
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.token_id, a);
    assert_eq!(
        row.cert_status,
        CertStatus::ChallengePending,
        "expired proof must not stamp issued or failed over the row"
    );
    assert_eq!(row.cert_not_after, None);
    assert_eq!(acme_audit_count(&store, "domain_acme_begin"), 1);
    assert_eq!(acme_audit_count(&store, "domain_acme_issued_mock"), 0);
    assert_eq!(acme_audit_count(&store, "domain_acme_failed"), 0);

    // Another token learns nothing about A's expired challenge.
    let err = store
        .complete_acme_mock(&b, "shop.example.com", &resolver, None)
        .expect_err("another token cannot complete A's domain")
        .to_string();
    assert!(
        err.contains("no pending"),
        "wrong token stays on the generic branch: {err}"
    );
    assert_no_acme_state_leak(&err, "wrong-token expired-challenge error");

    // Plain retry by the owner names the same expiry + begin
    // (never a generic loop), then fresh begin + correct TXT
    // recovers exactly once and retry is idempotent.
    let err = store
        .complete_acme_mock(&a, "shop.example.com", &resolver, None)
        .expect_err("retry over an expired challenge must not succeed")
        .to_string();
    assert!(
        err.contains("expired") && err.contains("begin") && !err.contains("no pending"),
        "owner retry keeps the named expiry error: {err}"
    );
    let second = store
        .begin_acme_mock(&a, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    assert_ne!(second.token, challenge.token);
    resolver.set_txt(&second.txt_name, vec![second.txt_value.clone()]);
    let issued = store
        .complete_acme_mock(&a, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(issued.cert_status, CertStatus::IssuedMock);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(issued.cert_not_after.is_some_and(|t| t > now));
    assert_eq!(acme_audit_count(&store, "domain_acme_begin"), 2);
    assert_eq!(acme_audit_count(&store, "domain_acme_issued_mock"), 1);
    let retry = store
        .complete_acme_mock(&a, "shop.example.com", &resolver, None)
        .expect("retry after fresh issued_mock is idempotent");
    assert_eq!(retry.cert_not_after, issued.cert_not_after);
    assert_eq!(acme_audit_count(&store, "domain_acme_issued_mock"), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn acme_complete_race_loser_stale_challenge_after_rebegin_stays_generic() {
    let (dir, _db, store, a, _b, _c, resolver, challenge) = acme_race_setup("stale-rebegin");
    let (release_tx, loser) = park_acme_loser(&store, &a, &challenge);

    // The owner re-begins while the loser is parked: the row is
    // challenge_pending again, but for a NEW challenge whose TXT
    // proof the loser never checked. The stale proof must not
    // stamp the new challenge issued.
    let second = store
        .begin_acme_mock(&a, "shop.example.com", AcmeChallengeType::Dns01)
        .unwrap();
    assert_ne!(second.token, challenge.token);
    resolver.set_txt(&second.txt_name, vec![second.txt_value.clone()]);
    release_tx.send(()).unwrap();
    let err = loser
        .join()
        .unwrap()
        .expect_err("stale proof must not complete the superseding challenge");
    assert!(
        err.contains("challenge changed during completion"),
        "stale loser stays on the generic race error: {err}"
    );
    let row = store.get_domain("shop.example.com").unwrap().unwrap();
    assert_eq!(row.token_id, a);
    assert_eq!(
        row.cert_status,
        CertStatus::ChallengePending,
        "new challenge must remain pending for its own proof"
    );
    assert_eq!(row.cert_not_after, None);
    assert_eq!(acme_audit_count(&store, "domain_acme_begin"), 2);
    assert_eq!(acme_audit_count(&store, "domain_acme_issued_mock"), 0);
    assert_eq!(acme_audit_count(&store, "domain_acme_failed"), 0);

    // The owner completes the current challenge exactly once.
    let issued = store
        .complete_acme_mock(&a, "shop.example.com", &resolver, None)
        .unwrap();
    assert_eq!(issued.cert_status, CertStatus::IssuedMock);
    assert_eq!(acme_audit_count(&store, "domain_acme_issued_mock"), 1);
    let retry = store
        .complete_acme_mock(&a, "shop.example.com", &resolver, None)
        .expect("retry after issued_mock is idempotent");
    assert_eq!(retry.cert_not_after, issued.cert_not_after);
    assert_eq!(acme_audit_count(&store, "domain_acme_issued_mock"), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acme_http01_without_fetcher_fails_honestly() {
    let fx = start().await;
    verified_domain(&fx, &fx.token_a.id, "shop.example.com");
    fx.broker
        .begin_acme_mock(
            &fx.token_a.id,
            "shop.example.com",
            AcmeChallengeType::Http01,
        )
        .unwrap();
    let err = fx
        .broker
        .complete_acme_mock(&fx.token_a.id, "shop.example.com")
        .expect_err("no fetcher must not pass");
    assert!(
        err.to_string().contains("acme_http_fetcher_not_configured"),
        "{err}"
    );
    fx.broker.shutdown().await;
}

// ---------------------------------------------------------------------------
// Audit redaction + migration
// ---------------------------------------------------------------------------

#[test]
fn audit_never_contains_domain_or_challenge() {
    let store = TokenStore::open_in_memory().unwrap();
    let (a, raw) = store.create_token(NewToken::default()).unwrap();
    let resolver = StaticResolver::new();
    let row = store
        .register_domain(
            &a.id,
            "secret-shop.example.com",
            VerificationMethod::Txt,
            BASE,
        )
        .unwrap();
    resolver.set_txt(
        &txt_record_name("secret-shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    store
        .verify_domain(&a.id, "secret-shop.example.com", BASE, &resolver)
        .unwrap();
    store
        .revoke_domain(&a.id, "secret-shop.example.com")
        .unwrap();
    // Even a caller that tries to put identity into detail is redacted.
    store
        .audit(
            "domain_register",
            Some(&a.id),
            &format!(
                "domain=secret-shop.example.com challenge={} token={}",
                row.challenge,
                raw.as_str()
            ),
        )
        .unwrap();
    for entry in store.list_audit(50).unwrap() {
        assert!(
            !entry.detail.contains("secret-shop"),
            "audit leaks domain: {entry:?}"
        );
        assert!(
            !entry.detail.contains(&row.challenge),
            "audit leaks challenge: {entry:?}"
        );
        assert!(
            !entry.detail.contains(raw.as_str()),
            "audit leaks token: {entry:?}"
        );
    }
    let events: Vec<String> = store
        .list_audit(50)
        .unwrap()
        .into_iter()
        .map(|e| e.event)
        .collect();
    for expected in ["domain_register", "domain_verify_ok", "domain_revoke"] {
        assert!(events.iter().any(|e| e == expected), "missing {expected}");
    }
}

#[test]
fn v2_database_migrates_to_current_with_domains_table() {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-domain-migrate-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    // Hand-build a v2 database (schema as of Wave 3).
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE tokens (
                id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, slug TEXT,
                scopes TEXT NOT NULL, max_streams INTEGER NOT NULL,
                max_tunnels INTEGER NOT NULL, bandwidth_bps INTEGER,
                monthly_bytes INTEGER, initial_window INTEGER NOT NULL,
                expires_at INTEGER, created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL, tenant TEXT, max_sessions INTEGER,
                revoked_at INTEGER);
             CREATE TABLE usage_monthly (
                token_id TEXT NOT NULL, period TEXT NOT NULL,
                bytes_in INTEGER NOT NULL DEFAULT 0,
                bytes_out INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (token_id, period));
             CREATE TABLE audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
                event TEXT NOT NULL, token_id TEXT, detail TEXT NOT NULL DEFAULT '');
             CREATE TABLE slug_freezes (
                slug TEXT PRIMARY KEY, token_hash TEXT NOT NULL,
                frozen_until_unix INTEGER NOT NULL);
             INSERT INTO tokens(id, token_hash, slug, scopes, max_streams, max_tunnels,
                initial_window, created_at, updated_at)
             VALUES('tok-legacy', printf('%064d', 7), 'legacy-app', 'http',
                128, 2, 65536, 0, 0);
             PRAGMA user_version = 2;",
        )
        .unwrap();
    }
    let store = TokenStore::open(&db).unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        tunnello_broker::SCHEMA_VERSION
    );
    assert_eq!(
        store.list_tokens(false).unwrap().len(),
        1,
        "token preserved"
    );
    // Domains work on the migrated DB, and a pre-migration backup exists.
    store
        .register_domain(
            "tok-legacy",
            "shop.example.com",
            VerificationMethod::Txt,
            BASE,
        )
        .unwrap();
    let backups: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".bak-v2-"))
        .collect();
    assert_eq!(backups.len(), 1, "pre-migration backup written");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Dashboard + CLI
// ---------------------------------------------------------------------------

async fn admin_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    form: Option<&str>,
) -> (u16, std::collections::HashMap<String, Vec<String>>, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect admin");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(cookie) = cookie {
        req.push_str(&format!("Cookie: {cookie}\r\n"));
    }
    if let Some(form) = form {
        req.push_str(&format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            form.len()
        ));
    }
    req.push_str("\r\n");
    if let Some(form) = form {
        req.push_str(form);
    }
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
        .await
        .expect("admin response in time")
        .unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("http shape");
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
    let mut headers: std::collections::HashMap<String, Vec<String>> = Default::default();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers
                .entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_string());
        }
    }
    (status, headers, body.to_string())
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| {
            let mut enc = String::new();
            for b in v.bytes() {
                match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                        enc.push(b as char)
                    }
                    _ => enc.push_str(&format!("%{b:02X}")),
                }
            }
            format!("{k}={enc}")
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn csrf_from(body: &str) -> String {
    let marker = "name=\"csrf\" value=\"";
    let start = body.find(marker).expect("csrf field") + marker.len();
    let end = body[start..].find('"').expect("csrf end") + start;
    body[start..end].to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dashboard_domain_lifecycle() {
    let fx = start_with(|config| {
        let mut dashboard = DashboardConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            hash_admin_password(ADMIN_PASSWORD).unwrap(),
        );
        dashboard.demo_label = true;
        config.dashboard = Some(dashboard);
    })
    .await;
    let admin = fx.broker.admin_addr().unwrap();

    // Unauthenticated: redirect, no domain data.
    let (status, _, body) = admin_http(admin, "GET", "/domains", None, None).await;
    assert_eq!(status, 303);
    assert!(!body.contains("shop.example.com"));

    // Login.
    let (_, headers, body) = admin_http(admin, "GET", "/login", None, None).await;
    let anon = headers["set-cookie"][0]
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_string();
    let (status, headers, _) = admin_http(
        admin,
        "POST",
        "/login",
        Some(&format!("tunnello_login_csrf={anon}")),
        Some(&form_encode(&[
            ("csrf", &csrf_from(&body)),
            ("password", ADMIN_PASSWORD),
        ])),
    )
    .await;
    assert_eq!(status, 303);
    let session = headers["set-cookie"][0]
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_string();
    let cookie = format!("tunnello_admin={session}");
    let (status, _, body) = admin_http(admin, "GET", "/domains", Some(&cookie), None).await;
    assert_eq!(status, 200);
    assert!(body.contains("Tên miền riêng"), "{body}");
    assert_eq!(
        body.matches("btn primary").count(),
        1,
        "exactly one primary action"
    );
    let csrf = csrf_from(&body);

    // CSRF missing -> 403, nothing registered.
    let (status, _, _) = admin_http(
        admin,
        "POST",
        "/domains/create",
        Some(&cookie),
        Some(&form_encode(&[
            ("domain", "shop.example.com"),
            ("token_id", &fx.token_a.id),
            ("method", "txt"),
        ])),
    )
    .await;
    assert_eq!(status, 403);
    assert!(fx.store.list_domains(None, true).unwrap().is_empty());

    // Add -> pending with publish instructions.
    let (status, _, body) = admin_http(
        admin,
        "POST",
        "/domains/create",
        Some(&cookie),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("domain", "shop.example.com"),
            ("token_id", &fx.token_a.id),
            ("method", "txt"),
        ])),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("Chờ xác minh"), "{body}");
    assert!(body.contains("_tunnello-verify.shop.example.com"), "{body}");

    // Publish proof in the mock resolver, verify via dashboard.
    let row = fx.store.get_domain("shop.example.com").unwrap().unwrap();
    fx.resolver.set_txt(
        &txt_record_name("shop.example.com"),
        vec![txt_record_value(&row.challenge)],
    );
    let (status, _, body) = admin_http(
        admin,
        "POST",
        "/domains/verify",
        Some(&cookie),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("domain", "shop.example.com"),
            ("token_id", &fx.token_a.id),
        ])),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("Đã xác minh"), "{body}");
    assert!(body.contains("Đang định tuyến"), "{body}");

    // Revoke via dashboard closes routing immediately.
    let mut client = connect_client(fx.broker.ws_addr(), &fx.raw_a).await;
    client.hello_http().await;
    let (status, _, body) = admin_http(
        admin,
        "POST",
        "/domains/revoke",
        Some(&cookie),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("domain", "shop.example.com"),
            ("token_id", &fx.token_a.id),
        ])),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let response = visitor(fx.broker.http_addr(), &get("shop.example.com")).await;
    assert!(response.contains("404"), "{response}");
    fx.broker.shutdown().await;
}

/// Fake DNS server for the CLI test: answers TXT from a shared map.
fn fake_dns_txt_server(
    records: Arc<std::sync::Mutex<std::collections::HashMap<String, String>>>,
) -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf) else {
                return;
            };
            let query = &buf[..n];
            if query.len() < 13 {
                continue;
            }
            // Decode qname.
            let mut labels = Vec::new();
            let mut offset = 12usize;
            while offset < query.len() && query[offset] != 0 {
                let len = query[offset] as usize;
                labels.push(
                    String::from_utf8_lossy(&query[offset + 1..offset + 1 + len]).into_owned(),
                );
                offset += 1 + len;
            }
            let qname = labels.join(".");
            let question_end = offset + 5;
            let value = records.lock().unwrap().get(&qname).cloned();
            let mut response = Vec::new();
            response.extend_from_slice(&query[0..2]);
            let flags: u16 = if value.is_some() { 0x8180 } else { 0x8183 };
            response.extend_from_slice(&flags.to_be_bytes());
            response.extend_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&(value.is_some() as u16).to_be_bytes());
            response.extend_from_slice(&0u16.to_be_bytes());
            response.extend_from_slice(&0u16.to_be_bytes());
            response.extend_from_slice(&query[12..question_end]);
            if let Some(value) = value {
                response.extend_from_slice(&[0xc0, 0x0c]);
                response.extend_from_slice(&16u16.to_be_bytes());
                response.extend_from_slice(&1u16.to_be_bytes());
                response.extend_from_slice(&60u32.to_be_bytes());
                let mut rdata = vec![value.len() as u8];
                rdata.extend_from_slice(value.as_bytes());
                response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                response.extend_from_slice(&rdata);
            }
            let _ = socket.send_to(&response, peer);
        }
    });
    addr
}

#[test]
fn cli_domain_lifecycle_with_fake_dns() {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-domain-cli-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    let bin = env!("CARGO_BIN_EXE_tunnello-broker");
    let run = |args: &[&str]| {
        std::process::Command::new(bin)
            .args(args)
            .output()
            .expect("run cli")
    };
    let db_str = db.to_str().unwrap();

    let out = run(&[
        "token", "create", "--db", db_str, "--slug", "cli-shop", "--scope", "http",
    ]);
    assert!(out.status.success(), "{:?}", out.stderr);
    let store = TokenStore::open(&db).unwrap();
    let token_id = store.list_tokens(false).unwrap()[0].id.clone();

    let out = run(&[
        "domain",
        "add",
        "--db",
        db_str,
        "--token",
        &token_id,
        "--base-domain",
        BASE,
        "cli.example.com",
    ]);
    assert!(out.status.success(), "{:?}", out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("status=pending"), "{stdout}");
    assert!(
        stdout.contains("_tunnello-verify.cli.example.com"),
        "{stdout}"
    );

    // Publish the proof to the fake DNS server, then verify via CLI.
    let row = store.get_domain("cli.example.com").unwrap().unwrap();
    let records = Arc::new(std::sync::Mutex::new(std::collections::HashMap::from([(
        txt_record_name("cli.example.com"),
        txt_record_value(&row.challenge),
    )])));
    let dns = fake_dns_txt_server(records);
    let out = run(&[
        "domain",
        "verify",
        "--db",
        db_str,
        "--token",
        &token_id,
        "--base-domain",
        BASE,
        "--dns-server",
        &dns.to_string(),
        "cli.example.com",
    ]);
    assert!(out.status.success(), "{:?}", out.stderr);
    assert!(String::from_utf8_lossy(&out.stdout).contains("status=verified"));

    // Takeover via CLI by a second token is refused.
    let out = run(&[
        "token",
        "create",
        "--db",
        db_str,
        "--slug",
        "cli-other",
        "--scope",
        "http",
    ]);
    assert!(out.status.success());
    let other_id = store
        .list_tokens(false)
        .unwrap()
        .into_iter()
        .find(|t| t.id != token_id)
        .unwrap()
        .id;
    let out = run(&[
        "domain",
        "add",
        "--db",
        db_str,
        "--token",
        &other_id,
        "--base-domain",
        BASE,
        "cli.example.com",
    ]);
    assert!(!out.status.success(), "takeover must fail");

    // ACME without --mock is refused; with --mock it starts.
    let out = run(&[
        "domain",
        "acme-begin",
        "--db",
        db_str,
        "--token",
        &token_id,
        "cli.example.com",
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("mock-only"));
    let out = run(&[
        "domain",
        "acme-begin",
        "--db",
        db_str,
        "--token",
        &token_id,
        "--mock",
        "--challenge",
        "dns-01",
        "cli.example.com",
    ]);
    assert!(out.status.success(), "{:?}", out.stderr);
    assert!(String::from_utf8_lossy(&out.stdout).contains("_acme-challenge.cli.example.com"));

    // List + remove.
    let out = run(&["domain", "list", "--db", db_str, "--json"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("cli.example.com"));
    let out = run(&[
        "domain",
        "remove",
        "--db",
        db_str,
        "--token",
        &token_id,
        "cli.example.com",
    ]);
    assert!(out.status.success(), "{:?}", out.stderr);
    assert!(store
        .get_domain("cli.example.com")
        .unwrap()
        .unwrap()
        .is_revoked());
    let _ = std::fs::remove_dir_all(&dir);
}
