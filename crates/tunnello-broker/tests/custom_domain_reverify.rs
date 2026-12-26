//! Lab.5 Lane B integration tests: DNSSEC state + automatic
//! custom-domain re-verification (schedule/backoff/jitter, grace,
//! routing freeze, bogus fail-closed, lease race, anti-reclaim,
//! audit privacy, v6→v7 migration, CLI sweep, broker routing).
//! Mock DNS only — no real domain is ever queried. DEMO data only.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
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
    start_broker, txt_record_name, txt_record_value, BrokerConfig, CustomDomain, DnsError,
    DnsResolver, DnssecStatus, DomainStatus, NewToken, StaticResolver, TokenRecord, TokenStore,
    TunnelKind, VerificationMethod, REVERIFY_GRACE_SECS,
};
use tunnello_proto::{Frame, Hello, HelloAck, Opcode, PingPong, Token, TunnelRequest};

const BASE: &str = "tunnels.example.net";
const DOMAIN: &str = "shop.example.com";

struct Fixture {
    store: TokenStore,
    resolver: StaticResolver,
    token_a: String,
    token_b: String,
}

fn fixture() -> Fixture {
    let store = TokenStore::open_in_memory().expect("store");
    let (a, _) = store
        .create_token(NewToken {
            tenant: Some("DEMO khách A".into()),
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .expect("token A");
    let (b, _) = store
        .create_token(NewToken {
            tenant: Some("DEMO khách B".into()),
            slug: Some("shop-b".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .expect("token B");
    Fixture {
        store,
        resolver: StaticResolver::new(),
        token_a: a.id,
        token_b: b.id,
    }
}

/// Register + publish TXT proof + verify; returns the verified row.
fn verified(fx: &Fixture, domain: &str) -> CustomDomain {
    let row = fx
        .store
        .register_domain(&fx.token_a, domain, VerificationMethod::Txt, BASE)
        .expect("register");
    fx.resolver.set_txt(
        &txt_record_name(domain),
        vec![txt_record_value(&row.challenge)],
    );
    let row = fx
        .store
        .verify_domain(&fx.token_a, domain, BASE, &fx.resolver)
        .expect("verify");
    assert_eq!(row.status, DomainStatus::Verified);
    assert!(row.routes());
    assert!(row.next_reverify_at.is_some(), "schedule must be set");
    row
}

fn row(fx: &Fixture, domain: &str) -> CustomDomain {
    fx.store.get_domain(domain).unwrap().expect("domain row")
}

fn sweep(fx: &Fixture, now: i64, worker: &str) -> tunnello_broker::ReverifyReport {
    fx.store
        .reverify_due_domains_at(now, BASE, &fx.resolver, worker, 32)
        .expect("sweep")
}

#[test]
fn dnssec_status_recorded_on_manual_verify() {
    let fx = fixture();
    // Default mock answer: insecure, never silently authenticated.
    let row = verified(&fx, DOMAIN);
    assert_eq!(row.dnssec_status, DnssecStatus::Insecure);

    // Authenticated answer is recorded as such.
    fx.resolver
        .set_dnssec(&txt_record_name(DOMAIN), DnssecStatus::Authenticated);
    let row = fx
        .store
        .verify_domain(&fx.token_a, DOMAIN, BASE, &fx.resolver)
        .unwrap();
    assert_eq!(row.dnssec_status, DnssecStatus::Authenticated);
    assert_eq!(row.status, DomainStatus::Verified);

    // Bogus fails closed even though the record still matches.
    fx.resolver
        .set_dnssec(&txt_record_name(DOMAIN), DnssecStatus::Bogus);
    let row = fx
        .store
        .verify_domain(&fx.token_a, DOMAIN, BASE, &fx.resolver)
        .unwrap();
    assert_eq!(row.status, DomainStatus::Failed);
    assert_eq!(row.dnssec_status, DnssecStatus::Bogus);
    assert_eq!(row.last_error.as_deref(), Some("dnssec_bogus"));
    assert!(!row.routes());
    assert!(row.next_reverify_at.is_none());
}

#[test]
fn reverify_ok_reschedules_and_updates_dnssec() {
    let fx = fixture();
    let first = verified(&fx, DOMAIN);
    let due = first.next_reverify_at.unwrap();

    // Not due yet: nothing checked.
    let report = sweep(&fx, due - 1, "worker-1");
    assert_eq!(report.checked, 0);

    fx.resolver
        .set_dnssec(&txt_record_name(DOMAIN), DnssecStatus::Authenticated);
    let report = sweep(&fx, due, "worker-1");
    assert_eq!(report.checked, 1);
    assert_eq!(report.ok, 1);
    assert_eq!(report.alerts(), 0);
    let row = row(&fx, DOMAIN);
    assert_eq!(row.dnssec_status, DnssecStatus::Authenticated);
    assert_eq!(row.reverify_failures, 0);
    assert!(row.grace_until.is_none() && row.routing_frozen_at.is_none());
    let next = row.next_reverify_at.unwrap();
    assert!(next > due, "next schedule must advance: {next} > {due}");
    // ~24h ±10% jitter from the sweep time.
    assert!((due + 77_760..=due + 95_040).contains(&next), "next={next}");
    assert_eq!(row.verified_at, Some(due));
}

#[test]
fn proof_loss_grace_then_freeze_then_recover() {
    let fx = fixture();
    let first = verified(&fx, DOMAIN);
    let due = first.next_reverify_at.unwrap();
    let challenge = first.challenge.clone();

    // Proof disappears: grace starts, routing stays open, retry ~1h.
    fx.resolver.clear(&txt_record_name(DOMAIN));
    let report = sweep(&fx, due, "worker-1");
    assert_eq!(report.grace_started, 1);
    assert_eq!(report.frozen, 0);
    let in_grace = row(&fx, DOMAIN);
    assert_eq!(in_grace.status, DomainStatus::Verified);
    assert!(in_grace.routes(), "grace keeps routing open");
    assert!(in_grace.in_grace(due));
    assert_eq!(in_grace.grace_until, Some(due + REVERIFY_GRACE_SECS));
    assert_eq!(in_grace.reverify_failures, 1);
    assert_eq!(in_grace.last_error.as_deref(), Some("dns_not_found"));
    let retry = in_grace.next_reverify_at.unwrap();
    assert!(
        (due + 3_240..=due + 3_960).contains(&retry),
        "backoff ~1h: {retry}"
    );

    // Still missing at grace expiry: routing freezes, claim stands.
    let expiry = in_grace.grace_until.unwrap();
    let report = sweep(&fx, expiry, "worker-1");
    assert_eq!(report.frozen, 1);
    let frozen = row(&fx, DOMAIN);
    assert_eq!(frozen.status, DomainStatus::Verified);
    assert!(!frozen.routes(), "frozen domain must not route");
    assert_eq!(frozen.routing_frozen_at, Some(expiry));
    assert!(
        fx.store.list_verified_domains().unwrap().is_empty(),
        "routing cache source must exclude frozen domains"
    );

    // Anti-reclaim: another token still cannot take a frozen domain.
    assert!(fx
        .store
        .register_domain(&fx.token_b, DOMAIN, VerificationMethod::Txt, BASE)
        .is_err());

    // Proof returns: next sweep recovers and reopens routing.
    fx.resolver
        .set_txt(&txt_record_name(DOMAIN), vec![txt_record_value(&challenge)]);
    let next = frozen.next_reverify_at.unwrap();
    let report = sweep(&fx, next, "worker-1");
    assert_eq!(report.ok, 1);
    assert_eq!(report.recovered, 1);
    let recovered = row(&fx, DOMAIN);
    assert!(recovered.routes());
    assert!(recovered.grace_until.is_none());
    assert!(recovered.routing_frozen_at.is_none());
    assert_eq!(recovered.reverify_failures, 0);
    assert_eq!(fx.store.list_verified_domains().unwrap().len(), 1);
}

#[test]
fn bogus_freezes_immediately_and_recovers() {
    let fx = fixture();
    let first = verified(&fx, DOMAIN);
    let due = first.next_reverify_at.unwrap();

    fx.resolver
        .set_dnssec(&txt_record_name(DOMAIN), DnssecStatus::Bogus);
    let report = sweep(&fx, due, "worker-1");
    assert_eq!(report.bogus, 1);
    assert_eq!(report.frozen, 1);
    assert_eq!(report.grace_started, 0, "bogus gets no grace routing");
    let frozen = row(&fx, DOMAIN);
    assert!(!frozen.routes());
    assert_eq!(frozen.routing_frozen_at, Some(due));
    assert_eq!(frozen.dnssec_status, DnssecStatus::Bogus);
    assert_eq!(frozen.last_error.as_deref(), Some("dnssec_bogus"));

    fx.resolver
        .set_dnssec(&txt_record_name(DOMAIN), DnssecStatus::Authenticated);
    let next = frozen.next_reverify_at.unwrap();
    let report = sweep(&fx, next, "worker-1");
    assert_eq!(report.recovered, 1);
    let recovered = row(&fx, DOMAIN);
    assert!(recovered.routes());
    assert_eq!(recovered.dnssec_status, DnssecStatus::Authenticated);
}

#[test]
fn transient_failure_no_grace_but_expired_grace_freezes() {
    let fx = fixture();
    let first = verified(&fx, DOMAIN);
    let due = first.next_reverify_at.unwrap();

    // Resolver timeout: proof state unknown — backoff, no grace.
    fx.resolver
        .set_error(&txt_record_name(DOMAIN), DnsError::Timeout);
    let report = sweep(&fx, due, "worker-1");
    assert_eq!(report.transient, 1);
    assert_eq!(report.grace_started, 0);
    let row1 = row(&fx, DOMAIN);
    assert!(row1.routes());
    assert!(row1.grace_until.is_none());
    assert_eq!(row1.last_error.as_deref(), Some("dns_timeout"));

    // Proof actually gone on the retry: grace starts then.
    fx.resolver.clear(&txt_record_name(DOMAIN));
    let retry = row1.next_reverify_at.unwrap();
    let report = sweep(&fx, retry, "worker-1");
    assert_eq!(report.grace_started, 1);
    let in_grace = row(&fx, DOMAIN);
    let expiry = in_grace.grace_until.unwrap();

    // Grace expires while the resolver is unreachable: still freeze.
    fx.resolver.set_error(
        &txt_record_name(DOMAIN),
        DnsError::Server("mock outage".into()),
    );
    let report = sweep(&fx, expiry, "worker-1");
    assert_eq!(report.transient, 1);
    assert_eq!(report.frozen, 1);
    assert!(!row(&fx, DOMAIN).routes());
}

/// Resolver that blocks inside the check until released, counting
/// calls — proves the lease makes a second worker skip the domain.
struct BlockingResolver {
    inner: StaticResolver,
    calls: AtomicUsize,
    entered: Mutex<bool>,
    entered_cv: Condvar,
    release: Mutex<bool>,
    release_cv: Condvar,
}

impl BlockingResolver {
    fn wait_entered(&self) {
        let mut entered = self.entered.lock().unwrap();
        while !*entered {
            entered = self.entered_cv.wait(entered).unwrap();
        }
    }
    fn release(&self) {
        *self.release.lock().unwrap() = true;
        self.release_cv.notify_all();
    }
}

impl DnsResolver for BlockingResolver {
    fn txt(&self, name: &str) -> Result<Vec<String>, DnsError> {
        self.txt_dnssec(name).map(|(v, _)| v)
    }
    fn cname(&self, name: &str) -> Result<Vec<String>, DnsError> {
        self.inner.cname(name)
    }
    fn txt_dnssec(&self, name: &str) -> Result<(Vec<String>, DnssecStatus), DnsError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        {
            *self.entered.lock().unwrap() = true;
            self.entered_cv.notify_all();
        }
        let mut release = self.release.lock().unwrap();
        while !*release {
            release = self.release_cv.wait(release).unwrap();
        }
        self.inner.txt_dnssec(name)
    }
}

#[test]
fn lease_race_two_workers_one_check() {
    let fx = fixture();
    let first = verified(&fx, DOMAIN);
    let due = first.next_reverify_at.unwrap();

    let blocking = Arc::new(BlockingResolver {
        inner: StaticResolver::new(),
        calls: AtomicUsize::new(0),
        entered: Mutex::new(false),
        entered_cv: Condvar::new(),
        release: Mutex::new(false),
        release_cv: Condvar::new(),
    });
    blocking.inner.set_txt(
        &txt_record_name(DOMAIN),
        vec![txt_record_value(&first.challenge)],
    );

    let store1 = fx.store.clone();
    let resolver1 = blocking.clone();
    let worker1 = std::thread::spawn(move || {
        store1
            .reverify_due_domains_at(due, BASE, resolver1.as_ref(), "worker-1", 32)
            .unwrap()
    });
    blocking.wait_entered();

    // Second worker at the same instant: lease held, checks nothing.
    let report2 = fx
        .store
        .reverify_due_domains_at(due, BASE, blocking.as_ref(), "worker-2", 32)
        .unwrap();
    assert_eq!(report2.checked, 0, "leased domain must be skipped");

    blocking.release();
    let report1 = worker1.join().unwrap();
    assert_eq!(report1.checked, 1);
    assert_eq!(report1.ok, 1);
    assert_eq!(
        blocking.calls.load(Ordering::SeqCst),
        1,
        "exactly one DNS check"
    );
}

/// Resolver that mutates the store mid-check (revoke / takeover),
/// then returns the old proof — the stale result must be discarded.
struct MutatingResolver {
    store: TokenStore,
    token_a: String,
    token_b: String,
    mode: &'static str,
    proof: String,
}

impl DnsResolver for MutatingResolver {
    fn txt(&self, name: &str) -> Result<Vec<String>, DnsError> {
        self.txt_dnssec(name).map(|(v, _)| v)
    }
    fn cname(&self, _name: &str) -> Result<Vec<String>, DnsError> {
        Err(DnsError::NotFound)
    }
    fn txt_dnssec(&self, _name: &str) -> Result<(Vec<String>, DnssecStatus), DnsError> {
        match self.mode {
            "revoke" => {
                self.store.revoke_domain(&self.token_a, DOMAIN).unwrap();
            }
            "takeover" => {
                self.store.revoke_domain(&self.token_a, DOMAIN).unwrap();
                // Same-token re-register rotates the challenge; the
                // old proof must not verify the new claim.
                self.store
                    .register_domain(&self.token_a, DOMAIN, VerificationMethod::Txt, BASE)
                    .unwrap();
                let _ = &self.token_b;
            }
            _ => unreachable!(),
        }
        Ok((vec![self.proof.clone()], DnssecStatus::Authenticated))
    }
}

#[test]
fn stale_result_after_revoke_or_reregister_discarded() {
    for mode in ["revoke", "takeover"] {
        let fx = fixture();
        let first = verified(&fx, DOMAIN);
        let due = first.next_reverify_at.unwrap();
        let resolver = MutatingResolver {
            store: fx.store.clone(),
            token_a: fx.token_a.clone(),
            token_b: fx.token_b.clone(),
            mode,
            proof: txt_record_value(&first.challenge),
        };
        let report = fx
            .store
            .reverify_due_domains_at(due, BASE, &resolver, "worker-1", 32)
            .unwrap();
        assert_eq!(report.skipped_race, 1, "{mode}: stale result discarded");
        assert_eq!(report.ok, 0);
        let row = row(&fx, DOMAIN);
        assert!(!row.routes(), "{mode}: routing must stay closed");
        if mode == "revoke" {
            assert!(row.is_revoked());
        } else {
            assert_eq!(row.status, DomainStatus::Pending);
            assert_ne!(row.challenge, first.challenge);
        }
    }
}

#[test]
fn pending_and_failed_domains_not_reverified() {
    let fx = fixture();
    let pending = fx
        .store
        .register_domain(&fx.token_a, DOMAIN, VerificationMethod::Txt, BASE)
        .unwrap();
    assert!(pending.next_reverify_at.is_none());
    // Far future sweep still checks nothing: only verified domains
    // are on the schedule.
    let report = sweep(&fx, 4_000_000_000, "worker-1");
    assert_eq!(report.checked, 0);
    assert_eq!(row(&fx, DOMAIN).status, DomainStatus::Pending);
}

#[test]
fn audit_never_contains_domain_or_challenge() {
    let fx = fixture();
    let first = verified(&fx, DOMAIN);
    let due = first.next_reverify_at.unwrap();
    fx.resolver.clear(&txt_record_name(DOMAIN));
    sweep(&fx, due, "worker-1");
    let expiry = row(&fx, DOMAIN).grace_until.unwrap();
    sweep(&fx, expiry, "worker-1");
    fx.resolver
        .set_dnssec(&txt_record_name(DOMAIN), DnssecStatus::Bogus);
    let next = row(&fx, DOMAIN).next_reverify_at.unwrap();
    sweep(&fx, next, "worker-1");

    let audit = fx.store.list_audit(100).unwrap();
    let events: Vec<&str> = audit.iter().map(|e| e.event.as_str()).collect();
    for expected in [
        "domain_reverify_grace",
        "domain_routing_frozen",
        "domain_reverify_bogus",
    ] {
        assert!(events.contains(&expected), "missing {expected}: {events:?}");
    }
    for entry in &audit {
        assert!(
            !entry.detail.contains(DOMAIN),
            "audit detail leaks domain: {}",
            entry.detail
        );
        assert!(
            !entry.detail.contains(&first.challenge),
            "audit detail leaks challenge: {}",
            entry.detail
        );
    }
}

#[test]
fn migration_v6_to_v7_backfills_reverify_schedule() {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-domain-mig-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("broker.db");
    {
        // Minimal v6 shape: only the tables migrations v7/v8 touch
        // (a real v6 database always has portal_customers).
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE accounts (id TEXT PRIMARY KEY, label TEXT NOT NULL);
            CREATE TABLE portal_customers (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                account_id TEXT NOT NULL UNIQUE REFERENCES accounts(id),
                disabled_at INTEGER,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                session_generation INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE custom_domains (
                domain TEXT PRIMARY KEY,
                token_id TEXT NOT NULL,
                status TEXT NOT NULL,
                method TEXT NOT NULL,
                challenge TEXT NOT NULL,
                verified_at INTEGER,
                last_checked_at INTEGER,
                last_error TEXT,
                cert_status TEXT NOT NULL DEFAULT 'none',
                cert_challenge_type TEXT,
                cert_not_after INTEGER,
                acme_token TEXT,
                acme_key_authorization TEXT,
                acme_txt_value TEXT,
                acme_expires_at INTEGER,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                revoked_at INTEGER
            );
            INSERT INTO custom_domains(domain, token_id, status, method, challenge,
                verified_at, last_checked_at, cert_status, created_at, updated_at)
            VALUES('shop.example.com','tok-demo','verified','txt','abc123',
                900, 1000, 'none', 800, 1000);
            PRAGMA user_version = 6;",
        )
        .unwrap();
    }
    let store = TokenStore::open(&db).unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        tunnello_broker::SCHEMA_VERSION
    );
    let row = store.get_domain(DOMAIN).unwrap().unwrap();
    assert_eq!(row.dnssec_status, DnssecStatus::Unknown);
    assert_eq!(row.next_reverify_at, Some(1000 + 86_400));
    assert!(row.routes(), "upgrade alone must not freeze routing");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Broker routing freeze end-to-end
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
    async fn hello_http(&mut self) {
        self.send(
            Frame::json(
                Opcode::Hello,
                0,
                &Hello {
                    versions: vec![2],
                    capabilities: vec!["http".to_string()],
                    client_name: "reverify-test/0.1.0".to_string(),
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
        let _: HelloAck = frame.parse_json().unwrap();
    }
    async fn serve_one(&mut self, marker: &str) {
        // Skip flow-control frames until the stream Open arrives.
        let open = loop {
            let frame = self.recv().await.expect("Open frame");
            if frame.opcode == Opcode::Open {
                break frame;
            }
        };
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
        let data = loop {
            let frame = self.recv().await.expect("request head Data");
            if frame.opcode == Opcode::Data {
                break frame;
            }
        };
        let _ = data;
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
    }
}

async fn visitor(addr: SocketAddr, host: &str) -> String {
    let mut sock = TcpStream::connect(addr).await.expect("connect http");
    sock.write_all(
        format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), sock.read_to_end(&mut response))
        .await
        .expect("visitor read timeout")
        .unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_routing_freezes_and_recovers_with_reverify() {
    let store = TokenStore::open_in_memory().unwrap();
    let (record, raw): (TokenRecord, Token) = store
        .create_token(NewToken {
            slug: Some("shop-a".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    let resolver = Arc::new(StaticResolver::new());
    let config = BrokerConfig {
        tokens: vec![record.clone()],
        store: Some(store.clone()),
        base_domain: BASE.to_string(),
        dns_resolver: Some(resolver.clone()),
        // The sweep is driven explicitly below; keep the background
        // task out of this test's timing.
        domain_reverify_tick: Duration::from_secs(3600),
        ..BrokerConfig::default()
    };
    let broker = start_broker(config).await.expect("broker starts");

    let row = broker
        .register_domain(&record.id, DOMAIN, VerificationMethod::Txt)
        .unwrap();
    resolver.set_txt(
        &txt_record_name(DOMAIN),
        vec![txt_record_value(&row.challenge)],
    );
    let row = broker.verify_domain(&record.id, DOMAIN).unwrap();
    assert_eq!(row.status, DomainStatus::Verified);
    let due = row.next_reverify_at.unwrap();
    let challenge = row.challenge.clone();

    // Live tunnel session for the owning token.
    let request = Request::builder()
        .method("GET")
        .uri(format!("ws://{}/", broker.ws_addr()))
        .header("Host", broker.ws_addr().to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", generate_key())
        .header("Authorization", format!("Bearer {}", raw.as_str()))
        .body(())
        .unwrap();
    let (ws, _) = connect_async(request).await.expect("ws connect");
    let (write, read) = ws.split();
    let mut client = Client { write, read };
    client.hello_http().await;

    // Verified domain routes.
    let http = broker.http_addr();
    let visit = tokio::spawn(async move { visitor(http, DOMAIN).await });
    client.serve_one("routed-before").await;
    assert!(visit.await.unwrap().contains("routed-before"));

    // Proof lost + grace expired in one explicit-clock sweep:
    // routing freezes and the visitor gets the generic 404.
    resolver.clear(&txt_record_name(DOMAIN));
    let report = broker.reverify_due_domains_at(due).unwrap();
    assert_eq!(report.grace_started, 1);
    let grace_until = store
        .get_domain(DOMAIN)
        .unwrap()
        .unwrap()
        .grace_until
        .unwrap();
    let report = broker.reverify_due_domains_at(grace_until).unwrap();
    assert_eq!(report.frozen, 1);
    let response = visitor(broker.http_addr(), DOMAIN).await;
    assert!(response.contains("404"), "frozen must 404: {response}");

    // Proof returns: sweep recovers, routing reopens.
    resolver.set_txt(&txt_record_name(DOMAIN), vec![txt_record_value(&challenge)]);
    let next = store
        .get_domain(DOMAIN)
        .unwrap()
        .unwrap()
        .next_reverify_at
        .unwrap();
    let report = broker.reverify_due_domains_at(next).unwrap();
    assert_eq!(report.recovered, 1);
    let http = broker.http_addr();
    let visit = tokio::spawn(async move { visitor(http, DOMAIN).await });
    client.serve_one("routed-after").await;
    assert!(visit.await.unwrap().contains("routed-after"));

    broker.shutdown().await;
}

// ---------------------------------------------------------------------------
// CLI sweep
// ---------------------------------------------------------------------------

fn fake_dns_txt_server(
    records: Arc<Mutex<std::collections::HashMap<String, String>>>,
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
fn cli_reverify_due_sweep_and_alert() {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-domain-reverify-cli-{}-{}",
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
        DOMAIN,
    ]);
    assert!(out.status.success(), "{:?}", out.stderr);
    let row = store.get_domain(DOMAIN).unwrap().unwrap();
    let records = Arc::new(Mutex::new(std::collections::HashMap::from([(
        txt_record_name(DOMAIN),
        txt_record_value(&row.challenge),
    )])));
    let dns = fake_dns_txt_server(records.clone());
    let dns_str = dns.to_string();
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
        &dns_str,
        DOMAIN,
    ]);
    assert!(out.status.success(), "{:?}", out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("dnssec=insecure"), "{stdout}");
    assert!(stdout.contains("next_reverify_at="), "{stdout}");

    // Not due yet: sweep checks nothing.
    let out = run(&[
        "domain",
        "reverify-due",
        "--db",
        db_str,
        "--base-domain",
        BASE,
        "--dns-server",
        &dns_str,
    ]);
    assert!(out.status.success(), "{:?}", out.stderr);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("checked=0"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );

    // Make it due and remove the proof: grace starts, CLI warns.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE custom_domains SET next_reverify_at = 1 WHERE domain = ?1",
            rusqlite::params![DOMAIN],
        )
        .unwrap();
    }
    records.lock().unwrap().clear();
    let out = run(&[
        "domain",
        "reverify-due",
        "--db",
        db_str,
        "--base-domain",
        BASE,
        "--dns-server",
        &dns_str,
        "--json",
    ]);
    assert!(out.status.success(), "{:?}", out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"grace_started\": 1"), "{stdout}");
    assert!(
        !stdout.contains(DOMAIN),
        "sweep output must not carry customer domain: {stdout}"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("WARNING"),
        "alert on stderr"
    );
    let row = store.get_domain(DOMAIN).unwrap().unwrap();
    assert!(row.grace_until.is_some());
    assert!(row.routes(), "grace keeps routing open");
    let _ = std::fs::remove_dir_all(&dir);
}
