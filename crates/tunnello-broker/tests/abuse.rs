//! Wave 5 Track A integration tests: hosted anti-abuse — bounded
//! rate limiting (IP / token / account / public), account-aggregate
//! quota, slug impersonation blocklist, abuse report + takedown
//! closing live sessions, anomaly counters, schema v3→v4 migration,
//! dashboard abuse screen and the account/abuse CLI. Real broker on
//! loopback, DEMO data only, no real credential or domain.

use std::net::SocketAddr;
use std::path::PathBuf;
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
    hash_admin_password, now_unix_secs, start_broker, utc_period, AbusePolicy, BrokerConfig,
    BrokerHandle, DashboardConfig, Limits, NewToken, ReportStatus, ReportTargetKind, TokenRecord,
    TokenStore, TunnelKind,
};
use tunnello_proto::{
    generate_token, hash_token, ErrorPayload, Frame, Hello, HelloAck, Opcode, PingPong, Token,
    TunnelRequest,
};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-wave5-{name}-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn record_with(slug: Option<&str>, tune: impl FnOnce(&mut TokenRecord)) -> (TokenRecord, Token) {
    let token = generate_token();
    let mut record = TokenRecord {
        id: format!("tok-{}", tunnello_proto::generate_slug()),
        token_hash: hash_token(&token),
        slug: slug.map(|s| s.to_string()),
        scopes: vec![TunnelKind::Http, TunnelKind::Tcp],
        limits: Limits {
            max_streams: 128,
            max_tunnels: 2,
            bandwidth_bps: None,
            monthly_bytes: None,
            initial_window: tunnello_proto::INITIAL_WINDOW,
        },
        ..TokenRecord::default()
    };
    tune(&mut record);
    (record, token)
}

async fn start_with(tokens: Vec<TokenRecord>, mut config: BrokerConfig) -> BrokerHandle {
    config.tokens = tokens;
    config.base_domain = "localhost".to_string();
    start_broker(config).await.expect("broker starts")
}

fn policy(tune: impl FnOnce(&mut AbusePolicy)) -> AbusePolicy {
    let mut p = AbusePolicy::default();
    tune(&mut p);
    p
}

fn ws_request(addr: SocketAddr, token: &Token) -> Request<()> {
    Request::builder()
        .method("GET")
        .uri(format!("ws://{addr}/"))
        .header("Host", addr.to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", generate_key())
        .header("Authorization", format!("Bearer {}", token.as_str()))
        .body(())
        .unwrap()
}

async fn connect(addr: SocketAddr, token: &Token) -> Result<Client, u16> {
    match connect_async(ws_request(addr, token)).await {
        Ok((ws, _)) => Ok(Client::new(ws)),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(resp.status().as_u16()),
        Err(e) => panic!("connect failed: {e}"),
    }
}

struct Client {
    write: futures_util::stream::SplitSink<Ws, Message>,
    read: futures_util::stream::SplitStream<Ws>,
}

impl Client {
    fn new(ws: Ws) -> Self {
        let (write, read) = ws.split();
        Self { write, read }
    }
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
    async fn hello(&mut self) -> HelloAck {
        self.send(
            Frame::json(
                Opcode::Hello,
                0,
                &Hello {
                    versions: vec![2],
                    capabilities: vec!["http".into(), "tcp".into()],
                    client_name: "wave5-test/0.1.0".into(),
                    tunnels: vec![TunnelRequest {
                        kind: TunnelKind::Http,
                        name: None,
                    }],
                },
            )
            .unwrap(),
        )
        .await;
        let frame = self.recv().await.expect("HelloAck, got close");
        match frame.opcode {
            Opcode::HelloAck => frame.parse_json().unwrap(),
            Opcode::Error => {
                let err: ErrorPayload = frame.parse_json().unwrap();
                panic!("hello rejected: {} {}", err.code, err.message);
            }
            other => panic!("unexpected frame during hello: {other:?}"),
        }
    }
    async fn hello_expect_error(&mut self) -> ErrorPayload {
        self.send(
            Frame::json(
                Opcode::Hello,
                0,
                &Hello {
                    versions: vec![2],
                    capabilities: vec!["http".into()],
                    client_name: "wave5-test/0.1.0".into(),
                    tunnels: vec![TunnelRequest {
                        kind: TunnelKind::Http,
                        name: None,
                    }],
                },
            )
            .unwrap(),
        )
        .await;
        let frame = self.recv().await.expect("Error frame, got close");
        assert_eq!(frame.opcode, Opcode::Error);
        frame.parse_json().unwrap()
    }
    /// True when the broker closes this session promptly.
    async fn expect_closed(&mut self) -> bool {
        match timeout(Duration::from_secs(5), self.recv()).await {
            Ok(None) => true,
            Ok(Some(frame)) => frame.opcode == Opcode::Error,
            Err(_) => false,
        }
    }
}

async fn public_http(addr: SocketAddr, host: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect public");
    let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut raw)).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, text)
}

/// Serve one public HTTP request through `client`: ack the Open,
/// swallow the request head, answer 200 + half-close.
async fn serve_one_http(client: &mut Client) {
    let frame = loop {
        let frame = client.recv().await.expect("Open frame");
        if !matches!(
            frame.opcode,
            Opcode::WindowUpdate | Opcode::HalfClose | Opcode::Close
        ) {
            break frame;
        }
    };
    assert_eq!(frame.opcode, Opcode::Open);
    let stream_id = frame.stream_id;
    client
        .send(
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
    // Request head arrives as Data (WindowUpdate may interleave).
    loop {
        let data = client.recv().await.expect("request head Data");
        if data.opcode == Opcode::Data {
            break;
        }
        assert_eq!(data.opcode, Opcode::WindowUpdate);
    }
    let body = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    client
        .send(Frame::data(stream_id, body.to_vec()).unwrap())
        .await;
    client
        .send(Frame::new(Opcode::HalfClose, stream_id, Vec::new()).unwrap())
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_ip_rate_limit_returns_429_and_counts_anomaly() {
    let (record, token) = record_with(Some("demo-app"), |_| {});
    let broker = start_with(
        vec![record],
        BrokerConfig {
            abuse_policy: policy(|p| p.ws_attempts_per_ip = 3),
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut clients = Vec::new();
    for _ in 0..3 {
        clients.push(connect(broker.ws_addr(), &token).await.unwrap());
    }
    assert_eq!(connect(broker.ws_addr(), &token).await.err(), Some(429));
    assert_eq!(broker.anomaly_snapshot().ws_rate_limited, 1);
    drop(clients);
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_session_rate_limit_other_token_unaffected() {
    let (a, token_a) = record_with(None, |_| {});
    let (b, token_b) = record_with(Some("shop-b"), |_| {});
    let broker = start_with(
        vec![a, b],
        BrokerConfig {
            abuse_policy: policy(|p| {
                p.sessions_per_token = 2;
                p.sessions_per_account = 100;
            }),
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut c1 = connect(broker.ws_addr(), &token_a).await.unwrap();
    c1.hello().await;
    let mut c2 = connect(broker.ws_addr(), &token_a).await.unwrap();
    c2.hello().await;
    assert_eq!(
        connect(broker.ws_addr(), &token_a).await.err(),
        Some(429),
        "third admission for the same token is rate-limited"
    );
    // Another tenant admits fine (no cross-tenant DoS).
    let mut cb = connect(broker.ws_addr(), &token_b).await.unwrap();
    cb.hello().await;
    assert_eq!(broker.anomaly_snapshot().session_rate_limited, 1);
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_session_rate_limit_aggregates_across_tokens() {
    let (a, token_a) = record_with(Some("shop-a"), |r| {
        r.account_id = Some("acct-demo1".into());
    });
    let (b, token_b) = record_with(Some("shop-b"), |r| {
        r.account_id = Some("acct-demo1".into());
    });
    let (c, token_c) = record_with(Some("demo-app"), |r| {
        r.account_id = Some("acct-demo2".into());
    });
    let broker = start_with(
        vec![a, b, c],
        BrokerConfig {
            abuse_policy: policy(|p| {
                p.sessions_per_token = 100;
                p.sessions_per_account = 2;
            }),
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut c1 = connect(broker.ws_addr(), &token_a).await.unwrap();
    c1.hello().await;
    let mut c2 = connect(broker.ws_addr(), &token_b).await.unwrap();
    c2.hello().await;
    assert_eq!(
        connect(broker.ws_addr(), &token_a).await.err(),
        Some(429),
        "minting a second token must not multiply the account allowance"
    );
    let mut cc = connect(broker.ws_addr(), &token_c).await.unwrap();
    cc.hello().await;
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_per_token_rate_limit_sheds_flood_other_tenant_ok() {
    let (a, token_a) = record_with(Some("shop-a"), |_| {});
    let (b, token_b) = record_with(Some("shop-b"), |_| {});
    let broker = start_with(
        vec![a, b],
        BrokerConfig {
            abuse_policy: policy(|p| {
                p.public_per_token = 2;
                p.public_per_ip = 10_000;
            }),
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut ca = connect(broker.ws_addr(), &token_a).await.unwrap();
    ca.hello().await;
    let mut cb = connect(broker.ws_addr(), &token_b).await.unwrap();
    cb.hello().await;

    for _ in 0..2 {
        let visitor = tokio::spawn(public_http(broker.http_addr(), "shop-a.localhost"));
        serve_one_http(&mut ca).await;
        let (status, _) = visitor.await.unwrap();
        assert_eq!(status, 200);
    }
    // Third visitor to tenant A is shed with 429, no Open reaches A.
    let (status, _) = public_http(broker.http_addr(), "shop-a.localhost").await;
    assert_eq!(status, 429);
    // Tenant B still serves.
    let visitor = tokio::spawn(public_http(broker.http_addr(), "shop-b.localhost"));
    serve_one_http(&mut cb).await;
    let (status, _) = visitor.await.unwrap();
    assert_eq!(status, 200);
    assert!(broker.anomaly_snapshot().public_rate_limited >= 1);
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_per_ip_rate_limit_returns_429() {
    let (record, _token) = record_with(Some("demo-app"), |_| {});
    let broker = start_with(
        vec![record],
        BrokerConfig {
            abuse_policy: policy(|p| p.public_per_ip = 2),
            ..BrokerConfig::default()
        },
    )
    .await;
    assert_eq!(
        public_http(broker.http_addr(), "nope.localhost").await.0,
        404
    );
    assert_eq!(
        public_http(broker.http_addr(), "nope.localhost").await.0,
        404
    );
    assert_eq!(
        public_http(broker.http_addr(), "nope.localhost").await.0,
        429
    );
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn takedown_by_slug_closes_live_session_and_refuses_reconnect() {
    let store = TokenStore::open_in_memory().unwrap();
    let (record, token) = store
        .create_token(NewToken {
            slug: Some("demo-shop".into()),
            ..NewToken::default()
        })
        .unwrap();
    let broker = start_with(
        vec![record.clone()],
        BrokerConfig {
            store: Some(store.clone()),
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    client.hello().await;
    assert_eq!(broker.session_count(), 1);

    let report = broker
        .create_abuse_report(
            ReportTargetKind::Slug,
            "demo-shop",
            "phishing",
            "visitor complaint DEMO",
        )
        .unwrap();
    let outcome = broker
        .takedown(
            ReportTargetKind::Slug,
            "demo-shop",
            "phishing",
            Some(&report.id),
        )
        .unwrap();
    assert_eq!(outcome.revoked_token_ids, vec![record.id.clone()]);
    assert!(client.expect_closed().await, "live session must close");
    assert_eq!(
        connect(broker.ws_addr(), &token).await.err(),
        Some(401),
        "revoked token gets the uniform 401"
    );
    let reports = broker.abuse_reports(None, 10).unwrap();
    assert_eq!(reports[0].status, ReportStatus::Actioned);
    assert_eq!(broker.anomaly_snapshot().takedowns, 1);
    // Audit detail carries no slug, token, or IP.
    for entry in store.list_audit(50).unwrap() {
        assert!(
            !entry.detail.contains("demo-shop"),
            "audit leaks slug: {} {}",
            entry.event,
            entry.detail
        );
        assert!(!entry.detail.contains(token.as_str()));
        assert!(!entry.detail.contains("127.0.0.1"));
    }
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn takedown_account_suspends_all_its_tokens_only() {
    let store = TokenStore::open_in_memory().unwrap();
    let account = store.create_account("DEMO khách A", None, None).unwrap();
    let other = store.create_account("DEMO khách B", None, None).unwrap();
    let mk = |slug: &str, account_id: &str| {
        store
            .create_token(NewToken {
                slug: Some(slug.into()),
                account_id: Some(account_id.to_string()),
                ..NewToken::default()
            })
            .unwrap()
    };
    let (a1, token_a1) = mk("shop-a", &account.id);
    let (a2, token_a2) = mk("demo-app", &account.id);
    let (b1, token_b1) = mk("shop-b", &other.id);
    let broker = start_with(
        store.list_tokens(false).unwrap(),
        BrokerConfig {
            store: Some(store.clone()),
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut c1 = connect(broker.ws_addr(), &token_a1).await.unwrap();
    c1.hello().await;
    let mut c2 = connect(broker.ws_addr(), &token_a2).await.unwrap();
    c2.hello().await;
    let mut cb = connect(broker.ws_addr(), &token_b1).await.unwrap();
    cb.hello().await;
    let _ = (a1, a2, b1);

    let outcome = broker
        .takedown(ReportTargetKind::Account, &account.id, "fraud", None)
        .unwrap();
    assert_eq!(
        outcome.suspended_account_id.as_deref(),
        Some(account.id.as_str())
    );
    assert!(c1.expect_closed().await);
    assert!(c2.expect_closed().await);
    assert_eq!(connect(broker.ws_addr(), &token_a1).await.err(), Some(401));
    // Other account's session and admissions are untouched.
    assert_eq!(broker.session_count(), 1);
    // Admission still works for the other account (upgrade succeeds;
    // a second hello would need a distinct slug, not under test here).
    let _cb2 = connect(broker.ws_addr(), &token_b1).await.unwrap();

    // Reactivation restores authentication (same token, same slug).
    broker.reactivate_account(&account.id).unwrap();
    let mut c1 = connect(broker.ws_addr(), &token_a1).await.unwrap();
    c1.hello().await;
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_monthly_cap_cannot_be_bypassed_with_second_token() {
    let store = TokenStore::open_in_memory().unwrap();
    let account = store
        .create_account("DEMO capped", Some(100), None)
        .unwrap();
    let (a, token_a) = store
        .create_token(NewToken {
            slug: Some("shop-a".into()),
            account_id: Some(account.id.clone()),
            ..NewToken::default()
        })
        .unwrap();
    let (_b, token_b) = store
        .create_token(NewToken {
            slug: Some("shop-b".into()),
            account_id: Some(account.id.clone()),
            ..NewToken::default()
        })
        .unwrap();
    // Token A already spent the whole account month.
    store
        .record_usage(&a.id, &utc_period(now_unix_secs()), 100, 0)
        .unwrap();
    let broker = start_with(
        store.list_tokens(false).unwrap(),
        BrokerConfig {
            store: Some(store),
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut ca = connect(broker.ws_addr(), &token_a).await.unwrap();
    assert_eq!(ca.hello_expect_error().await.code, "quota_exceeded");
    let mut cb = connect(broker.ws_addr(), &token_b).await.unwrap();
    assert_eq!(
        cb.hello_expect_error().await.code,
        "quota_exceeded",
        "fresh token of a capped account must not reset the meter"
    );
    assert!(broker.anomaly_snapshot().quota_refused >= 2);
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_slug_refused_at_create_and_at_claim() {
    let store = TokenStore::open_in_memory().unwrap();
    for slug in ["secure-login", "bank-verify", "l0gin", "my-billing"] {
        assert!(
            store
                .create_token(NewToken {
                    slug: Some(slug.into()),
                    ..NewToken::default()
                })
                .is_err(),
            "{slug} must be refused at token creation"
        );
    }
    // A record that bypassed creation (hand-edited legacy file)
    // still cannot claim the slug at session time.
    let (record, token) = record_with(Some("bank-verify"), |_| {});
    let broker = start_with(vec![record], BrokerConfig::default()).await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    assert_eq!(client.hello_expect_error().await.code, "slug_unavailable");
    assert_eq!(broker.anomaly_snapshot().blocked_slug_attempts, 1);
    broker.shutdown().await;

    // Operator-private extra entries are honoured at claim time.
    let (record, token) = record_with(Some("brandx-shop"), |_| {});
    let broker = start_with(
        vec![record],
        BrokerConfig {
            extra_blocked_slugs: vec!["brandx".to_string()],
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    assert_eq!(client.hello_expect_error().await.code, "slug_unavailable");
    broker.shutdown().await;
}

#[test]
fn abuse_report_redaction_validation_and_dismiss() {
    let store = TokenStore::open_in_memory().unwrap();
    let report = store
        .create_abuse_report(
            ReportTargetKind::Slug,
            "demo-shop",
            "phishing",
            "see tnl_abcdefghijklmnopqrstuvwxyz0123456789 from 203.0.113.9 slug=demo-shop",
        )
        .unwrap();
    assert!(!report.detail.contains("tnl_"), "detail: {}", report.detail);
    assert!(!report.detail.contains("203.0.113.9"));
    assert!(!report.detail.contains("demo-shop"));
    // Free-text category and junk targets are refused.
    assert!(store
        .create_abuse_report(ReportTargetKind::Slug, "demo-shop", "bad thing", "")
        .is_err());
    assert!(store
        .create_abuse_report(
            ReportTargetKind::Token,
            "tnl_abcdefghijklmnopqrstuvwxyz0123456789",
            "abuse",
            ""
        )
        .is_err());
    assert_eq!(store.open_abuse_report_count().unwrap(), 1);
    assert!(store.dismiss_abuse_report(&report.id).unwrap());
    assert_eq!(store.open_abuse_report_count().unwrap(), 0);
    let listed = store.list_abuse_reports(None, 10).unwrap();
    assert_eq!(listed[0].status, ReportStatus::Dismissed);
}

#[test]
fn account_lifecycle_and_token_assignment_rules() {
    let store = TokenStore::open_in_memory().unwrap();
    let account = store.create_account("DEMO A", Some(1000), Some(2)).unwrap();
    assert!(
        store.create_account("demo a", None, None).is_err(),
        "labels unique case-insensitively"
    );
    let (record, _token) = store
        .create_token(NewToken {
            slug: Some("demo-app".into()),
            account_id: Some(account.id.clone()),
            ..NewToken::default()
        })
        .unwrap();
    assert_eq!(record.account_monthly_bytes, Some(1000));
    // Suspend: new tokens refused, existing token loads as suspended.
    store
        .set_account_status(
            &account.id,
            tunnello_broker::AccountStatus::Suspended,
            Some("spam"),
        )
        .unwrap();
    assert!(store
        .create_token(NewToken {
            account_id: Some(account.id.clone()),
            ..NewToken::default()
        })
        .is_err());
    let loaded = store.list_tokens(false).unwrap();
    assert!(loaded[0].account_suspended);
    assert_eq!(loaded[0].status_at(now_unix_secs()), "suspended");
    // Free-text suspend reason refused.
    assert!(store
        .set_account_status(
            &account.id,
            tunnello_broker::AccountStatus::Suspended,
            Some("because reasons")
        )
        .is_err());
    // Detach + reactivate.
    assert!(store.assign_token_account(&record.id, None).unwrap());
    store
        .set_account_status(&account.id, tunnello_broker::AccountStatus::Active, None)
        .unwrap();
    let loaded = store.list_tokens(false).unwrap();
    assert!(!loaded[0].account_suspended);
    assert!(loaded[0].account_id.is_none());
}

#[test]
fn v3_database_migrates_to_v4_with_backup() {
    let dir = temp_dir("migrate-v4");
    let db = dir.join("broker.db");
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
             CREATE TABLE custom_domains (
                domain TEXT PRIMARY KEY, token_id TEXT NOT NULL, status TEXT NOT NULL,
                method TEXT NOT NULL, challenge TEXT NOT NULL, verified_at INTEGER,
                last_checked_at INTEGER, last_error TEXT,
                cert_status TEXT NOT NULL DEFAULT 'none', cert_challenge_type TEXT,
                cert_not_after INTEGER, acme_token TEXT, acme_key_authorization TEXT,
                acme_txt_value TEXT, acme_expires_at INTEGER,
                created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
                revoked_at INTEGER);
             INSERT INTO tokens(id, token_hash, slug, scopes, max_streams, max_tunnels,
                initial_window, created_at, updated_at)
             VALUES('tok-legacy', printf('%064d', 7), 'legacy-app', 'http',
                128, 2, 65536, 0, 0);
             PRAGMA user_version = 3;",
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
    let backups: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".bak-v3-"))
        .collect();
    assert_eq!(backups.len(), 1, "pre-migration backup written");
    // Accounts/reports work on the migrated DB.
    let account = store.create_account("DEMO migrated", None, None).unwrap();
    assert!(store
        .assign_token_account("tok-legacy", Some(&account.id))
        .unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_account_and_abuse_flow() {
    let dir = temp_dir("cli");
    let db = dir.join("broker.db");
    let db_arg = db.to_string_lossy().into_owned();
    let bin = env!("CARGO_BIN_EXE_tunnello-broker");
    let run = |args: &[&str]| std::process::Command::new(bin).args(args).output().unwrap();

    let out = run(&[
        "account",
        "create",
        "--db",
        &db_arg,
        "DEMO CLI",
        "--monthly-bytes",
        "1000000",
        "--max-sessions",
        "4",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let account_json = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        account_json.contains("\"label\":\"DEMO CLI\""),
        "{account_json}"
    );
    let account_id = account_json
        .split("\"id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("account id in json")
        .to_string();

    let out = run(&[
        "token",
        "create",
        "--db",
        &db_arg,
        "--slug",
        "demo-cli",
        "--account",
        &account_id,
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Blocked slug refused by the CLI too.
    let out = run(&["token", "create", "--db", &db_arg, "--slug", "secure-login"]);
    assert!(!out.status.success());

    let out = run(&[
        "abuse",
        "report",
        "--db",
        &db_arg,
        "--kind",
        "slug",
        "--target",
        "demo-cli",
        "--category",
        "phishing",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report_json = String::from_utf8_lossy(&out.stdout).into_owned();
    let report_id = report_json
        .split("\"id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("report id")
        .to_string();

    let out = run(&[
        "abuse", "takedown", "--db", &db_arg, "--kind", "slug", "--target", "demo-cli", "--reason",
        "phishing", "--report", &report_id, "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("revoked_token_ids"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );

    let out = run(&["abuse", "list", "--db", &db_arg, "--open", "--json"]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "[]");

    let out = run(&[
        "account",
        "suspend",
        "--db",
        &db_arg,
        &account_id,
        "--reason",
        "abuse",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["account", "list", "--db", &db_arg]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("status=suspended"));
    let _ = std::fs::remove_dir_all(&dir);
}

// -- Dashboard abuse screen -------------------------------------------

const ADMIN_PASSWORD: &str = "DEMO-admin-password-123";

async fn admin_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    form: Option<&str>,
) -> (u16, String, Option<String>) {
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
        .expect("response in time")
        .expect("read response");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("http shape");
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
    let set_cookie = head
        .lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .map(|l| l.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    (status, body.to_string(), Some(set_cookie))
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

fn cookie_value(set_cookie: &str, name: &str) -> String {
    for line in set_cookie.lines() {
        let value = line.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
        let first = value.split(';').next().unwrap_or("");
        if let Some((k, v)) = first.split_once('=') {
            if k.trim() == name {
                return v.trim().to_string();
            }
        }
    }
    panic!("cookie {name} not set in {set_cookie}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dashboard_abuse_screen_report_and_takedown() {
    let store = TokenStore::open_in_memory().unwrap();
    let (record, token) = store
        .create_token(NewToken {
            slug: Some("demo-shop".into()),
            ..NewToken::default()
        })
        .unwrap();
    let mut dashboard = DashboardConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        hash_admin_password(ADMIN_PASSWORD).unwrap(),
    );
    dashboard.demo_label = true;
    let broker = start_with(
        vec![record.clone()],
        BrokerConfig {
            store: Some(store.clone()),
            dashboard: Some(dashboard),
            ..BrokerConfig::default()
        },
    )
    .await;
    let admin = broker.admin_addr().unwrap();
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    client.hello().await;

    // Unauthenticated abuse screen redirects to login.
    let (status, _, _) = admin_http(admin, "GET", "/abuse", None, None).await;
    assert_eq!(status, 303);

    let (_, body, cookies) = admin_http(admin, "GET", "/login", None, None).await;
    let anon = cookie_value(&cookies.unwrap(), "tunnello_login_csrf");
    let csrf = csrf_from(&body);
    let (status, _, cookies) = admin_http(
        admin,
        "POST",
        "/login",
        Some(&format!("tunnello_login_csrf={anon}")),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("password", ADMIN_PASSWORD),
        ])),
    )
    .await;
    assert_eq!(status, 303);
    let session = cookie_value(&cookies.unwrap(), "tunnello_admin");
    let cookie = format!("tunnello_admin={session}");

    let (status, body, _) = admin_http(admin, "GET", "/abuse", Some(&cookie), None).await;
    assert_eq!(status, 200);
    assert!(body.contains("Chống lạm dụng"), "abuse screen renders");
    assert!(body.contains("DEMO"), "demo badge visible");
    let csrf = csrf_from(&body);

    // File a report, then takedown from the dashboard: the live
    // session closes and the token stops authenticating.
    let (status, body, _) = admin_http(
        admin,
        "POST",
        "/abuse/report",
        Some(&cookie),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("target_kind", "slug"),
            ("target_ref", "demo-shop"),
            ("category", "phishing"),
            ("detail", "DEMO complaint"),
        ])),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(store.open_abuse_report_count().unwrap(), 1);
    let csrf = csrf_from(&body);
    let report_id = store.list_abuse_reports(None, 1).unwrap()[0].id.clone();
    let (status, body, _) = admin_http(
        admin,
        "POST",
        "/abuse/takedown",
        Some(&cookie),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("report_id", &report_id),
            ("target_kind", "slug"),
            ("target_ref", "demo-shop"),
            ("reason", "phishing"),
        ])),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        client.expect_closed().await,
        "dashboard takedown closes session"
    );
    assert_eq!(connect(broker.ws_addr(), &token).await.err(), Some(401));
    assert_eq!(store.open_abuse_report_count().unwrap(), 0);
    broker.shutdown().await;
}

#[test]
fn takedown_by_domain_revokes_owning_token() {
    let store = TokenStore::open_in_memory().unwrap();
    let (record, _token) = store
        .create_token(NewToken {
            slug: Some("demo-shop".into()),
            scopes: vec![TunnelKind::Http],
            ..NewToken::default()
        })
        .unwrap();
    store
        .register_domain(
            &record.id,
            "shop.example.com",
            tunnello_broker::VerificationMethod::Txt,
            "localhost",
        )
        .unwrap();
    let outcome = store
        .takedown(
            ReportTargetKind::Domain,
            "shop.example.com",
            "phishing",
            None,
        )
        .unwrap();
    assert_eq!(outcome.revoked_token_ids, vec![record.id.clone()]);
    assert!(store.get_token(&record.id).unwrap().unwrap().is_revoked());
    // Idempotent: second takedown revokes nothing new.
    let again = store
        .takedown(
            ReportTargetKind::Domain,
            "shop.example.com",
            "phishing",
            None,
        )
        .unwrap();
    assert!(!again.did_anything());
}
