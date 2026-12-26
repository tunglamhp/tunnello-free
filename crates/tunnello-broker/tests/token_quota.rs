//! Wave 3 Track A integration tests: SQLite store, per-token quota
//! (bandwidth aggregate, sessions/streams, monthly UTC meter), scope,
//! brute-force guard, rotate/revoke closing live sessions, legacy JSON
//! compatibility, and the admin CLI. Real broker on loopback, raw
//! protocol-v2 WebSocket client, DEMO data in temp dirs only.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::http::Request;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

use tunnello_broker::{
    create_token_record, load_token_store, now_unix_secs, save_token_store, start_broker,
    utc_period, AuthPolicy, BrokerConfig, BrokerHandle, Limits, NewToken, QuotaUpdate, TokenRecord,
    TokenStore, TunnelKind,
};
use tunnello_proto::{
    generate_token, hash_token, parse_token, ErrorPayload, Frame, Hello, HelloAck, Opcode,
    PingPong, Token, TunnelRequest,
};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tunnello-wave3-{name}-{}-{}",
        std::process::id(),
        tunnello_proto::generate_slug()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn record_with(
    slug: Option<&str>,
    scopes: Vec<TunnelKind>,
    tune: impl FnOnce(&mut TokenRecord),
) -> (TokenRecord, Token) {
    let token = generate_token();
    let mut record = TokenRecord {
        id: format!("tok-{}", tunnello_proto::generate_slug()),
        token_hash: hash_token(&token),
        slug: slug.map(|s| s.to_string()),
        scopes,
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

async fn start(tokens: Vec<TokenRecord>) -> BrokerHandle {
    start_with(tokens, BrokerConfig::default()).await
}

async fn start_with(tokens: Vec<TokenRecord>, mut config: BrokerConfig) -> BrokerHandle {
    config.tokens = tokens;
    config.base_domain = "localhost".to_string();
    start_broker(config).await.expect("broker starts")
}

fn ws_request(addr: SocketAddr, token: Option<&Token>) -> Request<()> {
    let mut builder = Request::builder()
        .method("GET")
        .uri(format!("ws://{addr}/"))
        .header("Host", addr.to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", generate_key());
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {}", token.as_str()));
    }
    builder.body(()).unwrap()
}

async fn connect(addr: SocketAddr, token: &Token) -> Result<Client, u16> {
    match connect_async(ws_request(addr, Some(token))).await {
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

    /// Next frame within `dur`, or None on close/timeout.
    async fn recv_timeout(&mut self, dur: Duration) -> Option<Frame> {
        timeout(dur, self.recv()).await.unwrap_or_default()
    }

    async fn send_hello(&mut self, kinds: &[TunnelKind]) {
        self.send(
            Frame::json(
                Opcode::Hello,
                0,
                &Hello {
                    versions: vec![2],
                    capabilities: vec!["http".into(), "tcp".into()],
                    client_name: "wave3-test/0.1.0".into(),
                    tunnels: kinds
                        .iter()
                        .map(|kind| TunnelRequest {
                            kind: *kind,
                            name: None,
                        })
                        .collect(),
                },
            )
            .unwrap(),
        )
        .await;
    }

    async fn hello(&mut self, kinds: &[TunnelKind]) -> HelloAck {
        self.send_hello(kinds).await;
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

    async fn hello_expect_error(&mut self, kinds: &[TunnelKind]) -> ErrorPayload {
        self.send_hello(kinds).await;
        let frame = self.recv().await.expect("Error frame, got close");
        assert_eq!(frame.opcode, Opcode::Error, "expected Error frame");
        frame.parse_json().unwrap()
    }

    async fn ack_open(&mut self, stream_id: u32) {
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
    }
}

/// Open a public TCP connection to a session's tunnel port and return
/// (public socket, stream id the broker assigned).
async fn open_public_stream(client: &mut Client, tcp_port: u16) -> (TcpStream, u32) {
    let public = TcpStream::connect(("127.0.0.1", tcp_port))
        .await
        .expect("connect public tcp port");
    let frame = client.recv().await.expect("Open frame");
    assert_eq!(frame.opcode, Opcode::Open);
    client.ack_open(frame.stream_id).await;
    (public, frame.stream_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn monthly_exhausted_refuses_hello_other_tenant_unaffected() {
    let store = TokenStore::open_in_memory().unwrap();
    let (a, token_a) = store
        .create_token(NewToken {
            tenant: Some("demo-a".into()),
            limits: Limits {
                monthly_bytes: Some(100),
                ..NewToken::default().limits
            },
            ..NewToken::default()
        })
        .unwrap();
    let (b, token_b) = store
        .create_token(NewToken {
            tenant: Some("demo-b".into()),
            limits: Limits {
                monthly_bytes: Some(100),
                ..NewToken::default().limits
            },
            ..NewToken::default()
        })
        .unwrap();
    // Tenant A has already spent its whole month.
    store
        .record_usage(&a.id, &utc_period(now_unix_secs()), 60, 40)
        .unwrap();
    let broker = start_with(
        vec![a.clone(), b.clone()],
        BrokerConfig {
            store: Some(store),
            ..BrokerConfig::default()
        },
    )
    .await;

    let mut client_a = connect(broker.ws_addr(), &token_a).await.unwrap();
    let err = client_a.hello_expect_error(&[TunnelKind::Http]).await;
    assert_eq!(err.code, "quota_exceeded");

    // Tenant B is completely unaffected (no cross-tenant DoS).
    let mut client_b = connect(broker.ws_addr(), &token_b).await.unwrap();
    let ack = client_b.hello(&[TunnelKind::Http]).await;
    assert_eq!(ack.limits.monthly_bytes, Some(100));
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn monthly_exceeded_mid_session_closes_session() {
    let (record, token) = record_with(None, vec![TunnelKind::Tcp], |r| {
        r.limits.monthly_bytes = Some(100);
    });
    let broker = start(vec![record.clone()]).await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    let ack = client.hello(&[TunnelKind::Tcp]).await;
    let (_public, stream_id) = open_public_stream(&mut client, ack.tcp_port.unwrap()).await;
    // 101 payload bytes inbound crosses the 100-byte month cap.
    client
        .send(Frame::data(stream_id, vec![7u8; 101]).unwrap())
        .await;
    let frame = client.recv().await.expect("quota Error frame");
    assert_eq!(frame.opcode, Opcode::Error);
    let err: ErrorPayload = frame.parse_json().unwrap();
    assert_eq!(err.code, "quota_exceeded");
    let snapshot = broker.quota_snapshot(&record.id).unwrap();
    assert_eq!(snapshot.month_bytes_total, 101);
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_sessions_per_token_aggregate_other_token_ok() {
    let (a, token_a) = record_with(None, vec![TunnelKind::Http], |r| {
        r.max_sessions = Some(1);
    });
    let (b, token_b) = record_with(None, vec![TunnelKind::Http], |r| {
        r.max_sessions = Some(1);
    });
    let broker = start(vec![a, b]).await;
    let mut first = connect(broker.ws_addr(), &token_a).await.unwrap();
    first.hello(&[TunnelKind::Http]).await;
    // Second concurrent session of the same token: refused at Hello.
    let mut second = connect(broker.ws_addr(), &token_a).await.unwrap();
    let err = second.hello_expect_error(&[TunnelKind::Http]).await;
    assert_eq!(err.code, "quota_exceeded");
    // Another token still gets its session.
    let mut other = connect(broker.ws_addr(), &token_b).await.unwrap();
    other.hello(&[TunnelKind::Http]).await;
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_streams_aggregates_across_sessions_of_one_token() {
    let (record, token) = record_with(None, vec![TunnelKind::Tcp], |r| {
        r.limits.max_streams = 1;
        r.max_sessions = Some(4);
    });
    let broker = start(vec![record]).await;
    let mut c1 = connect(broker.ws_addr(), &token).await.unwrap();
    let ack1 = c1.hello(&[TunnelKind::Tcp]).await;
    let mut c2 = connect(broker.ws_addr(), &token).await.unwrap();
    let ack2 = c2.hello(&[TunnelKind::Tcp]).await;

    // Session 1 takes the token's single stream slot.
    let (_public1, _sid1) = open_public_stream(&mut c1, ack1.tcp_port.unwrap()).await;
    // Session 2's public connection cannot open a stream: the broker
    // closes the public socket without an Open frame.
    let mut public2 = TcpStream::connect(("127.0.0.1", ack2.tcp_port.unwrap()))
        .await
        .unwrap();
    assert!(
        c2.recv_timeout(Duration::from_millis(700)).await.is_none(),
        "no Open frame may arrive while the aggregate stream cap is full"
    );
    let mut buf = [0u8; 1];
    let read = timeout(Duration::from_secs(2), public2.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "public socket must be closed when the stream cap refuses"
    );
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bandwidth_charged_aggregates_across_two_sessions() {
    let (record, token) = record_with(None, vec![TunnelKind::Tcp], |r| {
        // Fast cap (burst 64 KiB) so the test is about accounting, not
        // waiting out a throttle.
        r.limits.bandwidth_bps = Some(8_000_000);
        r.max_sessions = Some(4);
    });
    let broker = start(vec![record.clone()]).await;
    let mut c1 = connect(broker.ws_addr(), &token).await.unwrap();
    let ack1 = c1.hello(&[TunnelKind::Tcp]).await;
    let mut c2 = connect(broker.ws_addr(), &token).await.unwrap();
    let ack2 = c2.hello(&[TunnelKind::Tcp]).await;
    let (_p1, sid1) = open_public_stream(&mut c1, ack1.tcp_port.unwrap()).await;
    let (_p2, sid2) = open_public_stream(&mut c2, ack2.tcp_port.unwrap()).await;
    c1.send(Frame::data(sid1, vec![1u8; 1000]).unwrap()).await;
    c2.send(Frame::data(sid2, vec![2u8; 2000]).unwrap()).await;
    // Poll the snapshot until both charges land in the one bucket.
    let mut charged = 0;
    for _ in 0..50 {
        charged = broker
            .quota_snapshot(&record.id)
            .map(|s| s.bandwidth_charged_bytes)
            .unwrap_or(0);
        if charged >= 3000 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(charged, 3000, "one aggregate bucket across sessions");
    assert_eq!(broker.stats().bandwidth_charged_bytes, 3000);
    let snapshot = broker.quota_snapshot(&record.id).unwrap();
    assert_eq!(snapshot.active_sessions, 2);
    assert_eq!(snapshot.month_bytes_in, 3000);
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scope_http_only_rejects_tcp_but_allows_http() {
    let (record, token) = record_with(None, vec![TunnelKind::Http], |_| {});
    let broker = start(vec![record]).await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    let err = client.hello_expect_error(&[TunnelKind::Tcp]).await;
    assert_eq!(err.code, "quota_exceeded");
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    client.hello(&[TunnelKind::Http]).await;
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn brute_force_lockout_429_and_correct_token_still_works() {
    let (record, token) = record_with(None, vec![TunnelKind::Http], |_| {});
    let broker = start_with(
        vec![record],
        BrokerConfig {
            auth_policy: AuthPolicy {
                max_failures_per_key: 3,
                max_failures_per_source: 100,
                window: Duration::from_secs(60),
                base_lockout: Duration::from_secs(60),
                max_lockout: Duration::from_secs(60),
            },
            ..BrokerConfig::default()
        },
    )
    .await;
    let wrong = generate_token();
    for attempt in 0..3 {
        let status = connect(broker.ws_addr(), &wrong).await.err().unwrap();
        assert_eq!(status, 401, "attempt {attempt}");
    }
    // The same wrong credential is now locked out: uniform 429.
    let status = connect(broker.ws_addr(), &wrong).await.err().unwrap();
    assert_eq!(status, 429);
    // The real token from the same source still works (lockout is keyed
    // by source + presented-hash prefix, not a blanket source ban), and
    // a different wrong guess still gets the uniform 401 — nothing here
    // reveals whether any token exists.
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    client.hello(&[TunnelKind::Http]).await;
    let other_wrong = generate_token();
    assert_eq!(
        connect(broker.ws_addr(), &other_wrong).await.err().unwrap(),
        401
    );
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotate_via_handle_closes_live_session_and_old_token_refused() {
    let (record, old_token) = record_with(None, vec![TunnelKind::Http], |_| {});
    let broker = start(vec![record.clone()]).await;
    let mut client = connect(broker.ws_addr(), &old_token).await.unwrap();
    client.hello(&[TunnelKind::Http]).await;

    let new_token = broker.rotate_token(&record.id).unwrap().unwrap();
    // Live session is closed promptly.
    assert!(
        client.recv_timeout(Duration::from_secs(2)).await.is_none(),
        "rotated token's live session must close"
    );
    // Old secret refused with the uniform 401; new secret works.
    assert_eq!(
        connect(broker.ws_addr(), &old_token).await.err().unwrap(),
        401
    );
    let mut client = connect(broker.ws_addr(), &new_token).await.unwrap();
    client.hello(&[TunnelKind::Http]).await;
    assert!(broker.rotate_token("tok-nope").unwrap().is_none());
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_in_store_then_reload_closes_live_session() {
    let dir = temp_dir("revoke");
    let store = TokenStore::open(&dir.join("tokens.db")).unwrap();
    let (record, token) = store.create_token(NewToken::default()).unwrap();
    let broker = start_with(
        vec![record.clone()],
        BrokerConfig {
            store: Some(store.clone()),
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    client.hello(&[TunnelKind::Http]).await;

    // Operator revokes in the store; the broker reload path (what the
    // CLI serve loop polls) closes the live session.
    assert!(store.revoke_token(&record.id).unwrap());
    broker.replace_tokens(store.list_tokens(false).unwrap());
    assert!(
        client.recv_timeout(Duration::from_secs(2)).await.is_none(),
        "revoked token's live session must close on reload"
    );
    assert_eq!(connect(broker.ws_addr(), &token).await.err().unwrap(), 401);
    let audit = store.list_audit(20).unwrap();
    assert!(audit.iter().any(|a| a.event == "token_revoke"));
    for entry in &audit {
        assert!(!entry.detail.contains(token.as_str()), "audit leaks token");
        assert!(!entry.detail.contains("127.0.0.1"), "audit leaks IP");
    }
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn db_usage_persisted_and_audit_has_no_token_or_ip() {
    let dir = temp_dir("usage");
    let store = TokenStore::open(&dir.join("tokens.db")).unwrap();
    let (record, token) = store
        .create_token(NewToken {
            limits: Limits {
                monthly_bytes: Some(1_000_000),
                ..NewToken::default().limits
            },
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
    let ack = client.hello(&[TunnelKind::Tcp]).await;
    let (_public, stream_id) = open_public_stream(&mut client, ack.tcp_port.unwrap()).await;
    client
        .send(Frame::data(stream_id, vec![9u8; 500]).unwrap())
        .await;
    // Wait for the meter to persist (cap set => write-through).
    let period = utc_period(now_unix_secs());
    let mut total = 0;
    for _ in 0..50 {
        total = store.usage(&record.id, &period).unwrap().total();
        if total >= 500 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(total, 500);
    broker.shutdown().await;
    let audit = store.list_audit(20).unwrap();
    assert!(audit.iter().any(|a| a.event == "session_open"));
    assert!(audit.iter().any(|a| a.event == "session_close"));
    for entry in &audit {
        assert!(!entry.detail.contains(token.as_str()));
        assert!(!entry.detail.contains("127.0.0.1"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_json_import_then_token_authenticates_via_db() {
    let dir = temp_dir("import");
    let legacy_path = dir.join("tokens.json");
    let (record, token) =
        create_token_record(Some("legacy-app".into()), vec![TunnelKind::Http]).unwrap();
    save_token_store(&legacy_path, std::slice::from_ref(&record)).unwrap();

    let store = TokenStore::open(&dir.join("tokens.db")).unwrap();
    let report = store.import_legacy_json(&legacy_path).unwrap();
    assert_eq!(report.imported, 1);
    // Idempotent re-import.
    let report = store.import_legacy_json(&legacy_path).unwrap();
    assert_eq!(report.skipped_duplicates, 1);

    let broker = start_with(
        store.list_tokens(false).unwrap(),
        BrokerConfig {
            store: Some(store),
            ..BrokerConfig::default()
        },
    )
    .await;
    // The pre-existing token keeps working after migration, no reissue.
    let mut client = connect(broker.ws_addr(), &token).await.unwrap();
    let ack = client.hello(&[TunnelKind::Http]).await;
    assert_eq!(ack.slug, "legacy-app");
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quota_set_lower_monthly_closes_live_session_on_next_data() {
    let dir = temp_dir("quota-set");
    let store = TokenStore::open(&dir.join("tokens.db")).unwrap();
    let (record, token) = store
        .create_token(NewToken {
            limits: Limits {
                monthly_bytes: Some(1_000_000),
                ..NewToken::default().limits
            },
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
    let ack = client.hello(&[TunnelKind::Tcp]).await;
    let (_public, stream_id) = open_public_stream(&mut client, ack.tcp_port.unwrap()).await;
    client
        .send(Frame::data(stream_id, vec![3u8; 500]).unwrap())
        .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Operator lowers the cap below current usage; reload applies it to
    // the live session's next charge.
    assert!(store
        .update_quota(
            &record.id,
            &QuotaUpdate {
                monthly_bytes: Some(Some(100)),
                ..QuotaUpdate::default()
            },
        )
        .unwrap());
    broker.replace_tokens(store.list_tokens(false).unwrap());
    client
        .send(Frame::data(stream_id, vec![3u8; 10]).unwrap())
        .await;
    // Drain credit grants until the quota Error arrives.
    let frame = loop {
        let frame = client.recv().await.expect("quota Error frame");
        if frame.opcode == Opcode::Error {
            break frame;
        }
    };
    let err: ErrorPayload = frame.parse_json().unwrap();
    assert_eq!(err.code, "quota_exceeded");
    broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slug_freeze_persists_in_db_across_restart() {
    let dir = temp_dir("freeze-db");
    let db_path = dir.join("tokens.db");
    let (a, token_a) = record_with(Some("demo-app"), vec![TunnelKind::Http], |_| {});
    let (b, token_b) = record_with(Some("demo-app"), vec![TunnelKind::Http], |_| {});
    {
        let store = TokenStore::open(&db_path).unwrap();
        let broker = start_with(
            vec![a.clone()],
            BrokerConfig {
                store: Some(store),
                ..BrokerConfig::default()
            },
        )
        .await;
        let mut client = connect(broker.ws_addr(), &token_a).await.unwrap();
        client.hello(&[TunnelKind::Http]).await;
        broker.shutdown().await;
    }
    // Restart with only the DB (no freeze file): another token cannot
    // take the just-released slug; the original token can reclaim it.
    let store = TokenStore::open(&db_path).unwrap();
    let broker = start_with(
        vec![a.clone(), b.clone()],
        BrokerConfig {
            store: Some(store),
            ..BrokerConfig::default()
        },
    )
    .await;
    let mut client_b = connect(broker.ws_addr(), &token_b).await.unwrap();
    let err = client_b.hello_expect_error(&[TunnelKind::Http]).await;
    assert_eq!(err.code, "slug_unavailable");
    let mut client_a = connect(broker.ws_addr(), &token_a).await.unwrap();
    client_a.hello(&[TunnelKind::Http]).await;
    broker.shutdown().await;
}

fn run_cli(args: &[&str]) -> (bool, String, String) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_tunnello-broker"))
        .args(args)
        .output()
        .expect("run tunnello-broker CLI");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

#[test]
fn cli_db_create_quota_audit_rotate_and_no_plaintext() {
    let dir = temp_dir("cli-db");
    let db = dir.join("tokens.db");
    let db_arg = db.to_string_lossy().to_string();

    let (ok, stdout, stderr) = run_cli(&[
        "token",
        "create",
        "--db",
        &db_arg,
        "--slug",
        "demo-app",
        "--scope",
        "http",
        "--tenant",
        "demo-a",
        "--monthly-bytes",
        "1000000",
        "--max-sessions",
        "2",
    ]);
    assert!(ok, "create failed: {stderr}");
    let raw = stdout.trim().to_string();
    let token = parse_token(&raw).expect("raw token printed once");
    // Raw token is not in the DB file; file is mode 600.
    let bytes = std::fs::read(&db).unwrap();
    assert!(!bytes.windows(raw.len()).any(|w| w == raw.as_bytes()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&db).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let (ok, stdout, stderr) = run_cli(&["quota", "show", "--db", &db_arg, "--json"]);
    assert!(ok, "quota show failed: {stderr}");
    let rows: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rows[0]["tenant"], "demo-a");
    assert_eq!(rows[0]["monthly_bytes"], 1_000_000);
    assert_eq!(rows[0]["max_sessions"], 2);
    let token_id = rows[0]["token_id"].as_str().unwrap().to_string();

    let (ok, _, stderr) = run_cli(&[
        "quota",
        "set",
        "--db",
        &db_arg,
        &token_id,
        "--monthly-bytes",
        "500",
    ]);
    assert!(ok, "quota set failed: {stderr}");
    let (ok, stdout, _) = run_cli(&["quota", "show", "--db", &db_arg, "--json"]);
    assert!(ok);
    let rows: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rows[0]["monthly_bytes"], 500);

    let (ok, stdout, stderr) = run_cli(&["audit", "list", "--db", &db_arg, "--json"]);
    assert!(ok, "audit list failed: {stderr}");
    assert!(stdout.contains("token_create"));
    assert!(stdout.contains("quota_set"));
    assert!(
        !stdout.contains(&raw),
        "audit must not contain the raw token"
    );

    // Rotate: new raw token once, old hash gone from the store.
    let (ok, stdout, stderr) = run_cli(&["token", "rotate", "--db", &db_arg, &token_id]);
    assert!(ok, "rotate failed: {stderr}");
    let new_raw = stdout.trim().to_string();
    assert_ne!(new_raw, raw);
    let store = TokenStore::open(&db).unwrap();
    let record = store.get_token(&token_id).unwrap().unwrap();
    assert_eq!(
        record.token_hash,
        hash_token(&parse_token(&new_raw).unwrap())
    );
    assert_ne!(record.token_hash, hash_token(&token));

    // Both backends at once is refused (fail-closed).
    let (ok, _, _) = run_cli(&["token", "list", "--db", &db_arg, "--store", "whatever.json"]);
    assert!(!ok);
    // Store info reports the schema version.
    let (ok, stdout, _) = run_cli(&["store", "info", "--db", &db_arg]);
    assert!(
        ok && stdout.contains(&format!(
            "schema_version={}",
            tunnello_broker::SCHEMA_VERSION
        )),
        "{stdout}"
    );
}

#[test]
fn cli_legacy_json_create_rotate_quota_set_still_work() {
    let dir = temp_dir("cli-json");
    let store_path = dir.join("tokens.json");
    let store_arg = store_path.to_string_lossy().to_string();
    let (ok, stdout, stderr) = run_cli(&[
        "token",
        "create",
        "--store",
        &store_arg,
        "--scope",
        "http,tcp",
        "--monthly-bytes",
        "1000",
    ]);
    assert!(ok, "legacy create failed: {stderr}");
    let raw = stdout.trim().to_string();
    parse_token(&raw).unwrap();
    let records = load_token_store(&store_path).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].limits.monthly_bytes, Some(1000));
    let id = records[0].id.clone();

    let (ok, _, stderr) = run_cli(&[
        "quota",
        "set",
        "--store",
        &store_arg,
        &id,
        "--monthly-bytes",
        "0",
    ]);
    assert!(ok, "legacy quota set failed: {stderr}");
    // 0 explicitly means unlimited, stored as no cap.
    assert_eq!(
        load_token_store(&store_path).unwrap()[0]
            .limits
            .monthly_bytes,
        None
    );

    let (ok, stdout, stderr) = run_cli(&["token", "rotate", "--store", &store_arg, &id]);
    assert!(ok, "legacy rotate failed: {stderr}");
    let new_raw = stdout.trim().to_string();
    assert_ne!(new_raw, raw);
    let records = load_token_store(&store_path).unwrap();
    assert_eq!(
        records[0].token_hash,
        hash_token(&parse_token(&new_raw).unwrap())
    );

    // Import the legacy file into a DB through the CLI.
    let db = dir.join("tokens.db");
    let db_arg = db.to_string_lossy().to_string();
    let (ok, _, stderr) = run_cli(&[
        "store",
        "import-legacy",
        "--db",
        &db_arg,
        "--from",
        &store_arg,
    ]);
    assert!(ok, "import-legacy failed: {stderr}");
    let store = TokenStore::open(&db).unwrap();
    assert_eq!(store.list_tokens(false).unwrap().len(), 1);
}
