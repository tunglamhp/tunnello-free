//! UDP datagram forwarding (lab.18 protocol + broker): raw
//! WebSocket client speaking protocol v2 frames against a real
//! broker on loopback, plus real UDP sockets as public sources.
//! No mocks of the broker itself.
//!
//! NOTE: the build sandbox blocks UDP `sendto` with EPERM (same
//! limitation as the fake-DNS tests), so the public-socket cases
//! cannot pass there; they are the real-socket proof for a normal
//! machine/CI. The forwarding logic itself is also proven
//! in-process by `session::udp_session_tests`.

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::http::Request;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

use tunnello_broker::{
    start_broker, BrokerConfig, BrokerHandle, Limits, TokenRecord, TunnelKind, UdpLimits,
};
use tunnello_proto::{
    generate_token, hash_token, ErrorPayload, Frame, Hello, HelloAck, Opcode, PingPong, Token,
    TunnelRequest, UdpRegister, UdpRegisterAck, MAX_UDP_DATAGRAM,
};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn record(scopes: Vec<TunnelKind>, limits: Limits) -> (TokenRecord, Token) {
    let token = generate_token();
    (
        TokenRecord {
            id: format!("tok-{}", tunnello_proto::generate_slug()),
            token_hash: hash_token(&token),
            scopes,
            limits,
            ..TokenRecord::default()
        },
        token,
    )
}

fn udp_limits() -> Limits {
    Limits {
        max_streams: 128,
        max_tunnels: 3,
        bandwidth_bps: None,
        monthly_bytes: None,
        initial_window: tunnello_proto::INITIAL_WINDOW,
    }
}

async fn start(tokens: Vec<TokenRecord>, mut config: BrokerConfig) -> BrokerHandle {
    config.tokens = tokens;
    config.base_domain = "localhost".to_string();
    start_broker(config).await.expect("broker starts")
}

struct Client {
    write: futures_util::stream::SplitSink<Ws, Message>,
    read: futures_util::stream::SplitStream<Ws>,
}

impl Client {
    async fn connect(addr: SocketAddr, token: &Token) -> Client {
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

    async fn send(&mut self, frame: Frame) {
        self.write
            .send(Message::Binary(frame.encode().unwrap().into()))
            .await
            .expect("send frame");
    }

    async fn send_raw(&mut self, bytes: Vec<u8>) {
        self.write
            .send(Message::Binary(bytes.into()))
            .await
            .expect("send raw");
    }

    /// Next protocol frame within `wait`, answering broker Pings.
    /// None on timeout or WebSocket close.
    async fn recv_timeout(&mut self, wait: Duration) -> Option<Frame> {
        loop {
            let msg = timeout(wait, self.read.next()).await.ok()??;
            match msg {
                Ok(Message::Binary(data)) => {
                    let frame = Frame::decode_exact(&data).expect("valid frame from broker");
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

    async fn recv(&mut self) -> Frame {
        self.recv_timeout(Duration::from_secs(10))
            .await
            .expect("frame from broker")
    }

    async fn hello(&mut self, kinds: &[TunnelKind]) -> HelloAck {
        let hello = Hello {
            versions: vec![2],
            capabilities: vec!["http".into(), "tcp".into(), "udp".into()],
            client_name: "udp-test/0.1.0".into(),
            tunnels: kinds
                .iter()
                .map(|kind| TunnelRequest {
                    kind: *kind,
                    name: None,
                })
                .collect(),
        };
        self.send(Frame::json(Opcode::Hello, 0, &hello).unwrap())
            .await;
        let frame = self.recv().await;
        assert_eq!(frame.opcode, Opcode::HelloAck, "hello rejected: {frame:?}");
        frame.parse_json().unwrap()
    }

    async fn register_udp(&mut self) -> UdpRegisterAck {
        self.send(Frame::json(Opcode::UdpRegister, 0, &UdpRegister {}).unwrap())
            .await;
        let frame = self.recv().await;
        assert_eq!(frame.opcode, Opcode::UdpRegisterAck);
        frame.parse_json().unwrap()
    }
}

async fn public_socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

async fn recv_udp(socket: &UdpSocket, wait: Duration) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; MAX_UDP_DATAGRAM + 1];
    let (n, _) = timeout(wait, socket.recv_from(&mut buf)).await.ok()?.ok()?;
    Some(buf[..n].to_vec())
}

#[tokio::test]
async fn datagram_round_trip_per_source_mapping() {
    let (rec, token) = record(vec![TunnelKind::Udp], udp_limits());
    let broker = start(vec![rec], BrokerConfig::default()).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    client.hello(&[TunnelKind::Udp]).await;
    let ack = client.register_udp().await;
    assert!(ack.ok, "register refused: {ack:?}");
    let port = ack.udp_port.expect("udp port bound after register");
    assert_eq!(ack.max_datagram as usize, MAX_UDP_DATAGRAM);
    assert!(ack.idle_timeout_secs > 0 && ack.idle_timeout_secs <= 300);

    // Registration is idempotent within the session: same port.
    let ack2 = client.register_udp().await;
    assert_eq!(ack2.udp_port, Some(port));

    let public_a = public_socket().await;
    let public_b = public_socket().await;
    public_a
        .send_to(b"ping-a", ("127.0.0.1", port))
        .await
        .unwrap();
    let frame = client.recv().await;
    assert_eq!(frame.opcode, Opcode::UdpDatagram);
    assert_eq!(frame.payload, b"ping-a");
    assert_eq!(frame.stream_id % 2, 1, "broker allocates odd ids");
    let id_a = frame.stream_id;

    // A second source gets its own mapping id.
    public_b
        .send_to(b"ping-b", ("127.0.0.1", port))
        .await
        .unwrap();
    let frame = client.recv().await;
    assert_eq!(frame.payload, b"ping-b");
    let id_b = frame.stream_id;
    assert_ne!(id_a, id_b);

    // Replies route back to exactly their source.
    client
        .send(Frame::udp_datagram(id_a, b"pong-a".to_vec()).unwrap())
        .await;
    client
        .send(Frame::udp_datagram(id_b, b"pong-b".to_vec()).unwrap())
        .await;
    assert_eq!(
        recv_udp(&public_a, Duration::from_secs(5)).await.as_deref(),
        Some(b"pong-a".as_slice())
    );
    assert_eq!(
        recv_udp(&public_b, Duration::from_secs(5)).await.as_deref(),
        Some(b"pong-b".as_slice())
    );

    // Empty datagrams are legal UDP and round-trip as-is.
    public_a.send_to(b"", ("127.0.0.1", port)).await.unwrap();
    let frame = client.recv().await;
    assert_eq!(frame.opcode, Opcode::UdpDatagram);
    assert_eq!(frame.stream_id, id_a);
    assert!(frame.payload.is_empty());
    client
        .send(Frame::udp_datagram(id_a, Vec::new()).unwrap())
        .await;
    assert_eq!(
        recv_udp(&public_a, Duration::from_secs(5)).await.as_deref(),
        Some(b"".as_slice())
    );
    broker.shutdown().await;
}

#[tokio::test]
async fn register_without_udp_scope_is_protocol_error() {
    let (rec, token) = record(vec![TunnelKind::Http], udp_limits());
    let broker = start(vec![rec], BrokerConfig::default()).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    client.hello(&[TunnelKind::Http]).await;
    client
        .send(Frame::json(Opcode::UdpRegister, 0, &UdpRegister {}).unwrap())
        .await;
    let frame = client.recv().await;
    assert_eq!(frame.opcode, Opcode::Error);
    let err: ErrorPayload = frame.parse_json().unwrap();
    assert_eq!(err.code, "protocol_error");
    broker.shutdown().await;
}

#[tokio::test]
async fn datagram_before_register_closes_session() {
    let (rec, token) = record(vec![TunnelKind::Udp], udp_limits());
    let broker = start(vec![rec], BrokerConfig::default()).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    client.hello(&[TunnelKind::Udp]).await;
    // No registration yet: no public socket exists and a client
    // datagram is a protocol violation, not a forward.
    client
        .send(Frame::udp_datagram(1, b"unsolicited".to_vec()).unwrap())
        .await;
    let frame = client.recv().await;
    assert_eq!(frame.opcode, Opcode::Error);
    let err: ErrorPayload = frame.parse_json().unwrap();
    assert_eq!(err.code, "protocol_error");
    broker.shutdown().await;
}

#[tokio::test]
async fn mapping_expires_and_late_reply_is_dropped() {
    let (rec, token) = record(vec![TunnelKind::Udp], udp_limits());
    let config = BrokerConfig {
        udp_idle_timeout: Duration::from_millis(300),
        ..BrokerConfig::default()
    };
    let broker = start(vec![rec], config).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    client.hello(&[TunnelKind::Udp]).await;
    let port = client.register_udp().await.udp_port.unwrap();

    let public = public_socket().await;
    public.send_to(b"hi", ("127.0.0.1", port)).await.unwrap();
    let frame = client.recv().await;
    let id = frame.stream_id;

    // Idle expiry notifies the client with Close for the mapping.
    let frame = client.recv_timeout(Duration::from_secs(5)).await;
    let frame = frame.expect("expiry Close frame");
    assert_eq!(frame.opcode, Opcode::Close);
    assert_eq!(frame.stream_id, id);

    // A late reply for the expired mapping goes nowhere.
    client
        .send(Frame::udp_datagram(id, b"late".to_vec()).unwrap())
        .await;
    assert_eq!(recv_udp(&public, Duration::from_millis(500)).await, None);

    // The same source returning creates a fresh mapping id (ids are
    // never reused, so the late reply above could not land on it).
    public.send_to(b"again", ("127.0.0.1", port)).await.unwrap();
    let frame = client.recv().await;
    assert_eq!(frame.opcode, Opcode::UdpDatagram);
    assert_ne!(frame.stream_id, id);
    broker.shutdown().await;
}

#[tokio::test]
async fn monthly_quota_charges_datagrams_both_directions() {
    let mut limits = udp_limits();
    limits.monthly_bytes = Some(10);
    let (rec, token) = record(vec![TunnelKind::Udp], limits);
    let broker = start(vec![rec], BrokerConfig::default()).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    client.hello(&[TunnelKind::Udp]).await;
    let port = client.register_udp().await.udp_port.unwrap();

    let public = public_socket().await;
    public
        .send_to(b"123456", ("127.0.0.1", port))
        .await
        .unwrap();
    let frame = client.recv().await;
    assert_eq!(frame.payload, b"123456");
    // Reply crosses the 10-byte monthly cap (6 in + 6 out).
    client
        .send(Frame::udp_datagram(frame.stream_id, b"123456".to_vec()).unwrap())
        .await;
    let frame = client.recv().await;
    assert_eq!(frame.opcode, Opcode::Error);
    let err: ErrorPayload = frame.parse_json().unwrap();
    assert_eq!(err.code, "quota_exceeded");
    broker.shutdown().await;
}

#[tokio::test]
async fn mapping_consumes_token_stream_slot() {
    let mut limits = udp_limits();
    limits.max_streams = 1;
    let (rec, token) = record(vec![TunnelKind::Udp], limits);
    let broker = start(vec![rec], BrokerConfig::default()).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    client.hello(&[TunnelKind::Udp]).await;
    let port = client.register_udp().await.udp_port.unwrap();

    let public_a = public_socket().await;
    let public_b = public_socket().await;
    public_a.send_to(b"a", ("127.0.0.1", port)).await.unwrap();
    let frame = client.recv().await;
    assert_eq!(frame.payload, b"a");
    // The single stream slot is held by mapping A: source B's
    // datagram is dropped, never forwarded.
    public_b.send_to(b"b", ("127.0.0.1", port)).await.unwrap();
    assert_eq!(client.recv_timeout(Duration::from_millis(500)).await, None);
    broker.shutdown().await;
}

#[tokio::test]
async fn bandwidth_bucket_drops_datagram_over_burst() {
    let mut limits = udp_limits();
    // 8 kbit/s: bucket burst clamps to the 4 KiB minimum, so one
    // 5,000-byte datagram can never be covered and must drop,
    // while a small datagram still passes.
    limits.bandwidth_bps = Some(8_000);
    let (rec, token) = record(vec![TunnelKind::Udp], limits);
    let broker = start(vec![rec], BrokerConfig::default()).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    client.hello(&[TunnelKind::Udp]).await;
    let port = client.register_udp().await.udp_port.unwrap();

    let public = public_socket().await;
    public
        .send_to(&vec![7u8; 5_000], ("127.0.0.1", port))
        .await
        .unwrap();
    assert_eq!(client.recv_timeout(Duration::from_millis(500)).await, None);
    public.send_to(b"small", ("127.0.0.1", port)).await.unwrap();
    let frame = client.recv().await;
    assert_eq!(frame.payload, b"small");
    broker.shutdown().await;
}

#[tokio::test]
async fn reply_budget_bounds_amplification() {
    let (rec, token) = record(vec![TunnelKind::Udp], udp_limits());
    let broker = start(vec![rec], BrokerConfig::default()).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    client.hello(&[TunnelKind::Udp]).await;
    let port = client.register_udp().await.udp_port.unwrap();

    let public = public_socket().await;
    // 10 bytes in: reply budget is 4*10 + 4096 = 4136 bytes.
    public
        .send_to(b"0123456789", ("127.0.0.1", port))
        .await
        .unwrap();
    let frame = client.recv().await;
    let id = frame.stream_id;
    client
        .send(Frame::udp_datagram(id, vec![9u8; 5_000]).unwrap())
        .await;
    assert_eq!(recv_udp(&public, Duration::from_millis(500)).await, None);
    // A reply inside the budget still passes.
    client
        .send(Frame::udp_datagram(id, vec![9u8; 4_000]).unwrap())
        .await;
    let reply = recv_udp(&public, Duration::from_secs(5))
        .await
        .expect("in-budget reply");
    assert_eq!(reply.len(), 4_000);
    broker.shutdown().await;
}

#[tokio::test]
async fn oversized_client_datagram_is_protocol_error() {
    let (rec, token) = record(vec![TunnelKind::Udp], udp_limits());
    let broker = start(vec![rec], BrokerConfig::default()).await;
    let mut client = Client::connect(broker.ws_addr(), &token).await;
    client.hello(&[TunnelKind::Udp]).await;
    client.register_udp().await;
    // Hand-built frame one byte over the datagram cap (the codec
    // refuses to encode it, so build the wire bytes directly).
    let payload_len = (MAX_UDP_DATAGRAM + 1) as u32;
    let mut raw = Vec::with_capacity(14 + payload_len as usize);
    raw.extend_from_slice(b"TN");
    raw.push(2);
    raw.push(Opcode::UdpDatagram as u8);
    raw.extend_from_slice(&0u16.to_be_bytes());
    raw.extend_from_slice(&1u32.to_be_bytes());
    raw.extend_from_slice(&payload_len.to_be_bytes());
    raw.resize(14 + payload_len as usize, 0);
    client.send_raw(raw).await;
    let frame = client.recv().await;
    assert_eq!(frame.opcode, Opcode::Error);
    let err: ErrorPayload = frame.parse_json().unwrap();
    assert_eq!(err.code, "protocol_error");
    broker.shutdown().await;
}

#[tokio::test]
async fn invalid_operator_udp_limits_refuse_startup() {
    // Library-level fail-closed (lab.19): the CLI validates too,
    // but a library caller must not be able to start a broker with
    // zero / over-ceiling / incoherent UDP caps either.
    let (rec, _token) = record(vec![TunnelKind::Udp], udp_limits());
    for bad in [
        UdpLimits {
            reply_factor: 0,
            ..UdpLimits::default()
        },
        UdpLimits {
            reply_factor: 17,
            ..UdpLimits::default()
        },
        UdpLimits {
            rate_source_packets: 2000,
            rate_session_packets: 1999,
            ..UdpLimits::default()
        },
    ] {
        let config = BrokerConfig {
            tokens: vec![rec.clone()],
            base_domain: "localhost".to_string(),
            udp_limits: bad,
            ..BrokerConfig::default()
        };
        assert!(
            start_broker(config).await.is_err(),
            "invalid udp limits must refuse startup: {bad:?}"
        );
    }
    // A valid loosened configuration inside the ceilings starts.
    let broker = start(
        vec![rec],
        BrokerConfig {
            udp_limits: UdpLimits {
                reply_factor: 8,
                reply_allowance_bytes: 0,
                ..UdpLimits::default()
            },
            ..BrokerConfig::default()
        },
    )
    .await;
    broker.shutdown().await;
}
