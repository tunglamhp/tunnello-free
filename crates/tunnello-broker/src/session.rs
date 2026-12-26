//! Per-session mux: one WebSocket, many streams, credit flow control.
//!
//! Invariants enforced here (docs/protocol.md, SEC-14/15/16):
//! - The WebSocket receive loop never awaits a per-stream consumer. Inbound
//!   `Data` is handed to the stream's bounded channel with `try_send`; a full
//!   channel closes only that stream (`Close` frame), never the session and
//!   never blocks other streams or control frames.
//! - Outbound frames go through one bounded mpsc queue drained by a writer
//!   task. Frames originated by the receive loop (Pong, Close, Error) use
//!   `try_send` so a client that stops reading cannot stall the recv loop;
//!   relay tasks may await queue space (that backpressures only their own
//!   public socket).
//! - Credit: `SendWindow` gates broker->client `Data`, `RecvWindow` detects a
//!   client sending beyond granted credit (fatal protocol error), and
//!   `SessionWindow` caps aggregate granted credit across the session.
//! - Stream IDs are odd, monotonic, never reused (`StreamIdAllocator`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{sleep_until, timeout, Instant};
use tokio_tungstenite::tungstenite::Message;

use tunnello_proto::{
    ErrorPayload, Frame, Limits, Opcode, Open, OpenAck, PeerRole, PingPong, RecvWindow, SendWindow,
    SessionWindow, StreamIdAllocator, TunnelKind, WindowUpdate, MAX_FRAME_PAYLOAD,
};

use crate::quota::{Direction, TokenRuntime};
use crate::{now_unix_secs, BrokerError, StatsInner};

/// Bounded outbound frame queue per session. At most this many frames wait
/// for the writer; relay tasks awaiting space backpressure their own public
/// socket instead of buffering unboundedly.
pub(crate) const OUTBOUND_QUEUE: usize = 1024;
/// Bounded per-stream inbound queue (events). A stream whose public consumer
/// does not drain this queue is closed individually.
pub(crate) const STREAM_QUEUE: usize = 16;

#[derive(Debug)]
pub(crate) enum Outbound {
    Frame(Frame),
    WsPong(Vec<u8>),
    /// Flush everything queued before this, then send WebSocket Close.
    CloseAfterFlush,
}

#[derive(Debug)]
pub(crate) enum InboundEvent {
    Data(Vec<u8>),
    HalfClose,
}

struct RecvInner {
    window: RecvWindow,
    cleaned: bool,
}

pub(crate) struct StreamState {
    pub(crate) id: u32,
    #[allow(dead_code)]
    pub(crate) kind: TunnelKind,
    send_window: Mutex<SendWindow>,
    credit_tx: watch::Sender<u64>,
    recv_inner: Mutex<RecvInner>,
    pub(crate) opened: AtomicBool,
    client_half_closed: AtomicBool,
    abort_tx: watch::Sender<bool>,
    ack_tx: Mutex<Option<oneshot::Sender<Result<(), String>>>>,
}

impl StreamState {
    pub(crate) fn credit_available(&self) -> u32 {
        self.send_window.lock().unwrap().available()
    }
    pub(crate) fn credit_rx(&self) -> watch::Receiver<u64> {
        self.credit_tx.subscribe()
    }
    pub(crate) fn abort_rx(&self) -> watch::Receiver<bool> {
        self.abort_tx.subscribe()
    }
    pub(crate) fn is_aborted(&self) -> bool {
        *self.abort_tx.borrow()
    }
}

pub(crate) struct StreamConn {
    pub(crate) state: Arc<StreamState>,
    pub(crate) inbound_rx: mpsc::Receiver<InboundEvent>,
}

struct StreamEntry {
    state: Arc<StreamState>,
    inbound_tx: mpsc::Sender<InboundEvent>,
}

pub(crate) struct SessionHandle {
    pub(crate) slug: String,
    pub(crate) session_id: String,
    pub(crate) owner: u64,
    pub(crate) token_id: String,
    pub(crate) token_hash: String,
    pub(crate) kinds: Vec<TunnelKind>,
    pub(crate) limits: Limits,
    /// Token expiry (unix seconds); the session is closed when reached.
    pub(crate) expires_at: Option<i64>,
    /// Per-token quota runtime (session/stream counters, monthly meter,
    /// and the aggregate bandwidth bucket shared by every session of
    /// this token). The bucket is fetched per chunk so a quota edit
    /// reload applies to live sessions.
    pub(crate) quota: Arc<TokenRuntime>,
    quota_released: AtomicBool,
    pub(crate) tcp_port: Mutex<Option<u16>>,
    outbound_tx: mpsc::Sender<Outbound>,
    streams: Mutex<HashMap<u32, StreamEntry>>,
    allocator: Mutex<StreamIdAllocator>,
    session_window: Mutex<SessionWindow>,
    shutdown_tx: watch::Sender<bool>,
    force_close_tx: watch::Sender<bool>,
    stats: Arc<StatsInner>,
    anomalous_frames: AtomicU64,
}

impl SessionHandle {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        slug: String,
        session_id: String,
        owner: u64,
        token_id: String,
        token_hash: String,
        kinds: Vec<TunnelKind>,
        limits: Limits,
        expires_at: Option<i64>,
        quota: Arc<TokenRuntime>,
        outbound_tx: mpsc::Sender<Outbound>,
        shutdown_tx: watch::Sender<bool>,
        force_close_tx: watch::Sender<bool>,
        stats: Arc<StatsInner>,
    ) -> Self {
        Self {
            slug,
            session_id,
            owner,
            token_id,
            token_hash,
            kinds,
            limits,
            expires_at,
            quota,
            quota_released: AtomicBool::new(false),
            tcp_port: Mutex::new(None),
            outbound_tx,
            streams: Mutex::new(HashMap::new()),
            allocator: Mutex::new(StreamIdAllocator::new(PeerRole::Broker)),
            session_window: Mutex::new(SessionWindow::new()),
            shutdown_tx,
            force_close_tx,
            stats,
            anomalous_frames: AtomicU64::new(0),
        }
    }

    /// True exactly once: the caller that wins releases the quota
    /// session slot. Cleanup paths may race; the slot must not leak or
    /// double-release.
    pub(crate) fn release_quota_once(&self) -> bool {
        !self.quota_released.swap(true, Ordering::SeqCst)
    }

    pub(crate) fn stream_count(&self) -> usize {
        self.streams.lock().unwrap().len()
    }

    pub(crate) fn is_shutdown(&self) -> bool {
        *self.shutdown_tx.borrow()
    }

    pub(crate) fn shutdown_rx(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// Signal recv loop, TCP listener and relays to stop. Does not preempt
    /// the writer queue (a queued Error/Close still flushes first).
    pub(crate) fn signal_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Revoke/shutdown path: stop everything and make the writer send the
    /// WebSocket Close immediately, ahead of queued frames (<=1s contract).
    pub(crate) fn request_close(&self) {
        self.signal_shutdown();
        let _ = self.force_close_tx.send(true);
        self.close_all_streams();
    }

    pub(crate) fn close_all_streams(&self) {
        let ids: Vec<u32> = self.streams.lock().unwrap().keys().copied().collect();
        for id in ids {
            self.cleanup_stream(id, false);
        }
    }

    fn queue_frame_try(&self, frame: Frame) {
        // Recv-loop-originated frames must never block the recv loop. If the
        // queue is full the client is not reading; the pong deadline / writer
        // error will tear the session down.
        let _ = self.outbound_tx.try_send(Outbound::Frame(frame));
    }

    pub(crate) fn queue_error_and_close(&self, code: &str, message: &str) {
        if let Ok(frame) = Frame::json(
            Opcode::Error,
            0,
            &ErrorPayload {
                code: code.to_string(),
                message: message.to_string(),
            },
        ) {
            self.queue_frame_try(frame);
        }
        let _ = self.outbound_tx.try_send(Outbound::CloseAfterFlush);
    }

    pub(crate) async fn send_frame_await(&self, frame: Frame) -> Result<(), BrokerError> {
        let mut shutdown = self.shutdown_rx();
        tokio::select! {
            r = self.outbound_tx.send(Outbound::Frame(frame)) => {
                r.map_err(|_| BrokerError::SessionClosed)
            }
            _ = shutdown.changed() => Err(BrokerError::SessionClosed),
        }
    }

    /// Open a stream of `kind` towards the client and wait for `OpenAck`.
    /// The `Open` frame carries only the kind (anti-SSRF invariant).
    pub(crate) async fn open_stream(
        self: &Arc<Self>,
        kind: TunnelKind,
    ) -> Result<StreamConn, BrokerError> {
        if self.is_shutdown() {
            return Err(BrokerError::SessionClosed);
        }
        if !self.kinds.contains(&kind) {
            return Err(BrokerError::TunnelNotGranted(kind));
        }
        let initial = self.limits.initial_window;
        let (state, inbound_rx, ack_rx) = {
            let mut streams = self.streams.lock().unwrap();
            if streams.len() as u32 >= self.limits.max_streams {
                return Err(BrokerError::TooManyStreams);
            }
            // Aggregate per-token stream cap across all its sessions.
            if !self.quota.try_acquire_stream() {
                return Err(BrokerError::TooManyStreams);
            }
            // Aggregate granted-credit cap (64 MiB) checked before the stream
            // exists, so a peer cannot force unbounded buffering.
            if self
                .session_window
                .lock()
                .unwrap()
                .try_grant(initial)
                .is_err()
            {
                self.quota.release_stream();
                return Err(BrokerError::TooManyStreams);
            }
            let id = match self.allocator.lock().unwrap().next_id() {
                Ok(id) => id,
                Err(e) => {
                    self.session_window.lock().unwrap().release(initial);
                    self.quota.release_stream();
                    return Err(BrokerError::Proto(e));
                }
            };
            let (inbound_tx, inbound_rx) = mpsc::channel(STREAM_QUEUE);
            let (ack_tx, ack_rx) = oneshot::channel();
            let (credit_tx, _) = watch::channel(0u64);
            let (abort_tx, _) = watch::channel(false);
            let state = Arc::new(StreamState {
                id,
                kind,
                send_window: Mutex::new(SendWindow::new(initial)),
                credit_tx,
                recv_inner: Mutex::new(RecvInner {
                    window: RecvWindow::new(initial),
                    cleaned: false,
                }),
                opened: AtomicBool::new(false),
                client_half_closed: AtomicBool::new(false),
                abort_tx,
                ack_tx: Mutex::new(Some(ack_tx)),
            });
            streams.insert(
                id,
                StreamEntry {
                    state: state.clone(),
                    inbound_tx,
                },
            );
            (state, inbound_rx, ack_rx)
        };
        let id = state.id;
        let open_frame =
            Frame::json(Opcode::Open, id, &Open { kind }).map_err(BrokerError::Proto)?;
        let send_result = timeout(Duration::from_secs(10), self.send_frame_await(open_frame)).await;
        match send_result {
            Ok(Ok(())) => {}
            _ => {
                self.cleanup_stream(id, true);
                return Err(BrokerError::SessionClosed);
            }
        }
        let mut shutdown = self.shutdown_rx();
        let ack_result = tokio::select! {
            r = timeout(Duration::from_secs(10), ack_rx) => r,
            _ = shutdown.changed() => {
                self.cleanup_stream(id, true);
                return Err(BrokerError::SessionClosed);
            }
        };
        match ack_result {
            Ok(Ok(Ok(()))) => {
                self.stats.metrics.stream_opened(crate::protocol_of(kind));
                self.stats
                    .metrics
                    .inc_stream(crate::protocol_of(kind), tunnello_obs::StreamResult::Ok);
                Ok(StreamConn { state, inbound_rx })
            }
            // OpenAck rejection already ran cleanup_stream in dispatch.
            Ok(Ok(Err(reason))) => Err(BrokerError::OpenRejected(reason)),
            _ => {
                self.cleanup_stream(id, true);
                Err(BrokerError::OpenTimeout)
            }
        }
    }

    /// Idempotent stream teardown: drop the inbound channel, release the
    /// stream's remaining granted credit from the session window, wake any
    /// credit waiter, and optionally tell the client with a `Close` frame.
    pub(crate) fn cleanup_stream(&self, id: u32, send_close: bool) -> bool {
        let entry = self.streams.lock().unwrap().remove(&id);
        let Some(entry) = entry else {
            return false;
        };
        self.quota.release_stream();
        // Gauge was raised only after OpenAck; a rejected stream
        // never raised it, so it must not lower another stream's.
        if entry.state.opened.swap(false, Ordering::SeqCst) {
            self.stats
                .metrics
                .stream_closed(crate::protocol_of(entry.state.kind));
        }
        let state = &entry.state;
        {
            let mut inner = state.recv_inner.lock().unwrap();
            if !inner.cleaned {
                inner.cleaned = true;
                let remaining = inner.window.available();
                self.session_window.lock().unwrap().release(remaining);
            }
        }
        let _ = state.abort_tx.send(true);
        state.credit_tx.send_modify(|g| *g = g.wrapping_add(1));
        if let Some(ack) = state.ack_tx.lock().unwrap().take() {
            let _ = ack.send(Err("stream closed".to_string()));
        }
        drop(entry);
        if send_close && !self.is_shutdown() {
            if let Ok(frame) = Frame::new(Opcode::Close, id, Vec::new()) {
                self.queue_frame_try(frame);
            }
        }
        true
    }

    /// Send `bytes` as Data frames, waiting for credit as needed. Only the
    /// calling relay task waits; the session recv loop is unaffected. When
    /// a bandwidth cap is set, each chunk first reserves token-bucket
    /// tokens and the relay sleeps out the wait (throttle, never drop);
    /// chunks are capped at the bucket burst so one stream cannot reserve
    /// an unbounded head start over the others.
    pub(crate) async fn send_data_chunked(
        &self,
        state: &Arc<StreamState>,
        mut bytes: &[u8],
    ) -> Result<(), BrokerError> {
        while !bytes.is_empty() {
            let bucket = self.quota.bucket();
            let chunk_cap = match &bucket {
                Some(bucket) => (bucket.burst() as usize).min(MAX_FRAME_PAYLOAD),
                None => MAX_FRAME_PAYLOAD,
            };
            let chunk_len = {
                let mut window = state.send_window.lock().unwrap();
                let available = window.available() as usize;
                if available == 0 {
                    0
                } else {
                    let n = bytes.len().min(available).min(chunk_cap);
                    // n <= available by construction.
                    let _ = window.try_consume(n as u32);
                    n
                }
            };
            if chunk_len == 0 {
                if state.is_aborted() || self.is_shutdown() {
                    return Err(BrokerError::SessionClosed);
                }
                let mut credit = state.credit_rx();
                let mut abort = state.abort_rx();
                let mut shutdown = self.shutdown_rx();
                tokio::select! {
                    _ = credit.changed() => {}
                    _ = abort.changed() => return Err(BrokerError::SessionClosed),
                    _ = shutdown.changed() => return Err(BrokerError::SessionClosed),
                }
                continue;
            }
            // Already exhausted (possibly by another session of this
            // token): fail closed before sending anything more.
            if self.monthly_exceeded()
                || self
                    .limits
                    .monthly_bytes
                    .map(|cap| self.quota.month_total() >= cap)
                    .unwrap_or(false)
            {
                self.queue_error_and_close("quota_exceeded", "monthly byte quota exceeded");
                return Err(BrokerError::SessionClosed);
            }
            if let Some(bucket) = &bucket {
                let wait = bucket.reserve(chunk_len as u64);
                if !wait.is_zero() {
                    let mut abort = state.abort_rx();
                    let mut shutdown = self.shutdown_rx();
                    tokio::select! {
                        _ = tokio::time::sleep(wait) => {}
                        _ = abort.changed() => return Err(BrokerError::SessionClosed),
                        _ = shutdown.changed() => return Err(BrokerError::SessionClosed),
                    }
                }
            }
            let (chunk, rest) = bytes.split_at(chunk_len);
            let frame = Frame::data(state.id, chunk.to_vec()).map_err(BrokerError::Proto)?;
            self.send_frame_await(frame).await?;
            self.stats.record_bytes_out(state.kind, chunk_len as u64);
            // Meter what was actually sent; crossing the cap (or a
            // persistence failure) closes the session fail-closed.
            if self.quota.charge(Direction::Out, chunk_len as u64).exceeded {
                self.queue_error_and_close("quota_exceeded", "monthly byte quota exceeded");
                return Err(BrokerError::SessionClosed);
            }
            bytes = rest;
        }
        Ok(())
    }

    /// After the relay drained `n` inbound bytes to the public socket, grant
    /// the client `n` more credit (bounded by per-stream and session caps).
    /// With a bandwidth cap, the grant first waits out any token-bucket
    /// debt from already-received data: this is how the client->broker
    /// direction is throttled without ever blocking the recv loop or
    /// dropping received bytes.
    pub(crate) async fn grant_credit(&self, state: &Arc<StreamState>, n: u32) {
        if n == 0 {
            return;
        }
        if let Some(bucket) = &self.quota.bucket() {
            let wait = bucket.debt_wait();
            if !wait.is_zero() {
                let mut abort = state.abort_rx();
                let mut shutdown = self.shutdown_rx();
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = abort.changed() => return,
                    _ = shutdown.changed() => return,
                }
            }
        }
        {
            let mut inner = state.recv_inner.lock().unwrap();
            if inner.cleaned {
                return;
            }
            // Session cap first, then per-stream; roll back on failure. If a
            // cap refuses, we simply grant less later (client stalls on this
            // stream) instead of violating the cap.
            if self.session_window.lock().unwrap().try_grant(n).is_err() {
                return;
            }
            if inner.window.grant(n).is_err() {
                self.session_window.lock().unwrap().release(n);
                return;
            }
        }
        if let Ok(frame) = Frame::json(Opcode::WindowUpdate, state.id, &WindowUpdate { credit: n })
        {
            // Relay task may await queue space; bounded queue keeps memory
            // capped. Ignore failure: session is closing anyway.
            let _ = timeout(Duration::from_secs(10), self.send_frame_await(frame)).await;
        }
    }

    fn monthly_exceeded(&self) -> bool {
        match self.limits.monthly_bytes {
            Some(cap) => self.quota.month_total() > cap,
            None => false,
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

enum Dispatch {
    Continue,
    /// Fatal: Error frame already queued (or peer sent Error/Close).
    End,
}

/// The session receive loop. Owns the WebSocket read half. Never awaits a
/// per-stream consumer (see module docs).
pub(crate) async fn run_session<S>(
    session: Arc<SessionHandle>,
    mut ws_read: S,
    ping_interval: Duration,
    pong_deadline: Duration,
) where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let mut shutdown = session.shutdown_rx();
    let mut nonce: u64 = 1;
    let mut awaiting: Option<(u64, Instant)> = None;
    let mut next_ping = Instant::now() + ping_interval;
    // Token expiry closes the live session, not just future upgrades.
    let expiry_deadline = session.expires_at.map(|exp| {
        let remaining = exp.saturating_sub(now_unix_secs()).max(0) as u64;
        Instant::now() + Duration::from_secs(remaining)
    });

    loop {
        if session.is_shutdown() {
            break;
        }
        let deadline = awaiting.map(|(_, d)| d);
        let msg = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            _ = async {
                match expiry_deadline {
                    Some(d) => sleep_until(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                session.queue_error_and_close("token_expired", "token expired");
                break;
            }
            _ = async {
                match deadline {
                    Some(d) => sleep_until(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                session.queue_error_and_close("protocol_error", "pong deadline exceeded");
                break;
            }
            _ = sleep_until(next_ping), if awaiting.is_none() => {
                let frame = Frame::json(Opcode::Ping, 0, &PingPong { nonce, ts_ms: now_ms() });
                if let Ok(frame) = frame {
                    session.queue_frame_try(frame);
                }
                awaiting = Some((nonce, Instant::now() + pong_deadline));
                nonce = nonce.wrapping_add(1).max(1);
                next_ping = Instant::now() + ping_interval;
                continue;
            }
            m = ws_read.next() => m,
        };
        let msg = match msg {
            None => break,
            Some(Err(_)) => break,
            Some(Ok(m)) => m,
        };
        match msg {
            Message::Binary(data) => {
                let frame = match Frame::decode_exact(&data) {
                    Ok(f) => f,
                    Err(_) => {
                        session.queue_error_and_close("protocol_error", "invalid frame");
                        break;
                    }
                };
                match dispatch_frame(&session, frame, &mut awaiting, ping_interval) {
                    Dispatch::Continue => {}
                    Dispatch::End => break,
                }
            }
            Message::Text(_) => {
                session.queue_error_and_close("protocol_error", "text message not allowed");
                break;
            }
            Message::Ping(payload) => {
                let _ = session
                    .outbound_tx
                    .try_send(Outbound::WsPong(payload.to_vec()));
            }
            Message::Pong(_) => {}
            Message::Close(_) => {
                let _ = session.outbound_tx.try_send(Outbound::CloseAfterFlush);
                break;
            }
            Message::Frame(_) => {
                session.queue_error_and_close("protocol_error", "raw frame not allowed");
                break;
            }
        }
    }
    session.signal_shutdown();
    session.close_all_streams();
}

fn protocol_error(session: &Arc<SessionHandle>, message: &str) -> Dispatch {
    session.queue_error_and_close("protocol_error", message);
    Dispatch::End
}

fn dispatch_frame(
    session: &Arc<SessionHandle>,
    frame: Frame,
    awaiting: &mut Option<(u64, Instant)>,
    ping_interval: Duration,
) -> Dispatch {
    match frame.opcode {
        Opcode::Ping => {
            let Ok(ping) = frame.parse_json::<PingPong>() else {
                return protocol_error(session, "invalid Ping payload");
            };
            if let Ok(pong) = Frame::json(
                Opcode::Pong,
                0,
                &PingPong {
                    nonce: ping.nonce,
                    ts_ms: now_ms(),
                },
            ) {
                session.queue_frame_try(pong);
            }
            Dispatch::Continue
        }
        Opcode::Pong => {
            let Ok(pong) = frame.parse_json::<PingPong>() else {
                return protocol_error(session, "invalid Pong payload");
            };
            if let Some((expected, _)) = *awaiting {
                if pong.nonce == expected {
                    *awaiting = None;
                }
            }
            let _ = ping_interval;
            Dispatch::Continue
        }
        Opcode::Error => Dispatch::End,
        Opcode::Hello | Opcode::HelloAck | Opcode::Open => {
            protocol_error(session, "unexpected opcode from client")
        }
        Opcode::OpenAck => {
            let id = frame.stream_id;
            let Ok(ack) = frame.parse_json::<OpenAck>() else {
                return protocol_error(session, "invalid OpenAck payload");
            };
            let entry_state = {
                let streams = session.streams.lock().unwrap();
                streams.get(&id).map(|e| e.state.clone())
            };
            let Some(state) = entry_state else {
                session.anomalous_frames.fetch_add(1, Ordering::Relaxed);
                return Dispatch::Continue;
            };
            if ack.ok {
                state.opened.store(true, Ordering::SeqCst);
                if let Some(tx) = state.ack_tx.lock().unwrap().take() {
                    let _ = tx.send(Ok(()));
                }
            } else {
                // cleanup_stream resolves the pending ack with Err.
                session.cleanup_stream(id, false);
            }
            Dispatch::Continue
        }
        Opcode::Data => {
            let id = frame.stream_id;
            let entry = {
                let streams = session.streams.lock().unwrap();
                streams
                    .get(&id)
                    .map(|e| (e.state.clone(), e.inbound_tx.clone()))
            };
            let Some((state, inbound_tx)) = entry else {
                // Late Data for a closed/unknown stream: drop and count, per
                // protocol docs. IDs are never reused, so this cannot be
                // mistaken for a new stream.
                session.anomalous_frames.fetch_add(1, Ordering::Relaxed);
                return Dispatch::Continue;
            };
            if !state.opened.load(Ordering::SeqCst) {
                return protocol_error(session, "Data before OpenAck");
            }
            if state.client_half_closed.load(Ordering::SeqCst) {
                return protocol_error(session, "Data after HalfClose");
            }
            let len = frame.payload.len() as u32;
            {
                let mut inner = state.recv_inner.lock().unwrap();
                if inner.window.on_data(len).is_err() {
                    return protocol_error(session, "data beyond granted credit");
                }
            }
            // Credit consumed: release from the session aggregate. It is
            // re-granted when the relay drains the bytes to the public socket.
            session.session_window.lock().unwrap().release(len);
            if let Some(bucket) = &session.quota.bucket() {
                // Meter inbound payload immediately (debt allowed); repaid
                // by delaying credit grants and outbound sends.
                bucket.charge_received(len as u64);
            }
            session.stats.record_bytes_in(state.kind, len as u64);
            // Aggregate per-token monthly meter (all sessions, both
            // directions); persistence failure also closes (fail-closed).
            if session.quota.charge(Direction::In, len as u64).exceeded
                || session.monthly_exceeded()
            {
                session.queue_error_and_close("quota_exceeded", "monthly byte quota exceeded");
                return Dispatch::End;
            }
            match inbound_tx.try_send(InboundEvent::Data(frame.payload)) {
                Ok(()) => Dispatch::Continue,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Slow public consumer: close only this stream. The recv
                    // loop does not wait (SEC-15).
                    session.cleanup_stream(id, true);
                    Dispatch::Continue
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    session.cleanup_stream(id, false);
                    Dispatch::Continue
                }
            }
        }
        Opcode::WindowUpdate => {
            let id = frame.stream_id;
            let Ok(update) = frame.parse_json::<WindowUpdate>() else {
                return protocol_error(session, "invalid WindowUpdate payload");
            };
            let entry_state = {
                let streams = session.streams.lock().unwrap();
                streams.get(&id).map(|e| e.state.clone())
            };
            let Some(state) = entry_state else {
                session.anomalous_frames.fetch_add(1, Ordering::Relaxed);
                return Dispatch::Continue;
            };
            let result = state
                .send_window
                .lock()
                .unwrap()
                .on_window_update(update.credit);
            if result.is_err() {
                return protocol_error(session, "window update overflow");
            }
            state.credit_tx.send_modify(|g| *g = g.wrapping_add(1));
            Dispatch::Continue
        }
        Opcode::HalfClose => {
            let id = frame.stream_id;
            let entry = {
                let streams = session.streams.lock().unwrap();
                streams
                    .get(&id)
                    .map(|e| (e.state.clone(), e.inbound_tx.clone()))
            };
            let Some((state, inbound_tx)) = entry else {
                session.anomalous_frames.fetch_add(1, Ordering::Relaxed);
                return Dispatch::Continue;
            };
            if state.client_half_closed.swap(true, Ordering::SeqCst) {
                return Dispatch::Continue;
            }
            match inbound_tx.try_send(InboundEvent::HalfClose) {
                Ok(()) => Dispatch::Continue,
                Err(_) => {
                    session.cleanup_stream(id, true);
                    Dispatch::Continue
                }
            }
        }
        Opcode::Close => {
            session.cleanup_stream(frame.stream_id, false);
            Dispatch::Continue
        }
    }
}
