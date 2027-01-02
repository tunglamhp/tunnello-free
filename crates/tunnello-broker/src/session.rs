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
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::time::{sleep_until, timeout, Instant};
use tokio_tungstenite::tungstenite::Message;

use tunnello_proto::{
    ErrorPayload, Frame, Limits, Opcode, Open, OpenAck, PeerRole, PingPong, RecvWindow, SendWindow,
    SessionWindow, StreamIdAllocator, TunnelKind, UdpRegister, UdpRegisterAck, WindowUpdate,
    MAX_FRAME_PAYLOAD, MAX_UDP_DATAGRAM, MAX_UDP_SESSIONS,
};

use crate::quota::{Direction, TokenRuntime};
use crate::udp::{DatagramRateLimiter, UdpLimits, UdpMappings};
use crate::{now_unix_secs, BrokerError, StatsInner};

/// Bounded outbound frame queue per session. At most this many frames wait
/// for the writer; relay tasks awaiting space backpressure their own public
/// socket instead of buffering unboundedly.
pub(crate) const OUTBOUND_QUEUE: usize = 1024;
/// Bounded per-stream inbound queue (events). A stream whose public consumer
/// does not drain this queue is closed individually.
pub(crate) const STREAM_QUEUE: usize = 16;
/// Bounded queue of client datagrams waiting for the UDP relay task
/// to send. Full means drop (UDP semantics), never block the recv
/// loop.
pub(crate) const UDP_REPLY_QUEUE: usize = 256;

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

/// UDP forwarding state for one session (lab.18). `registered`
/// flips only when the client registers its fixed local target and
/// the public socket is bound; before that no datagram is forwarded
/// in either direction.
struct UdpShared {
    registered: bool,
    port: Option<u16>,
    mappings: UdpMappings,
    limiter: DatagramRateLimiter,
    reply_tx: Option<mpsc::Sender<(u32, Vec<u8>)>>,
}

impl UdpShared {
    fn new(limits: UdpLimits) -> Self {
        Self {
            registered: false,
            port: None,
            mappings: UdpMappings::default(),
            limiter: DatagramRateLimiter::new(limits),
            reply_tx: None,
        }
    }
}

/// Outcome of one client->public datagram (see
/// [`SessionHandle::forward_client_datagram`]).
enum UdpReplyOutcome {
    /// Queued to the relay task for sending.
    Queued,
    /// Silently dropped: unknown/expired mapping, reply budget,
    /// rate limit, bandwidth bucket, or a full reply queue.
    Dropped,
    /// Client sent a datagram without registering a UDP target:
    /// protocol violation, the session is torn down.
    NotRegistered,
    /// Monthly quota crossed: Error frame + session teardown,
    /// mirroring the `Data` path.
    QuotaExceeded,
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
    /// Exactly-once cleanup claim (lab.25): the winner runs the
    /// fast in-memory teardown plus the gated blocking store
    /// cleanup; losers return immediately.
    cleanup_claimed: AtomicBool,
    /// Exactly-once claim for the blocking store half of
    /// cleanup (lab.35 lane F): the gated cleanup thread and
    /// the shutdown rescue race for it, exactly one runs
    /// lease release / quota flush / `session_close`.
    blocking_cleanup_claimed: AtomicBool,
    /// Whether the detached gated `session_open` audit attempt
    /// (lab.28) has completed — landed, failed, or never
    /// spawned. Starts settled: early cleanup paths never wrote
    /// an open row and must not wait. The ack path clears it
    /// just before spawning the audit task; the task sets it
    /// again on every exit (drop guard, so a panic settles too).
    /// Cleanup awaits it before queueing for the gate so
    /// `session_close` is never written before the open attempt
    /// completes. Lab.36 lane F: a flag + `Notify` instead of a
    /// taken-once oneshot receiver, so shutdown rescue can also
    /// await the same completion when cleanup was cut while
    /// still waiting on it — the receiver used to be dropped
    /// with the aborted cleanup future, leaving rescue unable
    /// to tell when the open row landed and forced to skip the
    /// cleanup entirely (lease/quota/`session_close` lost).
    open_audit_settled: AtomicBool,
    open_audit_notify: Notify,
    pub(crate) tcp_port: Mutex<Option<u16>>,
    outbound_tx: mpsc::Sender<Outbound>,
    /// Interface the per-session public UDP socket binds to, and
    /// the idle lifetime of one source mapping.
    udp_bind_ip: IpAddr,
    udp_idle_timeout: Duration,
    udp_limits: UdpLimits,
    udp: Mutex<UdpShared>,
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
        udp_bind_ip: IpAddr,
        udp_idle_timeout: Duration,
        udp_limits: UdpLimits,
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
            cleanup_claimed: AtomicBool::new(false),
            blocking_cleanup_claimed: AtomicBool::new(false),
            open_audit_settled: AtomicBool::new(true),
            open_audit_notify: Notify::new(),
            tcp_port: Mutex::new(None),
            outbound_tx,
            udp_bind_ip,
            udp_idle_timeout,
            udp_limits,
            udp: Mutex::new(UdpShared::new(udp_limits)),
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

    /// True exactly once: the caller that wins owns session
    /// cleanup (lab.25).
    pub(crate) fn claim_cleanup(&self) -> bool {
        !self.cleanup_claimed.swap(true, Ordering::SeqCst)
    }

    /// True exactly once: the caller that wins runs the
    /// blocking store half of cleanup (lab.35 lane F).
    pub(crate) fn claim_blocking_cleanup(&self) -> bool {
        !self.blocking_cleanup_claimed.swap(true, Ordering::SeqCst)
    }

    /// Test barrier (lab.38 lane F): hold the streams lock so
    /// a cleanup that already claimed blocks inside
    /// `close_all_streams` — the deterministic form of being
    /// preempted in the sync segment before registering in
    /// `pending_cleanups` (baseline ordering).
    #[cfg(test)]
    pub(crate) fn streams_guard_for_test(&self) -> impl Drop + '_ {
        self.streams.lock().unwrap()
    }

    /// Mark the `session_open` audit attempt in flight
    /// (lab.28/36). Called once, on the ack path, before the
    /// audit task spawns, so a cleanup that starts after this
    /// point waits for the attempt instead of overtaking it.
    pub(crate) fn begin_open_audit(&self) {
        self.open_audit_settled.store(false, Ordering::SeqCst);
    }

    /// Mark the `session_open` audit attempt completed and wake
    /// every waiter (cleanup and shutdown rescue). Idempotent;
    /// the audit task's drop guard calls it on every exit —
    /// normal, panic, or runtime abort — so waiters can never
    /// wait on a signal that will not come.
    pub(crate) fn mark_open_audit_settled(&self) {
        self.open_audit_settled.store(true, Ordering::SeqCst);
        self.open_audit_notify.notify_waiters();
    }

    pub(crate) fn open_audit_settled(&self) -> bool {
        self.open_audit_settled.load(Ordering::SeqCst)
    }

    /// Wait until the `session_open` audit attempt has
    /// completed (or was never spawned). Safe for several
    /// concurrent waiters; each re-checks the flag after
    /// registering for notification, so a settle racing the
    /// registration is never missed.
    pub(crate) async fn wait_open_audit_settled(&self) {
        loop {
            if self.open_audit_settled() {
                return;
            }
            let notified = self.open_audit_notify.notified();
            tokio::pin!(notified);
            // Register before re-checking: a settle after this
            // point wakes us, a settle before it is seen by the
            // re-check.
            let _ = notified.as_mut().enable();
            if self.open_audit_settled() {
                return;
            }
            notified.await;
        }
    }

    pub(crate) fn stream_count(&self) -> usize {
        self.streams.lock().unwrap().len() + self.udp_mapping_count()
    }

    pub(crate) fn udp_mapping_count(&self) -> usize {
        self.udp.lock().unwrap().mappings.len()
    }

    pub(crate) fn udp_port(&self) -> Option<u16> {
        self.udp.lock().unwrap().port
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
        self.clear_udp_mappings();
    }

    /// Release the token stream slots + metrics gauge for mappings
    /// already removed from the table, optionally telling the
    /// client with `Close` frames (expiry path).
    fn release_udp_mappings(&self, ids: Vec<u32>, notify_client: bool) {
        for id in ids {
            self.quota.release_stream();
            self.stats
                .metrics
                .stream_closed(crate::protocol_of(TunnelKind::Udp));
            if notify_client && !self.is_shutdown() {
                if let Ok(frame) = Frame::new(Opcode::Close, id, Vec::new()) {
                    self.queue_frame_try(frame);
                }
            }
        }
    }

    fn clear_udp_mappings(&self) {
        let ids = self.udp.lock().unwrap().mappings.clear();
        self.release_udp_mappings(ids, false);
    }

    /// Client `Close` for a mapping ID. Returns false when the ID
    /// is not a live mapping (late/unknown frame: drop and count).
    fn remove_udp_mapping(&self, id: u32) -> bool {
        let removed = self.udp.lock().unwrap().mappings.remove(id);
        match removed {
            Some(_) => {
                self.release_udp_mappings(vec![id], false);
                true
            }
            None => false,
        }
    }

    /// Register the client's fixed local UDP target: bind the
    /// public UDP socket and spawn the relay task. Idempotent
    /// within a session (a repeated registration returns the same
    /// port). No socket exists before this succeeds, so nothing is
    /// forwarded for an unregistered client. The caller has already
    /// checked the tunnel kind is granted.
    fn register_udp(self: &Arc<Self>) -> Result<u16, String> {
        {
            let shared = self.udp.lock().unwrap();
            if shared.registered {
                return shared
                    .port
                    .ok_or_else(|| "udp registration incomplete".to_string());
            }
        }
        let std_socket = std::net::UdpSocket::bind((self.udp_bind_ip, 0))
            .map_err(|_| "could not allocate a UDP port".to_string())?;
        std_socket
            .set_nonblocking(true)
            .map_err(|_| "could not allocate a UDP port".to_string())?;
        let port = std_socket
            .local_addr()
            .map(|a| a.port())
            .map_err(|_| "could not allocate a UDP port".to_string())?;
        let socket = tokio::net::UdpSocket::from_std(std_socket)
            .map_err(|_| "could not allocate a UDP port".to_string())?;
        let (reply_tx, reply_rx) = mpsc::channel(UDP_REPLY_QUEUE);
        {
            let mut shared = self.udp.lock().unwrap();
            if shared.registered {
                // Lost a race with a concurrent registration; the
                // socket bound above is dropped unforwarded.
                return shared
                    .port
                    .ok_or_else(|| "udp registration incomplete".to_string());
            }
            shared.registered = true;
            shared.port = Some(port);
            shared.reply_tx = Some(reply_tx);
        }
        tokio::spawn(udp_relay_loop(self.clone(), socket, reply_rx));
        Ok(port)
    }

    /// One client datagram for mapping `id`, on its way to the
    /// public source. Fail-closed at every step (see `udp.rs`):
    /// registration, live mapping, reply budget, rate limit,
    /// bandwidth bucket (drop, never debt), monthly quota. Bytes
    /// are charged to the token exactly like `Data` payload.
    fn forward_client_datagram(&self, id: u32, payload: Vec<u8>) -> UdpReplyOutcome {
        let len = payload.len() as u64;
        let now = std::time::Instant::now();
        let reply_tx = {
            let mut shared = self.udp.lock().unwrap();
            if !shared.registered {
                return UdpReplyOutcome::NotRegistered;
            }
            let Some(source) =
                shared
                    .mappings
                    .check_reply(id, len, now, self.udp_idle_timeout, &self.udp_limits)
            else {
                self.anomalous_frames.fetch_add(1, Ordering::Relaxed);
                return UdpReplyOutcome::Dropped;
            };
            if !shared.limiter.check_and_charge(source, len, now) {
                self.anomalous_frames.fetch_add(1, Ordering::Relaxed);
                return UdpReplyOutcome::Dropped;
            }
            match &shared.reply_tx {
                Some(tx) => tx.clone(),
                None => return UdpReplyOutcome::Dropped,
            }
        };
        if let Some(bucket) = &self.quota.bucket() {
            if !bucket.try_charge_no_debt(len) {
                self.anomalous_frames.fetch_add(1, Ordering::Relaxed);
                return UdpReplyOutcome::Dropped;
            }
        }
        if self.quota.quota_exhausted() {
            return UdpReplyOutcome::QuotaExceeded;
        }
        // Commit the reply budget only once every other gate has
        // passed; a mapping that expired in between drops the
        // datagram instead of sending to a stale source.
        if !self.udp.lock().unwrap().mappings.note_outbound(id, len) {
            return UdpReplyOutcome::Dropped;
        }
        match reply_tx.try_send((id, payload)) {
            Ok(()) => {
                self.stats.record_bytes_in(TunnelKind::Udp, len);
                if self.quota.charge(Direction::In, len).exceeded {
                    return UdpReplyOutcome::QuotaExceeded;
                }
                UdpReplyOutcome::Queued
            }
            Err(_) => UdpReplyOutcome::Dropped,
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
            // UDP mappings share the session stream cap (and the
            // token stream quota below), so the two together can
            // never exceed what the token paid for.
            if (streams.len() + self.udp_mapping_count()) as u32 >= self.limits.max_streams {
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
            // Token meter and account-aggregate meter alike.
            if self.quota.quota_exhausted() {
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

/// Public UDP socket relay for one registered session. Owns the
/// socket; inbound datagrams become `UdpDatagram` frames to the
/// client, client replies queued by the recv loop are sent back to
/// their mapping's source. Exits on session shutdown; the socket
/// (and therefore the public port) dies with the task.
async fn udp_relay_loop(
    session: Arc<SessionHandle>,
    socket: tokio::net::UdpSocket,
    mut reply_rx: mpsc::Receiver<(u32, Vec<u8>)>,
) {
    let mut shutdown = session.shutdown_rx();
    // Sweep expired mappings at least four times per idle window
    // (bounded so a long idle timeout does not mean a busy loop and
    // a short test timeout still expires promptly).
    let sweep =
        (session.udp_idle_timeout / 4).clamp(Duration::from_millis(50), Duration::from_secs(1));
    let mut ticker = tokio::time::interval(sweep);
    // One byte past the cap so an oversized datagram is detected
    // and dropped whole, never truncated into a valid-looking one.
    let mut buf = vec![0u8; MAX_UDP_DATAGRAM + 1];
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            _ = ticker.tick() => {
                let expired = session
                    .udp
                    .lock()
                    .unwrap()
                    .mappings
                    .expire(std::time::Instant::now(), session.udp_idle_timeout);
                session.release_udp_mappings(expired, true);
            }
            reply = reply_rx.recv() => {
                let Some((id, payload)) = reply else { break };
                // Re-resolve the source at send time: a mapping
                // removed/expired since queueing must not receive
                // the datagram.
                let source = {
                    let shared = session.udp.lock().unwrap();
                    shared.mappings.check_reply(
                        id,
                        0,
                        std::time::Instant::now(),
                        session.udp_idle_timeout,
                        &session.udp_limits,
                    )
                };
                match source {
                    Some(source) => {
                        if socket.send_to(&payload, source).await.is_err() {
                            session.anomalous_frames.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    None => {
                        session.anomalous_frames.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            received = socket.recv_from(&mut buf) => {
                match received {
                    Ok((n, source)) => {
                        let payload = buf[..n].to_vec();
                        handle_public_datagram(&session, source, payload);
                    }
                    Err(_) => {
                        // Transient recv error (e.g. ICMP refused
                        // surfaced by the OS): keep serving, but do
                        // not spin.
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
    }
    session.clear_udp_mappings();
}

/// One inbound public datagram on its way to the client. Creates
/// the source mapping on first sight (charging a token stream
/// slot), then applies rate limit, bandwidth bucket and monthly
/// quota exactly like the reply path. Every refusal drops the
/// datagram silently; only a crossed monthly quota also tears the
/// session down, mirroring `Data`.
fn handle_public_datagram(session: &Arc<SessionHandle>, source: SocketAddr, payload: Vec<u8>) {
    if session.is_shutdown() {
        return;
    }
    if payload.len() > MAX_UDP_DATAGRAM {
        session.anomalous_frames.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let len = payload.len() as u64;
    let now = std::time::Instant::now();
    // Count streams before taking the UDP lock: open_stream takes
    // streams -> udp, so this path must never take udp -> streams.
    let stream_len = session.streams.lock().unwrap().len();
    let id = {
        let mut shared = session.udp.lock().unwrap();
        if !shared.registered {
            // Socket exists only after registration; this guards a
            // teardown race. Fail-closed: forward nothing.
            return;
        }
        if !shared.limiter.check_and_charge(source, len, now) {
            session.anomalous_frames.fetch_add(1, Ordering::Relaxed);
            return;
        }
        match shared.mappings.id_for_source(source) {
            Some(id) => id,
            None => {
                // New mapping: session cap (shared with streams),
                // protocol UDP cap, then the token stream quota.
                let session_used = stream_len + shared.mappings.len();
                if shared.mappings.len() as u32 >= MAX_UDP_SESSIONS
                    || session_used as u32 >= session.limits.max_streams
                {
                    session.anomalous_frames.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                if !session.quota.try_acquire_stream() {
                    session.anomalous_frames.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let id = match session.allocator.lock().unwrap().next_id() {
                    Ok(id) => id,
                    Err(_) => {
                        session.quota.release_stream();
                        return;
                    }
                };
                shared.mappings.insert(id, source, now);
                session
                    .stats
                    .metrics
                    .stream_opened(crate::protocol_of(TunnelKind::Udp));
                session.stats.metrics.inc_stream(
                    crate::protocol_of(TunnelKind::Udp),
                    tunnello_obs::StreamResult::Ok,
                );
                id
            }
        }
    };
    if let Some(bucket) = &session.quota.bucket() {
        if !bucket.try_charge_no_debt(len) {
            session.anomalous_frames.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    if session.quota.quota_exhausted() {
        session.queue_error_and_close("quota_exceeded", "monthly byte quota exceeded");
        session.signal_shutdown();
        return;
    }
    let Ok(frame) = Frame::udp_datagram(id, payload) else {
        return;
    };
    // Never block the relay on a slow client: a full outbound queue
    // drops this datagram (UDP semantics).
    if session
        .outbound_tx
        .try_send(Outbound::Frame(frame))
        .is_err()
    {
        session.anomalous_frames.fetch_add(1, Ordering::Relaxed);
        return;
    }
    // Only forwarded bytes refresh expiry and grow the reply budget.
    session
        .udp
        .lock()
        .unwrap()
        .mappings
        .note_inbound(id, len, std::time::Instant::now());
    session.stats.record_bytes_out(TunnelKind::Udp, len);
    if session.quota.charge(Direction::Out, len).exceeded {
        session.queue_error_and_close("quota_exceeded", "monthly byte quota exceeded");
        session.signal_shutdown();
    }
}

fn protocol_error(session: &Arc<SessionHandle>, message: &str) -> Dispatch {
    session.queue_error_and_close("protocol_error", message);
    Dispatch::End
}

/// Idle timeout advertised in `UdpRegisterAck`, in whole seconds,
/// rounded up. The broker accepts sub-second idle timeouts in
/// library config (tests use 300 ms) but the ack field is whole
/// seconds and the client refuses 0 as a protocol error, so a
/// truncating `as_secs()` would make a legal broker config
/// unusable by a real client. Rounding up only makes the client
/// reap its mapping socket slightly after the broker expires the
/// mapping, which the broker `Close` already covers.
fn udp_idle_timeout_secs_ceil(idle: Duration) -> u64 {
    idle.as_millis().div_ceil(1000) as u64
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
        Opcode::Hello | Opcode::HelloAck | Opcode::Open | Opcode::UdpRegisterAck => {
            protocol_error(session, "unexpected opcode from client")
        }
        Opcode::UdpRegister => {
            if frame.parse_json::<UdpRegister>().is_err() {
                return protocol_error(session, "invalid UdpRegister payload");
            }
            if !session.kinds.contains(&TunnelKind::Udp) {
                return protocol_error(session, "udp tunnel not granted for this session");
            }
            let ack = match session.register_udp() {
                Ok(port) => UdpRegisterAck {
                    ok: true,
                    udp_port: Some(port),
                    idle_timeout_secs: udp_idle_timeout_secs_ceil(session.udp_idle_timeout),
                    max_datagram: MAX_UDP_DATAGRAM as u32,
                    max_sessions: MAX_UDP_SESSIONS.min(session.limits.max_streams),
                    error: None,
                },
                Err(reason) => UdpRegisterAck {
                    ok: false,
                    udp_port: None,
                    idle_timeout_secs: udp_idle_timeout_secs_ceil(session.udp_idle_timeout),
                    max_datagram: MAX_UDP_DATAGRAM as u32,
                    max_sessions: MAX_UDP_SESSIONS.min(session.limits.max_streams),
                    error: Some(reason),
                },
            };
            if let Ok(frame) = Frame::json(Opcode::UdpRegisterAck, 0, &ack) {
                session.queue_frame_try(frame);
            }
            Dispatch::Continue
        }
        Opcode::UdpDatagram => {
            match session.forward_client_datagram(frame.stream_id, frame.payload) {
                UdpReplyOutcome::Queued | UdpReplyOutcome::Dropped => Dispatch::Continue,
                UdpReplyOutcome::NotRegistered => {
                    protocol_error(session, "UdpDatagram before UdpRegister")
                }
                UdpReplyOutcome::QuotaExceeded => {
                    session.queue_error_and_close("quota_exceeded", "monthly byte quota exceeded");
                    Dispatch::End
                }
            }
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
                || session.quota.quota_exhausted()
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
            // A Close names either a stream or a UDP mapping; IDs
            // share one allocator so it can never be both.
            if !session.cleanup_stream(frame.stream_id, false)
                && !session.remove_udp_mapping(frame.stream_id)
            {
                session.anomalous_frames.fetch_add(1, Ordering::Relaxed);
            }
            Dispatch::Continue
        }
    }
}

#[cfg(test)]
mod udp_session_tests {
    //! In-process proof of the UDP forwarding logic. The sandbox
    //! that builds this workspace blocks UDP `sendto` outright
    //! (EPERM, same reason the fake-DNS tests cannot pass there),
    //! so these tests drive `handle_public_datagram` /
    //! `forward_client_datagram` directly with synthetic sources
    //! and assert on the frames/queue outcomes. The real-socket
    //! round trip lives in `tests/udp_datagram.rs` for machines
    //! where UDP loopback works.
    use super::*;
    use crate::quota::QuotaRegistry;
    use crate::TokenRecord;

    fn limits() -> Limits {
        Limits {
            max_streams: 128,
            max_tunnels: 3,
            bandwidth_bps: None,
            monthly_bytes: None,
            initial_window: tunnello_proto::INITIAL_WINDOW,
        }
    }

    fn make_session(
        limits: Limits,
        idle: Duration,
    ) -> (Arc<SessionHandle>, mpsc::Receiver<Outbound>) {
        make_session_with_udp_limits(limits, idle, UdpLimits::default())
    }

    fn make_session_with_udp_limits(
        limits: Limits,
        idle: Duration,
        udp_limits: UdpLimits,
    ) -> (Arc<SessionHandle>, mpsc::Receiver<Outbound>) {
        let record = TokenRecord {
            id: "tok-udp-test".to_string(),
            scopes: vec![TunnelKind::Udp],
            limits,
            ..TokenRecord::default()
        };
        let quota = QuotaRegistry::new(None)
            .acquire_session(&record, limits)
            .expect("quota admission");
        let (outbound_tx, outbound_rx) = mpsc::channel(OUTBOUND_QUEUE);
        let (shutdown_tx, _) = watch::channel(false);
        let (force_close_tx, _) = watch::channel(false);
        let stats = Arc::new(StatsInner {
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            metrics: Arc::new(tunnello_obs::Metrics::new(
                tunnello_obs::Component::Broker,
                "test",
            )),
        });
        let session = Arc::new(SessionHandle::new(
            "slugtest".to_string(),
            "sess-test".to_string(),
            1,
            record.id.clone(),
            record.token_hash.clone(),
            vec![TunnelKind::Udp],
            limits,
            None,
            quota,
            "127.0.0.1".parse().unwrap(),
            idle,
            udp_limits,
            outbound_tx,
            shutdown_tx,
            force_close_tx,
            stats,
        ));
        (session, outbound_rx)
    }

    fn source(port: u16) -> SocketAddr {
        format!("127.0.0.1:{port}").parse().unwrap()
    }

    fn next_frame(rx: &mut mpsc::Receiver<Outbound>) -> Option<Frame> {
        match rx.try_recv() {
            Ok(Outbound::Frame(frame)) => Some(frame),
            _ => None,
        }
    }

    #[test]
    fn ack_idle_timeout_rounds_up_to_whole_seconds() {
        // Sub-second library config must not advertise 0 (the
        // client refuses idle_timeout_secs=0 as a protocol error).
        assert_eq!(udp_idle_timeout_secs_ceil(Duration::from_millis(1)), 1);
        assert_eq!(udp_idle_timeout_secs_ceil(Duration::from_millis(300)), 1);
        assert_eq!(udp_idle_timeout_secs_ceil(Duration::from_millis(1000)), 1);
        assert_eq!(udp_idle_timeout_secs_ceil(Duration::from_millis(1500)), 2);
        assert_eq!(udp_idle_timeout_secs_ceil(Duration::from_secs(30)), 30);
        assert_eq!(udp_idle_timeout_secs_ceil(Duration::from_secs(300)), 300);
    }

    #[tokio::test]
    async fn public_datagram_becomes_frame_and_reply_is_queued() {
        let (session, mut rx) = make_session(limits(), Duration::from_secs(30));
        // Before registration nothing is forwarded either way.
        handle_public_datagram(&session, source(50000), b"ping".to_vec());
        assert!(next_frame(&mut rx).is_none());
        assert!(matches!(
            session.forward_client_datagram(1, b"pong".to_vec()),
            UdpReplyOutcome::NotRegistered
        ));

        let port = session.register_udp().expect("bind udp");
        assert!(port > 0);
        assert_eq!(session.register_udp().unwrap(), port, "idempotent");

        handle_public_datagram(&session, source(50000), b"ping".to_vec());
        let frame = next_frame(&mut rx).expect("datagram frame");
        assert_eq!(frame.opcode, Opcode::UdpDatagram);
        assert_eq!(frame.payload, b"ping");
        assert_eq!(frame.stream_id % 2, 1);
        let id = frame.stream_id;
        assert_eq!(session.udp_mapping_count(), 1);
        assert_eq!(session.quota.snapshot().active_streams, 1);
        assert_eq!(session.quota.snapshot().month_bytes_out, 4);

        // Reply resolves back to exactly the mapping's source.
        assert!(matches!(
            session.forward_client_datagram(id, b"pong".to_vec()),
            UdpReplyOutcome::Queued
        ));
        assert_eq!(session.quota.snapshot().month_bytes_in, 4);
        // Unknown mapping id: dropped, never sent anywhere.
        assert!(matches!(
            session.forward_client_datagram(999, b"x".to_vec()),
            UdpReplyOutcome::Dropped
        ));
        session.request_close();
    }

    #[tokio::test]
    async fn mapping_expiry_releases_slot_and_drops_late_reply() {
        let (session, mut rx) = make_session(limits(), Duration::from_millis(120));
        session.register_udp().unwrap();
        handle_public_datagram(&session, source(50001), b"hi".to_vec());
        let id = next_frame(&mut rx).expect("datagram frame").stream_id;
        // Relay sweep expires the mapping and notifies with Close.
        let mut close_id = None;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if let Some(frame) = next_frame(&mut rx) {
                if frame.opcode == Opcode::Close {
                    close_id = Some(frame.stream_id);
                    break;
                }
            }
        }
        assert_eq!(close_id, Some(id));
        assert_eq!(session.udp_mapping_count(), 0);
        assert_eq!(session.quota.snapshot().active_streams, 0);
        assert!(matches!(
            session.forward_client_datagram(id, b"late".to_vec()),
            UdpReplyOutcome::Dropped
        ));
        // Same source returning gets a fresh, never-reused id.
        handle_public_datagram(&session, source(50001), b"again".to_vec());
        let frame = next_frame(&mut rx).expect("new datagram frame");
        assert_ne!(frame.stream_id, id);
        session.request_close();
    }

    #[tokio::test]
    async fn stream_slot_and_monthly_quota_bind_mappings() {
        // One stream slot: the second source is dropped.
        let mut one = limits();
        one.max_streams = 1;
        let (session, mut rx) = make_session(one, Duration::from_secs(30));
        session.register_udp().unwrap();
        handle_public_datagram(&session, source(50002), b"a".to_vec());
        assert!(next_frame(&mut rx).is_some());
        handle_public_datagram(&session, source(50003), b"b".to_vec());
        assert!(next_frame(&mut rx).is_none());
        session.request_close();

        // Monthly meter: 6 out + 6 in crosses a 10-byte cap.
        let mut capped = limits();
        capped.monthly_bytes = Some(10);
        let (session, mut rx) = make_session(capped, Duration::from_secs(30));
        session.register_udp().unwrap();
        handle_public_datagram(&session, source(50004), b"123456".to_vec());
        let id = next_frame(&mut rx).expect("datagram frame").stream_id;
        assert!(matches!(
            session.forward_client_datagram(id, b"123456".to_vec()),
            UdpReplyOutcome::QuotaExceeded
        ));
        assert_eq!(session.quota.snapshot().month_bytes_total, 12);
        session.request_close();
    }

    #[tokio::test]
    async fn bandwidth_bucket_and_reply_budget_drop_datagrams() {
        let mut capped = limits();
        capped.bandwidth_bps = Some(8_000); // burst clamps to 4 KiB
        let (session, mut rx) = make_session(capped, Duration::from_secs(30));
        session.register_udp().unwrap();
        handle_public_datagram(&session, source(50005), vec![7u8; 5_000]);
        assert!(next_frame(&mut rx).is_none(), "over-burst datagram dropped");
        handle_public_datagram(&session, source(50005), b"small".to_vec());
        let frame = next_frame(&mut rx).expect("small datagram passes");
        assert_eq!(frame.payload, b"small");
        session.request_close();

        // Reply budget: 10 in -> at most 4136 out over the mapping.
        let (session, mut rx) = make_session(limits(), Duration::from_secs(30));
        session.register_udp().unwrap();
        handle_public_datagram(&session, source(50006), b"0123456789".to_vec());
        let id = next_frame(&mut rx).expect("datagram frame").stream_id;
        assert!(matches!(
            session.forward_client_datagram(id, vec![9u8; 5_000]),
            UdpReplyOutcome::Dropped
        ));
        assert!(matches!(
            session.forward_client_datagram(id, vec![9u8; 4_000]),
            UdpReplyOutcome::Queued
        ));
        session.request_close();
    }
    #[tokio::test]
    async fn operator_udp_limits_bind_rate_and_reply_budget() {
        // Tightened per-source packet cap: 1/s admits one inbound
        // datagram, drops the second inside the same window.
        let tight = UdpLimits {
            rate_source_packets: 1,
            rate_session_packets: 10,
            ..UdpLimits::default()
        };
        let (session, mut rx) =
            make_session_with_udp_limits(limits(), Duration::from_secs(30), tight);
        session.register_udp().unwrap();
        handle_public_datagram(&session, source(50007), b"one".to_vec());
        assert!(next_frame(&mut rx).is_some());
        handle_public_datagram(&session, source(50007), b"two".to_vec());
        assert!(next_frame(&mut rx).is_none(), "configured rate cap binds");
        session.request_close();

        // Loosened reply budget within the hard ceiling: factor 16,
        // no allowance. 1000 in buys 16000 out (the lab.18 default
        // budget 4x+4096=8096 would drop it); 1 more byte is refused.
        let loose = UdpLimits {
            reply_factor: 16,
            reply_allowance_bytes: 0,
            ..UdpLimits::default()
        };
        let (session, mut rx) =
            make_session_with_udp_limits(limits(), Duration::from_secs(30), loose);
        session.register_udp().unwrap();
        handle_public_datagram(&session, source(50008), vec![1u8; 1000]);
        let id = next_frame(&mut rx).expect("datagram frame").stream_id;
        assert!(matches!(
            session.forward_client_datagram(id, vec![2u8; 16_000]),
            UdpReplyOutcome::Queued
        ));
        assert!(matches!(
            session.forward_client_datagram(id, vec![2u8; 1]),
            UdpReplyOutcome::Dropped
        ));
        session.request_close();
    }
}
