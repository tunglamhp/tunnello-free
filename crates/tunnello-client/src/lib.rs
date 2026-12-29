//! Tunnello client (Wave 1): outbound WSS to a broker, exposing one fixed
//! local HTTP target, one fixed local TCP target and/or one fixed
//! local UDP target (lab.18).
//!
//! # Anti-SSRF invariant
//! The destination of every stream is fixed by this client's local
//! configuration, selected only by tunnel `kind` (`http` -> `http_target`,
//! `tcp` -> `tcp_target`, `udp` -> `udp_target`). The broker's `Open`
//! frame and the UDP registration/datagram frames carry no host/port
//! (see `docs/protocol.md` §6) and this client never takes a destination
//! from the network. Non-loopback targets are rejected unless
//! `allow_private_target` is set; link-local / cloud-metadata addresses are
//! rejected always.
//!
//! # API
//! - [`ClientConfig::new`] + field overrides, then [`run_client`] for the
//!   reconnecting loop, or [`connect_once`] for a single session
//!   (tests/benchmarks).
//! - Session information (slug/hostname/tcp_port from `HelloAck`) is
//!   delivered through an event channel: pass an
//!   `mpsc::UnboundedSender<ClientEvent>` to [`connect_once`] or
//!   [`run_client_with_events`]; [`ClientEvent::Connected`] carries a
//!   [`SessionInfo`]. `connect_once` also returns the [`SessionInfo`] when
//!   the broker closes the session cleanly.
//! - Cancellation uses the small [`CancellationToken`] defined here
//!   (tokio `watch`-based, cloneable; call `cancel()` to stop gracefully).
//!
//! The token is only ever sent in the `Authorization: Bearer` header of the
//! WebSocket upgrade. It is never accepted on argv (see [`parse_args`]),
//! never logged, and `Debug` for [`ClientConfig`] redacts it.
//!
//! Privacy note: the broker terminates TLS, so the broker can see tunnel
//! traffic in clear at the tunnel layer. This is not end-to-end encryption.

#![forbid(unsafe_code)]

mod capped_file;
pub use capped_file::MAX_TOKEN_FILE_BYTES;
pub mod connect;
pub mod doctor;
mod udp;
pub use udp::UdpCaps;

use std::collections::HashMap;
use std::fmt;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{Sink, SinkExt, Stream, StreamExt};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::Connector;
use tunnello_proto::{
    ErrorPayload, Frame, Hello, HelloAck, Limits, Opcode, Open, OpenAck, PingPong, RecvWindow,
    SendWindow, SessionWindow, Token, TunnelKind, TunnelRequest, UdpRegister, WindowUpdate,
    HEADER_LEN, MAX_FRAME_PAYLOAD, PROTOCOL_VERSION, RECOMMENDED_CHUNK,
};

// ---------------------------------------------------------------- errors

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("config: {0}")]
    Config(String),
    #[error("authentication failed: {0}")]
    Auth(String),
    #[error("fatal: {0}")]
    Fatal(String),
    #[error("transient: {0}")]
    Transient(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("shutdown requested")]
    Shutdown,
}

impl ClientError {
    /// Fatal errors must not be retried hot: bad config, bad token
    /// (401/403 / `auth_failed`), bad certificate/CA, unsupported version.
    pub fn is_fatal(&self) -> bool {
        matches!(
            self,
            ClientError::Config(_) | ClientError::Auth(_) | ClientError::Fatal(_)
        )
    }
    /// Process exit code: 0 clean, 3 auth-fatal, 2 config/fatal, 1 other.
    pub fn exit_code(&self) -> i32 {
        match self {
            ClientError::Shutdown => 0,
            ClientError::Auth(_) => 3,
            ClientError::Config(_) | ClientError::Fatal(_) => 2,
            ClientError::Transient(_) | ClientError::Protocol(_) => 1,
        }
    }
}

pub type Result<T> = std::result::Result<T, ClientError>;

// ------------------------------------------------------- cancellation

/// Cloneable cancellation signal (tokio `watch`-based).
#[derive(Clone)]
pub struct CancellationToken {
    tx: Arc<watch::Sender<bool>>,
}

impl CancellationToken {
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx: Arc::new(tx) }
    }
    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }
    pub fn is_cancelled(&self) -> bool {
        *self.tx.borrow()
    }
    pub async fn cancelled(&self) {
        let mut rx = self.tx.subscribe();
        if *rx.borrow() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------- config

#[derive(Clone)]
pub struct ClientConfig {
    /// `wss://host[:port][/path]` (plain `ws://` only for loopback dev).
    pub server_url: String,
    /// Wave 6 HA: standby broker URLs, tried in order when the
    /// current broker is unreachable or drops the session. The same
    /// token is presented to each (a broker pair shares one store,
    /// so slug/quota are identical). Fatal errors (bad token, bad
    /// cert) do NOT rotate: they would fail identically everywhere
    /// and rotating would only multiply auth attempts. Empty (the
    /// default) keeps single-broker behaviour exactly.
    pub fallback_server_urls: Vec<String>,
    pub token: Token,
    pub http_target: Option<SocketAddr>,
    pub tcp_target: Option<SocketAddr>,
    /// Fixed local UDP service (lab.18). When set, the client asks
    /// for a `udp` tunnel in `Hello` and registers after `HelloAck`;
    /// datagrams are forwarded only to this address, one connected
    /// socket per broker mapping.
    pub udp_target: Option<SocketAddr>,
    /// Explicit opt-in required for any non-loopback target.
    pub allow_private_target: bool,
    /// Extra CA bundle (PEM) for self-hosted brokers with a private CA.
    pub ca_pem: Option<PathBuf>,
    /// Skip TLS verification. Loopback servers only; prints a loud warning.
    pub insecure_dev: bool,
    pub client_name: String,
    pub connect_timeout: Duration,
    pub dial_timeout: Duration,
    pub ping_interval: Duration,
    /// Reconnect if the broker sends nothing for this long.
    pub silence_timeout: Duration,
}

impl ClientConfig {
    pub fn new(server_url: impl Into<String>, token: Token) -> Self {
        Self {
            server_url: server_url.into(),
            fallback_server_urls: Vec::new(),
            token,
            http_target: None,
            tcp_target: None,
            udp_target: None,
            allow_private_target: false,
            ca_pem: None,
            insecure_dev: false,
            client_name: format!("tunnello-client/{}", env!("CARGO_PKG_VERSION")),
            connect_timeout: Duration::from_secs(10),
            dial_timeout: Duration::from_secs(5),
            ping_interval: Duration::from_secs(20),
            silence_timeout: Duration::from_secs(60),
        }
    }

    fn target_for(&self, kind: TunnelKind) -> Option<SocketAddr> {
        match kind {
            TunnelKind::Http => self.http_target,
            TunnelKind::Tcp => self.tcp_target,
            // UDP never arrives as an Open stream (lab.18): it is
            // registered once per session and forwarded per mapping
            // in udp.rs. An Open for it is rejected fail-closed.
            TunnelKind::Udp => None,
        }
    }
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("server_url", &self.server_url)
            .field("fallback_server_urls", &self.fallback_server_urls)
            .field("token", &"***")
            .field("http_target", &self.http_target)
            .field("tcp_target", &self.tcp_target)
            .field("udp_target", &self.udp_target)
            .field("allow_private_target", &self.allow_private_target)
            .field("ca_pem", &self.ca_pem)
            .field("insecure_dev", &self.insecure_dev)
            .field("client_name", &self.client_name)
            .finish_non_exhaustive()
    }
}

/// Information about an established session, from `HelloAck`.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    /// Broker endpoint this session is connected to (Wave 6 HA:
    /// tells primary from standby after a failover).
    pub server_url: String,
    pub version: u16,
    pub session_id: String,
    pub slug: String,
    pub hostname: String,
    pub tcp_port: Option<u16>,
    /// Public UDP port bound by the broker, present when a UDP
    /// target is configured and registration succeeded (the
    /// `Connected` event is only emitted after that ack).
    pub udp_port: Option<u16>,
    pub limits: Limits,
}

#[derive(Debug, Clone)]
pub enum ClientEvent {
    Connected(SessionInfo),
    Disconnected { reason: String },
    Reconnecting { attempt: u32, delay: Duration },
}

pub type EventSender = mpsc::UnboundedSender<ClientEvent>;

fn emit(events: &Option<EventSender>, event: ClientEvent) {
    if let Some(tx) = events {
        let _ = tx.send(event);
    }
}

/// Strip ANSI/control characters from broker-supplied strings before they
/// reach a terminal (SEC-25), and cap the length.
pub fn sanitize_terminal(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect()
}

// ------------------------------------------------------------ validation

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedServer {
    pub scheme: String,
    pub host: String,
    pub host_is_loopback: bool,
}

pub fn parse_server_url(url: &str) -> Result<ParsedServer> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| ClientError::Config(format!("server URL must start with wss:// : {url}")))?;
    if scheme != "wss" && scheme != "ws" {
        return Err(ClientError::Config(format!(
            "unsupported server scheme {scheme:?} (use wss://)"
        )));
    }
    if rest.contains('@') {
        return Err(ClientError::Config(
            "server URL must not contain userinfo/credentials".into(),
        ));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(ClientError::Config("server URL has no host".into()));
    }
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        // [ipv6]:port
        stripped
            .split(']')
            .next()
            .ok_or_else(|| ClientError::Config("bad IPv6 host in server URL".into()))?
            .to_string()
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    };
    if host.is_empty() {
        return Err(ClientError::Config("server URL has no host".into()));
    }
    let host_is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    Ok(ParsedServer {
        scheme: scheme.to_string(),
        host,
        host_is_loopback,
    })
}

fn is_link_local_or_metadata(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local() // 169.254.0.0/16, includes 169.254.169.254
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            (seg[0] & 0xffc0) == 0xfe80 // fe80::/10
                || v6 == "fd00:ec2::254".parse::<std::net::Ipv6Addr>().unwrap()
        }
    }
}

/// Validate one fixed local target (SEC-11/SEC-12).
pub fn validate_target(addr: SocketAddr, allow_private_target: bool) -> Result<()> {
    let ip = addr.ip();
    if is_link_local_or_metadata(ip) {
        return Err(ClientError::Config(format!(
            "target {addr} is link-local/cloud-metadata and is always refused"
        )));
    }
    if ip.is_unspecified() {
        return Err(ClientError::Config(format!(
            "target {addr} is the unspecified address; name a concrete local service"
        )));
    }
    if ip.is_loopback() {
        return Ok(());
    }
    // Private, CGNAT, unique-local, documentation and public addresses all
    // need the explicit opt-in: forwarding them exposes that service to the
    // Internet through the broker.
    if !allow_private_target {
        return Err(ClientError::Config(format!(
            "target {addr} is not loopback; refusing to forward it without \
             --allow-private-target (the service would be exposed to the \
             Internet through the broker)"
        )));
    }
    eprintln!(
        "WARNING: forwarding non-loopback target {addr}: this service will be \
         exposed to the Internet through the broker. Make sure it requires \
         its own authentication."
    );
    Ok(())
}

pub fn validate_config(config: &ClientConfig) -> Result<ParsedServer> {
    validate_config_inner(config, true)
}

fn validate_config_inner(config: &ClientConfig, warn: bool) -> Result<ParsedServer> {
    let server = parse_server_url(&config.server_url)?;
    // Every fallback must pass the same URL/TLS rules as the primary;
    // a standby must never be a plaintext downgrade path.
    if config.fallback_server_urls.len() > 8 {
        return Err(ClientError::Config("at most 8 fallback broker URLs".into()));
    }
    for fallback in &config.fallback_server_urls {
        let parsed = parse_server_url(fallback)?;
        if parsed.scheme == "ws" && !parsed.host_is_loopback {
            return Err(ClientError::Config(
                "plain ws:// fallback is only allowed to a loopback broker (dev); use wss://"
                    .into(),
            ));
        }
        if config.insecure_dev && !parsed.host_is_loopback {
            return Err(ClientError::Config(
                "--insecure-dev is only allowed with loopback brokers".into(),
            ));
        }
        if fallback == &config.server_url {
            return Err(ClientError::Config(
                "fallback broker URL duplicates the primary".into(),
            ));
        }
    }
    if config.http_target.is_none() && config.tcp_target.is_none() && config.udp_target.is_none() {
        return Err(ClientError::Config(
            "no tunnel target configured (set http_target, tcp_target and/or udp_target)".into(),
        ));
    }
    if let Some(udp) = config.udp_target {
        if udp.port() == 0 {
            return Err(ClientError::Config(
                "udp_target port must not be 0; name the local UDP service port".into(),
            ));
        }
    }
    for target in [config.http_target, config.tcp_target, config.udp_target]
        .into_iter()
        .flatten()
    {
        // validate_target prints the private-target warning itself; suppress
        // repeats on reconnect by checking first when warn == false.
        if warn {
            validate_target(target, config.allow_private_target)?;
        } else {
            validate_target_quiet(target, config.allow_private_target)?;
        }
    }
    if server.scheme == "ws" && !server.host_is_loopback {
        return Err(ClientError::Config(
            "plain ws:// is only allowed to a loopback broker (dev); use wss://".into(),
        ));
    }
    if config.insecure_dev && !server.host_is_loopback {
        return Err(ClientError::Config(
            "--insecure-dev is only allowed with a loopback broker".into(),
        ));
    }
    if warn && config.insecure_dev {
        eprintln!(
            "WARNING: --insecure-dev: TLS certificate verification is DISABLED \
             for this loopback connection. Never use this against a real broker."
        );
    }
    if warn && server.scheme == "ws" {
        eprintln!("WARNING: plain ws:// to loopback broker (dev only, no TLS).");
    }
    if let Some(ca) = &config.ca_pem {
        if !ca.exists() {
            return Err(ClientError::Config(format!(
                "CA file {} does not exist",
                ca.display()
            )));
        }
    }
    if config.ping_interval < Duration::from_millis(50) {
        return Err(ClientError::Config(
            "ping_interval must be at least 50ms".into(),
        ));
    }
    if config.silence_timeout <= config.ping_interval {
        return Err(ClientError::Config(
            "silence_timeout must be greater than ping_interval".into(),
        ));
    }
    if config.connect_timeout.is_zero() || config.dial_timeout.is_zero() {
        return Err(ClientError::Config("timeouts must be > 0".into()));
    }
    if config.client_name.is_empty()
        || config.client_name.len() > 128
        || config.client_name.chars().any(|c| c.is_control())
    {
        return Err(ClientError::Config("invalid client_name".into()));
    }
    Ok(server)
}

fn validate_target_quiet(addr: SocketAddr, allow_private_target: bool) -> Result<()> {
    // Same rules as validate_target without the stderr warning. Implemented
    // by temporarily treating loopback/blocked identically; for the allowed
    // non-loopback case there is nothing to print.
    let ip = addr.ip();
    if is_link_local_or_metadata(ip) || ip.is_unspecified() {
        return validate_target(addr, allow_private_target);
    }
    if ip.is_loopback() || allow_private_target {
        return Ok(());
    }
    validate_target(addr, allow_private_target)
}

// ---------------------------------------------------------- token sources

/// Where the client binary obtains its token. Never argv (SEC-05).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenSource {
    Env,
    File(PathBuf),
    Stdin,
}

fn parse_token_str(raw: &str) -> Result<Token> {
    tunnello_proto::parse_token(raw.trim()).map_err(|_| {
        ClientError::Config(
            "invalid token format (expected the tnl_… token issued by the broker operator)".into(),
        )
    })
}

pub fn token_from_env_value(value: Option<String>) -> Result<Token> {
    match value {
        Some(v) if !v.trim().is_empty() => parse_token_str(&v),
        _ => Err(ClientError::Config(
            "no token: set TUNNELLO_TOKEN, or use --token-file <file> / --token-stdin".into(),
        )),
    }
}

pub fn token_from_env() -> Result<Token> {
    token_from_env_value(std::env::var("TUNNELLO_TOKEN").ok())
}

pub fn token_from_file(path: &std::path::Path) -> Result<Token> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                eprintln!(
                    "WARNING: token file {} has permissions {mode:o}, wider than 600; \
                     other local users may read your token. Run: chmod 600 {}",
                    path.display(),
                    path.display()
                );
            }
        }
    }
    // Size-capped while reading (lab.17 lane A); the error
    // carries no path or content.
    let raw =
        capped_file::read_capped_string(path, capped_file::MAX_TOKEN_FILE_BYTES).map_err(|e| {
            ClientError::Config(capped_file::capped_error_message(
                "token",
                capped_file::MAX_TOKEN_FILE_BYTES,
                &e,
            ))
        })?;
    parse_token_str(&raw)
}

pub fn token_from_reader<R: Read>(reader: R) -> Result<Token> {
    // Bounded like the token file (lab.17 lane A): never read
    // more than the cap + 1 byte from stdin.
    let bytes = capped_file::read_capped_reader(reader, capped_file::MAX_TOKEN_FILE_BYTES)
        .map_err(|e| {
            ClientError::Config(match e {
                capped_file::CappedReadError::TooLarge => format!(
                    "token từ stdin vượt giới hạn kích thước ({} byte) — từ chối",
                    capped_file::MAX_TOKEN_FILE_BYTES
                ),
                capped_file::CappedReadError::Io(kind) => {
                    format!("không đọc được token từ stdin ({kind:?})")
                }
                capped_file::CappedReadError::InvalidUtf8 => {
                    "token từ stdin không phải UTF-8 hợp lệ".to_string()
                }
            })
        })?;
    let raw = String::from_utf8(bytes)
        .map_err(|_| ClientError::Config("token từ stdin không phải UTF-8 hợp lệ".into()))?;
    parse_token_str(&raw)
}

pub fn load_token(source: &TokenSource) -> Result<Token> {
    match source {
        TokenSource::Env => token_from_env(),
        TokenSource::File(path) => token_from_file(path),
        TokenSource::Stdin => token_from_reader(std::io::stdin()),
    }
}

// ------------------------------------------------------------------- CLI

pub const HELP: &str = "\
tunnello-client — expose a fixed local service through a Tunnello broker

USAGE:
  TUNNELLO_TOKEN=tnl_… tunnello-client --server wss://broker.example:443 \\
      --http-target 127.0.0.1:8080 [--tcp-target 127.0.0.1:22] \
      [--udp-target 127.0.0.1:51820]

OPTIONS:
  --server <wss://host[:port]>   Broker URL (plain ws:// only for loopback dev)
  --fallback-server <url>        Standby broker URL for HA failover
                                 (repeatable, max 8; same token)
  --http-target <ip:port>        Local HTTP service to expose (fixed destination)
  --tcp-target <ip:port>         Local TCP service to expose (fixed destination)
  --udp-target <ip:port>         Local UDP service to expose (fixed destination;
                                 needs a token with the udp scope)
  --allow-private-target         Allow a non-loopback target (exposes that
                                 service to the Internet through the broker;
                                 link-local/metadata targets are always refused)
  --ca-file <file.pem>           Extra CA bundle for a self-hosted broker
  --insecure-dev                 Skip TLS verification (loopback broker only)
  --token-file <file>            Read token from file (keep it chmod 600)
  --token-stdin                  Read token from stdin
  -h, --help                     This help

TOKEN:
  The token is read from TUNNELLO_TOKEN, --token-file, or --token-stdin.
  It is never accepted on the command line: argv is visible in `ps` and
  shell history.

NOTE:
  The broker terminates TLS and can see tunnel traffic at the tunnel layer;
  this is not end-to-end encryption. The exposed local service must require
  its own authentication.
";

#[derive(Debug, Clone)]
pub struct Cli {
    pub server_url: String,
    pub fallback_server_urls: Vec<String>,
    pub http_target: Option<SocketAddr>,
    pub tcp_target: Option<SocketAddr>,
    pub udp_target: Option<SocketAddr>,
    pub allow_private_target: bool,
    pub ca_pem: Option<PathBuf>,
    pub insecure_dev: bool,
    pub token_source: TokenSource,
}

#[derive(Debug, Clone)]
pub enum CliAction {
    Run(Box<Cli>),
    Help,
}

pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliAction> {
    let mut server_url: Option<String> = None;
    let mut fallback_server_urls: Vec<String> = Vec::new();
    let mut http_target: Option<SocketAddr> = None;
    let mut tcp_target: Option<SocketAddr> = None;
    let mut udp_target: Option<SocketAddr> = None;
    let mut allow_private_target = false;
    let mut ca_pem: Option<PathBuf> = None;
    let mut insecure_dev = false;
    let mut token_source = TokenSource::Env;

    let mut iter = args.into_iter();
    // Allowlist discipline (lab.20 lane C): unknown flags already
    // refused; repeats of a non-repeatable flag refuse too instead
    // of last-one-wins silently overriding an earlier restriction
    // (e.g. --token-file then --token-stdin). --fallback-server is
    // the one repeatable flag.
    let mut seen: Vec<String> = Vec::new();
    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        if flag != "--fallback-server" && flag != "--help" && flag != "-h" {
            // Token source is one choice: --token-file and
            // --token-stdin together conflict, not last-one-wins.
            let token_source_conflict = matches!(flag.as_str(), "--token-file" | "--token-stdin")
                && seen
                    .iter()
                    .any(|f| matches!(f.as_str(), "--token-file" | "--token-stdin"));
            if seen.contains(&flag) || token_source_conflict {
                return Err(ClientError::Config(format!(
                    "flag {flag} given more than once (see --help)"
                )));
            }
            seen.push(flag.clone());
        }
        if matches!(
            flag.as_str(),
            "--allow-private-target" | "--insecure-dev" | "--token-stdin"
        ) && inline.is_some()
        {
            return Err(ClientError::Config(format!(
                "flag {flag} takes no value (see --help)"
            )));
        }
        // Token on argv is refused before anything else, including --token=…
        if flag == "--token" {
            return Err(ClientError::Config(
                "refusing --token on the command line (visible in ps/history); \
                 use TUNNELLO_TOKEN, --token-file <file>, or --token-stdin"
                    .into(),
            ));
        }
        let take_value = |iter: &mut I::IntoIter| -> Result<String> {
            match inline.clone() {
                Some(v) => Ok(v),
                None => iter
                    .next()
                    .ok_or_else(|| ClientError::Config(format!("{flag} needs a value"))),
            }
        };
        match flag.as_str() {
            "--help" | "-h" => return Ok(CliAction::Help),
            "--server" => server_url = Some(take_value(&mut iter)?),
            "--fallback-server" => fallback_server_urls.push(take_value(&mut iter)?),
            "--http-target" => {
                http_target = Some(parse_target_arg("--http-target", &take_value(&mut iter)?)?)
            }
            "--tcp-target" => {
                tcp_target = Some(parse_target_arg("--tcp-target", &take_value(&mut iter)?)?)
            }
            "--udp-target" => {
                udp_target = Some(parse_target_arg("--udp-target", &take_value(&mut iter)?)?)
            }
            "--allow-private-target" => allow_private_target = true,
            "--ca-file" => ca_pem = Some(PathBuf::from(take_value(&mut iter)?)),
            "--insecure-dev" => insecure_dev = true,
            "--token-file" => {
                token_source = TokenSource::File(PathBuf::from(take_value(&mut iter)?))
            }
            "--token-stdin" => token_source = TokenSource::Stdin,
            other => {
                return Err(ClientError::Config(format!(
                    "unknown argument {other} (see --help)"
                )))
            }
        }
    }

    let server_url =
        server_url.ok_or_else(|| ClientError::Config("--server wss://host is required".into()))?;
    if http_target.is_none() && tcp_target.is_none() && udp_target.is_none() {
        return Err(ClientError::Config(
            "at least one of --http-target / --tcp-target / --udp-target is required".into(),
        ));
    }
    Ok(CliAction::Run(Box::new(Cli {
        server_url,
        fallback_server_urls,
        http_target,
        tcp_target,
        udp_target,
        allow_private_target,
        ca_pem,
        insecure_dev,
        token_source,
    })))
}

fn parse_target_arg(flag: &str, value: &str) -> Result<SocketAddr> {
    value.parse::<SocketAddr>().map_err(|_| {
        ClientError::Config(format!(
            "{flag} needs an IP:port socket address (e.g. 127.0.0.1:8080), got {value:?}; \
             hostnames are not accepted for the fixed local target"
        ))
    })
}

impl Cli {
    pub fn into_config(self, token: Token) -> ClientConfig {
        let mut config = ClientConfig::new(self.server_url, token);
        config.fallback_server_urls = self.fallback_server_urls;
        config.http_target = self.http_target;
        config.tcp_target = self.tcp_target;
        config.udp_target = self.udp_target;
        config.allow_private_target = self.allow_private_target;
        config.ca_pem = self.ca_pem;
        config.insecure_dev = self.insecure_dev;
        config
    }
}

// --------------------------------------------------------------- backoff

/// Exponential backoff 250ms -> 5s with equal jitter, plus flap damping:
/// the attempt counter only resets after a session that lived at least
/// [`BackoffPolicy::STABLE_SESSION`]; short-lived sessions keep escalating.
#[derive(Debug, Clone)]
pub struct BackoffPolicy {
    attempt: u32,
}

impl BackoffPolicy {
    pub const BASE_MS: u64 = 250;
    pub const MAX_MS: u64 = 5_000;
    pub const STABLE_SESSION: Duration = Duration::from_secs(10);

    pub fn new() -> Self {
        Self { attempt: 0 }
    }

    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    /// Base (pre-jitter) delay for an attempt, capped at 5s.
    pub fn base_delay(attempt: u32) -> Duration {
        let shift = attempt.min(5);
        let ms = (Self::BASE_MS << shift).min(Self::MAX_MS);
        Duration::from_millis(ms)
    }

    /// Delay for `attempt` with `jitter_unit` in [0, 1]: result is in
    /// [base/2, base], so retries never fire faster than half the base.
    pub fn delay_for_attempt(attempt: u32, jitter_unit: f64) -> Duration {
        let base = Self::base_delay(attempt).as_millis() as f64;
        let jitter = jitter_unit.clamp(0.0, 1.0);
        Duration::from_millis((base / 2.0 + jitter * base / 2.0) as u64)
    }

    /// Record a failed/ended session and return how long to wait before
    /// reconnecting. `lived` is how long the session (or attempt) lasted.
    pub fn next_delay(&mut self, lived: Duration) -> Duration {
        if lived >= Self::STABLE_SESSION {
            self.attempt = 0;
        }
        // Jitter from the OS CSPRNG directly (rand's thread_rng /
        // std_rng is not compiled in; see workspace Cargo.toml).
        // 53 random bits -> f64 in [0, 1), same range rand::random
        // produced for delay_for_attempt's clamp.
        let mut buf = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        let jitter = (u64::from_le_bytes(buf) >> 11) as f64 / (1u64 << 53) as f64;
        let delay = Self::delay_for_attempt(self.attempt, jitter);
        self.attempt = self.attempt.saturating_add(1);
        delay
    }
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self::new()
    }
}

// ------------------------------------------------------------------- TLS

#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Only reachable when insecure_dev is set for a loopback broker;
        // validate_config refuses it otherwise and prints a loud warning.
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

fn build_tls_connector(config: &ClientConfig, server: &ParsedServer) -> Result<Option<Connector>> {
    if server.scheme == "ws" {
        return Ok(None);
    }
    #[allow(deprecated)] // ring is the single workspace-chosen provider
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ClientError::Fatal(format!("TLS configuration: {e}")))?;
    let tls_config = if config.insecure_dev {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(ca_path) = &config.ca_pem {
            let pem =
                capped_file::read_capped(ca_path, capped_file::MAX_CA_PEM_BYTES).map_err(|e| {
                    ClientError::Config(capped_file::capped_error_message(
                        "CA",
                        capped_file::MAX_CA_PEM_BYTES,
                        &e,
                    ))
                })?;
            use rustls::pki_types::pem::PemObject as _;
            let mut added = 0usize;
            for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
                let cert = cert.map_err(|_| {
                    ClientError::Config("file CA không phải PEM chứng chỉ hợp lệ".into())
                })?;
                roots.add(cert).map_err(|_| {
                    ClientError::Config("chứng chỉ CA trong file không dùng được".into())
                })?;
                added += 1;
            }
            if added == 0 {
                return Err(ClientError::Config(
                    "file CA không chứa chứng chỉ nào".into(),
                ));
            }
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    Ok(Some(Connector::Rustls(Arc::new(tls_config))))
}

// ------------------------------------------------------------ session mux

pub(crate) enum Outbound {
    Frame(Frame),
    WsPong(Vec<u8>),
    WsClose,
}

enum StreamMsg {
    Data(Vec<u8>),
    WindowUpdate(u32),
    HalfClose,
}

pub(crate) enum StreamEvent {
    /// Bytes written to the origin; main may grant that much credit back.
    Consumed {
        id: u32,
        bytes: u32,
    },
    Ended {
        id: u32,
    },
    /// A UDP mapping relay ended on its own (local error / idle).
    UdpEnded {
        id: u32,
    },
    ProtocolError(String),
}

struct StreamState {
    tx: mpsc::Sender<StreamMsg>,
    recv_window: RecvWindow,
    task: JoinHandle<()>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn frame_json<T: serde::Serialize>(opcode: Opcode, stream_id: u32, value: &T) -> Result<Frame> {
    Frame::json(opcode, stream_id, value)
        .map_err(|e| ClientError::Protocol(format!("cannot encode {opcode:?}: {e}")))
}

/// Relay one stream between the broker (via channels) and the fixed local
/// target. Runs as its own task: a slow origin or slow visitor blocks only
/// this task, never the session reader (SEC-15).
#[allow(clippy::too_many_arguments)]
async fn relay_stream(
    id: u32,
    target: SocketAddr,
    dial_timeout: Duration,
    initial_window: u32,
    mut rx: mpsc::Receiver<StreamMsg>,
    outbound: mpsc::Sender<Outbound>,
    events: mpsc::Sender<StreamEvent>,
) {
    let origin = match tokio::time::timeout(dial_timeout, TcpStream::connect(target)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => {
            let _ = outbound
                .send(Outbound::Frame(
                    frame_json(
                        Opcode::OpenAck,
                        id,
                        &OpenAck {
                            ok: false,
                            error: Some("origin refused".into()),
                        },
                    )
                    .expect("static OpenAck encodes"),
                ))
                .await;
            let _ = events.send(StreamEvent::Ended { id }).await;
            return;
        }
        Err(_) => {
            let _ = outbound
                .send(Outbound::Frame(
                    frame_json(
                        Opcode::OpenAck,
                        id,
                        &OpenAck {
                            ok: false,
                            error: Some("origin timeout".into()),
                        },
                    )
                    .expect("static OpenAck encodes"),
                ))
                .await;
            let _ = events.send(StreamEvent::Ended { id }).await;
            return;
        }
    };
    let _ = origin.set_nodelay(true);
    if outbound
        .send(Outbound::Frame(
            frame_json(
                Opcode::OpenAck,
                id,
                &OpenAck {
                    ok: true,
                    error: None,
                },
            )
            .expect("static OpenAck encodes"),
        ))
        .await
        .is_err()
    {
        let _ = events.send(StreamEvent::Ended { id }).await;
        return;
    }

    let (mut origin_read, mut origin_write) = origin.into_split();
    let mut send_window = SendWindow::new(initial_window);
    let mut broker_eof = false; // broker HalfClose: no more Data from broker
    let mut origin_eof = false; // origin EOF: we sent HalfClose to broker
    let mut buf = vec![0u8; RECOMMENDED_CHUNK];

    'relay: loop {
        if broker_eof && origin_eof {
            break;
        }
        let can_read_origin = !origin_eof && send_window.available() > 0;
        let read_len = (RECOMMENDED_CHUNK as u32).min(send_window.available()) as usize;
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    None => break 'relay, // session ending / stream closed by main
                    Some(StreamMsg::Data(data)) => {
                        if broker_eof {
                            let _ = events.send(StreamEvent::ProtocolError(
                                "Data after HalfClose".into())).await;
                            break 'relay;
                        }
                        let bytes = data.len() as u32;
                        if origin_write.write_all(&data).await.is_err() {
                            let _ = outbound.send(Outbound::Frame(
                                Frame::new(Opcode::Close, id, Vec::new())
                                    .expect("Close frame encodes"))).await;
                            break 'relay;
                        }
                        if events.send(StreamEvent::Consumed { id, bytes }).await.is_err() {
                            break 'relay;
                        }
                    }
                    Some(StreamMsg::WindowUpdate(credit)) => {
                        if let Err(e) = send_window.on_window_update(credit) {
                            let _ = events.send(StreamEvent::ProtocolError(
                                format!("bad WindowUpdate: {e}"))).await;
                            break 'relay;
                        }
                    }
                    Some(StreamMsg::HalfClose) => {
                        broker_eof = true;
                        // EOF for the origin's read side; keep reading its replies.
                        let _ = origin_write.shutdown().await;
                    }
                }
            }
            read = origin_read.read(&mut buf[..read_len.max(1)]), if can_read_origin => {
                match read {
                    Ok(0) => {
                        origin_eof = true;
                        if outbound.send(Outbound::Frame(
                            Frame::new(Opcode::HalfClose, id, Vec::new())
                                .expect("HalfClose frame encodes"))).await.is_err() {
                            break 'relay;
                        }
                    }
                    Ok(n) => {
                        if send_window.try_consume(n as u32).is_err() {
                            // Cannot happen: read_len is capped by credit.
                            let _ = events.send(StreamEvent::ProtocolError(
                                "internal send-window accounting error".into())).await;
                            break 'relay;
                        }
                        let frame = match Frame::data(id, buf[..n].to_vec()) {
                            Ok(f) => f,
                            Err(_) => break 'relay,
                        };
                        if outbound.send(Outbound::Frame(frame)).await.is_err() {
                            break 'relay;
                        }
                    }
                    Err(_) => {
                        let _ = outbound.send(Outbound::Frame(
                            Frame::new(Opcode::Close, id, Vec::new())
                                .expect("Close frame encodes"))).await;
                        break 'relay;
                    }
                }
            }
        }
    }
    let _ = events.send(StreamEvent::Ended { id }).await;
}

fn map_ws_error(err: WsError) -> ClientError {
    match err {
        WsError::Http(response) => {
            let status = response.status();
            if status.as_u16() == 401 || status.as_u16() == 403 {
                ClientError::Auth(format!(
                    "broker rejected the token (HTTP {}); check the token and its scope",
                    status.as_u16()
                ))
            } else {
                ClientError::Transient(format!(
                    "broker refused WebSocket upgrade (HTTP {})",
                    status.as_u16()
                ))
            }
        }
        WsError::Tls(e) => ClientError::Fatal(format!("TLS error (certificate/CA/hostname?): {e}")),
        WsError::Url(e) => ClientError::Config(format!("bad server URL: {e}")),
        other => ClientError::Transient(format!("connection error: {other}")),
    }
}

/// Wait for the broker's `UdpRegisterAck` after `HelloAck`
/// (lab.18). Answers broker/WS pings while waiting; anything else
/// is a protocol error. Refusal and out-of-cap values are decided
/// by [`udp::validate_ack`] (fatal / protocol respectively).
async fn wait_udp_register_ack<S, R>(
    config: &ClientConfig,
    shutdown: &CancellationToken,
    sink: &mut S,
    reader: &mut R,
) -> Result<UdpCaps>
where
    S: Sink<Message, Error = WsError> + Unpin,
    R: Stream<Item = std::result::Result<Message, WsError>> + Unpin,
{
    let deadline = tokio::time::Instant::now() + config.connect_timeout;
    loop {
        let msg = tokio::select! {
            _ = shutdown.cancelled() => return Err(ClientError::Shutdown),
            result = tokio::time::timeout_at(deadline, reader.next()) => {
                match result {
                    Ok(Some(Ok(msg))) => msg,
                    Ok(Some(Err(e))) => return Err(map_ws_error(e)),
                    Ok(None) => return Err(ClientError::Transient(
                        "broker closed during UDP registration".into())),
                    Err(_) => return Err(ClientError::Transient(
                        "timed out waiting for UdpRegisterAck (broker may not support UDP)".into())),
                }
            }
        };
        match msg {
            Message::Binary(bytes) => {
                let frame = Frame::decode_exact(&bytes).map_err(|e| {
                    ClientError::Protocol(format!("bad frame during UDP registration: {e}"))
                })?;
                match frame.opcode {
                    Opcode::UdpRegisterAck => {
                        let ack = frame.parse_json().map_err(|e| {
                            ClientError::Protocol(format!("bad UdpRegisterAck: {e}"))
                        })?;
                        return udp::validate_ack(&ack);
                    }
                    Opcode::Error => {
                        let err: ErrorPayload = frame.parse_json().unwrap_or(ErrorPayload {
                            code: "internal".into(),
                            message: String::new(),
                        });
                        return Err(error_frame_to_client_error(&err));
                    }
                    Opcode::Ping => {
                        let ping: PingPong = frame
                            .parse_json()
                            .map_err(|e| ClientError::Protocol(format!("bad Ping: {e}")))?;
                        let pong = frame_json(Opcode::Pong, 0, &ping)?;
                        sink.send(Message::Binary(
                            pong.encode()
                                .map_err(|e| ClientError::Protocol(e.to_string()))?
                                .into(),
                        ))
                        .await
                        .map_err(map_ws_error)?;
                    }
                    other => {
                        return Err(ClientError::Protocol(format!(
                            "unexpected {other:?} frame during UDP registration"
                        )))
                    }
                }
            }
            Message::Ping(payload) => {
                sink.send(Message::Pong(payload))
                    .await
                    .map_err(map_ws_error)?;
            }
            Message::Close(_) => {
                return Err(ClientError::Transient(
                    "broker closed during UDP registration".into(),
                ))
            }
            Message::Text(_) => {
                return Err(ClientError::Protocol(
                    "text WebSocket message during UDP registration (protocol is binary frames)"
                        .into(),
                ))
            }
            _ => {}
        }
    }
}

/// Run a single session: connect, handshake, relay until the broker closes,
/// an error occurs, the broker goes silent, or `shutdown` is cancelled.
/// Session info is emitted as [`ClientEvent::Connected`] as soon as
/// `HelloAck` arrives (that is how tests/benchmarks learn slug/hostname/
/// tcp_port while the session is live).
pub async fn connect_once(
    config: &ClientConfig,
    shutdown: CancellationToken,
    events: Option<EventSender>,
) -> Result<SessionInfo> {
    connect_once_inner(config, shutdown, events, true).await
}

async fn connect_once_inner(
    config: &ClientConfig,
    shutdown: CancellationToken,
    events: Option<EventSender>,
    warn: bool,
) -> Result<SessionInfo> {
    let server = validate_config_inner(config, warn)?;
    let connector = build_tls_connector(config, &server)?;

    let mut request = config
        .server_url
        .as_str()
        .into_client_request()
        .map_err(|e| ClientError::Config(format!("bad server URL: {e}")))?;
    let mut auth_value = HeaderValue::from_str(&format!("Bearer {}", config.token.as_str()))
        .map_err(|_| ClientError::Config("token contains invalid header characters".into()))?;
    auth_value.set_sensitive(true);
    request.headers_mut().insert("authorization", auth_value);

    let mut ws_config = WebSocketConfig::default();
    ws_config.max_message_size = Some(HEADER_LEN + MAX_FRAME_PAYLOAD);
    ws_config.max_frame_size = Some(HEADER_LEN + MAX_FRAME_PAYLOAD);

    // Dial the TCP socket ourselves so TCP_NODELAY can be set: tunnel
    // traffic is many small frames (WindowUpdate, small Data), and Nagle +
    // delayed ACK otherwise adds ~40 ms to every small request/response
    // through the tunnel (measured in the Wave 1 bench: added p50 41 ms).
    let dial_host = server.host.clone();
    let dial_port = request
        .uri()
        .port_u16()
        .unwrap_or(if server.scheme == "wss" { 443 } else { 80 });
    let connect_fut = async move {
        let tcp = TcpStream::connect((dial_host.as_str(), dial_port))
            .await
            .map_err(|e| {
                ClientError::Transient(format!("connection error: TCP connect failed: {e}"))
            })?;
        let _ = tcp.set_nodelay(true);
        tokio_tungstenite::client_async_tls_with_config(request, tcp, Some(ws_config), connector)
            .await
            .map_err(map_ws_error)
    };
    let (ws, _response) = tokio::select! {
        _ = shutdown.cancelled() => return Err(ClientError::Shutdown),
        result = tokio::time::timeout(config.connect_timeout, connect_fut) => {
            match result {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(ClientError::Transient(
                    "timed out connecting to broker (TCP/TLS/WebSocket upgrade)".into())),
            }
        }
    };
    let (mut sink, mut reader) = ws.split();

    // Handshake: Hello -> HelloAck (or Error).
    let mut tunnels = Vec::new();
    let mut capabilities = vec!["half-close".to_string()];
    if config.http_target.is_some() {
        tunnels.push(TunnelRequest {
            kind: TunnelKind::Http,
            name: None,
        });
        capabilities.push("http".to_string());
    }
    if config.tcp_target.is_some() {
        tunnels.push(TunnelRequest {
            kind: TunnelKind::Tcp,
            name: None,
        });
        capabilities.push("tcp".to_string());
    }
    if config.udp_target.is_some() {
        tunnels.push(TunnelRequest {
            kind: TunnelKind::Udp,
            name: None,
        });
        capabilities.push("udp".to_string());
    }
    let hello = Hello {
        versions: vec![PROTOCOL_VERSION],
        capabilities,
        client_name: config.client_name.clone(),
        tunnels,
    };
    let hello_frame = frame_json(Opcode::Hello, 0, &hello)?;
    sink.send(Message::Binary(
        hello_frame
            .encode()
            .map_err(|e| ClientError::Protocol(format!("cannot encode Hello: {e}")))?
            .into(),
    ))
    .await
    .map_err(map_ws_error)?;

    let info = {
        let deadline = tokio::time::Instant::now() + config.connect_timeout;
        loop {
            let msg = tokio::select! {
                _ = shutdown.cancelled() => return Err(ClientError::Shutdown),
                result = tokio::time::timeout_at(deadline, reader.next()) => {
                    match result {
                        Ok(Some(Ok(msg))) => msg,
                        Ok(Some(Err(e))) => return Err(map_ws_error(e)),
                        Ok(None) => return Err(ClientError::Transient(
                            "broker closed during handshake".into())),
                        Err(_) => return Err(ClientError::Transient(
                            "timed out waiting for HelloAck".into())),
                    }
                }
            };
            match msg {
                Message::Binary(bytes) => {
                    let frame = Frame::decode_exact(&bytes).map_err(|e| {
                        ClientError::Protocol(format!("bad frame during handshake: {e}"))
                    })?;
                    match frame.opcode {
                        Opcode::HelloAck => {
                            let ack: HelloAck = frame
                                .parse_json()
                                .map_err(|e| ClientError::Protocol(format!("bad HelloAck: {e}")))?;
                            if ack.version != PROTOCOL_VERSION {
                                return Err(ClientError::Fatal(format!(
                                    "broker negotiated unsupported protocol version {}",
                                    ack.version
                                )));
                            }
                            ack.limits.validate().map_err(|e| {
                                ClientError::Protocol(format!("broker sent invalid limits: {e}"))
                            })?;
                            break SessionInfo {
                                server_url: config.server_url.clone(),
                                version: ack.version,
                                session_id: ack.session_id,
                                slug: ack.slug,
                                hostname: ack.hostname,
                                tcp_port: ack.tcp_port,
                                udp_port: None,
                                limits: ack.limits,
                            };
                        }
                        Opcode::Error => {
                            let err: ErrorPayload = frame.parse_json().unwrap_or(ErrorPayload {
                                code: "internal".into(),
                                message: String::new(),
                            });
                            return Err(error_frame_to_client_error(&err));
                        }
                        Opcode::Ping => {
                            let ping: PingPong = frame
                                .parse_json()
                                .map_err(|e| ClientError::Protocol(format!("bad Ping: {e}")))?;
                            let pong = frame_json(Opcode::Pong, 0, &ping)?;
                            sink.send(Message::Binary(
                                pong.encode()
                                    .map_err(|e| ClientError::Protocol(e.to_string()))?
                                    .into(),
                            ))
                            .await
                            .map_err(map_ws_error)?;
                        }
                        other => {
                            return Err(ClientError::Protocol(format!(
                                "unexpected {other:?} frame during handshake"
                            )))
                        }
                    }
                }
                Message::Ping(payload) => {
                    sink.send(Message::Pong(payload))
                        .await
                        .map_err(map_ws_error)?;
                }
                Message::Close(_) => {
                    return Err(ClientError::Transient(
                        "broker closed during handshake".into(),
                    ))
                }
                Message::Text(_) => {
                    return Err(ClientError::Protocol(
                        "text WebSocket message during handshake (protocol is binary frames)"
                            .into(),
                    ))
                }
                _ => {}
            }
        }
    };

    // UDP registration (lab.18): only after HelloAck, only when a
    // fixed local target is configured. The register frame carries
    // no destination; the broker binds its public UDP port only
    // now. Connected is emitted after the ack so SessionInfo can
    // carry udp_port like tcp_port; a refusal is fatal (scope /
    // max_tunnels), never a silently half-configured session.
    let mut info = info;
    let udp_caps = if config.udp_target.is_some() {
        let register = frame_json(Opcode::UdpRegister, 0, &UdpRegister {})?;
        sink.send(Message::Binary(
            register
                .encode()
                .map_err(|e| ClientError::Protocol(format!("cannot encode UdpRegister: {e}")))?
                .into(),
        ))
        .await
        .map_err(map_ws_error)?;
        let caps = wait_udp_register_ack(config, &shutdown, &mut sink, &mut reader).await?;
        info.udp_port = Some(caps.udp_port);
        Some(caps)
    } else {
        None
    };

    eprintln!(
        "tunnello-client: connected slug={} hostname={}{}{}",
        sanitize_terminal(&info.slug),
        sanitize_terminal(&info.hostname),
        info.tcp_port
            .map(|p| format!(" tcp_port={p}"))
            .unwrap_or_default(),
        info.udp_port
            .map(|p| format!(" udp_port={p}"))
            .unwrap_or_default()
    );
    emit(&events, ClientEvent::Connected(info.clone()));

    // Writer task: the only owner of the sink. Bounded queue; stream tasks
    // awaiting capacity block only themselves.
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Outbound>(1024);
    let writer = tokio::spawn(async move {
        while let Some(item) = outbound_rx.recv().await {
            let msg = match item {
                Outbound::Frame(frame) => match frame.encode() {
                    Ok(bytes) => Message::Binary(bytes.into()),
                    Err(_) => continue,
                },
                Outbound::WsPong(payload) => Message::Pong(payload.into()),
                Outbound::WsClose => {
                    let _ = sink.send(Message::Close(None)).await;
                    return;
                }
            };
            if sink.send(msg).await.is_err() {
                return;
            }
        }
    });

    let (stream_event_tx, mut stream_event_rx) = mpsc::channel::<StreamEvent>(1024);
    let mut streams: HashMap<u32, StreamState> = HashMap::new();
    let mut udp_registry = udp::UdpRegistry::new(udp_caps);
    let mut session_window = SessionWindow::new();
    let initial_window = info.limits.initial_window;
    let max_streams = info.limits.max_streams;
    let mut last_activity = Instant::now();
    let mut ping_nonce: u64 = 0;
    let mut ping_timer = tokio::time::interval(config.ping_interval);
    ping_timer.tick().await; // consume immediate first tick
    let mut anomalies: u32 = 0;

    let result: Result<SessionInfo> = 'session: loop {
        let silence_deadline = tokio::time::Instant::now()
            + config
                .silence_timeout
                .saturating_sub(last_activity.elapsed());
        tokio::select! {
            _ = shutdown.cancelled() => {
                let _ = outbound_tx.try_send(Outbound::WsClose);
                tokio::time::sleep(Duration::from_millis(100)).await;
                break 'session Err(ClientError::Shutdown);
            }
            _ = ping_timer.tick() => {
                ping_nonce = ping_nonce.wrapping_add(1);
                let ping = PingPong { nonce: ping_nonce, ts_ms: now_ms() };
                match frame_json(Opcode::Ping, 0, &ping) {
                    Ok(frame) => {
                        if outbound_tx.try_send(Outbound::Frame(frame)).is_err() {
                            break 'session Err(ClientError::Transient(
                                "outbound queue full / writer gone".into()));
                        }
                    }
                    Err(e) => break 'session Err(e),
                }
            }
            _ = tokio::time::sleep_until(silence_deadline) => {
                break 'session Err(ClientError::Transient(format!(
                    "broker silent for {:?}; reconnecting", config.silence_timeout)));
            }
            Some(event) = stream_event_rx.recv() => {
                match event {
                    StreamEvent::Consumed { id, bytes } => {
                        if let Some(state) = streams.get_mut(&id) {
                            // Release consumed credit, then re-grant it as a
                            // WindowUpdate (net session-window unchanged).
                            session_window.release(bytes);
                            if session_window.try_grant(bytes).is_ok()
                                && state.recv_window.grant(bytes).is_ok() {
                                if let Ok(frame) = frame_json(
                                    Opcode::WindowUpdate, id, &WindowUpdate { credit: bytes }) {
                                    if outbound_tx.try_send(Outbound::Frame(frame)).is_err() {
                                        break 'session Err(ClientError::Transient(
                                            "outbound queue full / writer gone".into()));
                                    }
                                }
                            } else {
                                // Session window full: do not grant more now.
                                // The stream stalls until other streams close;
                                // it does not block the session.
                                session_window.release(bytes);
                            }
                        }
                    }
                    StreamEvent::Ended { id } => {
                        if let Some(state) = streams.remove(&id) {
                            session_window.release(state.recv_window.available());
                        }
                    }
                    StreamEvent::UdpEnded { id } => {
                        udp_registry.on_ended(id);
                    }
                    StreamEvent::ProtocolError(message) => {
                        break 'session Err(ClientError::Protocol(message));
                    }
                }
            }
            msg = reader.next() => {
                let msg = match msg {
                    Some(Ok(msg)) => msg,
                    Some(Err(e)) => break 'session Err(map_ws_error(e)),
                    None => break 'session Ok(info.clone()),
                };
                last_activity = Instant::now();
                match msg {
                    Message::Binary(bytes) => {
                        let frame = match Frame::decode_exact(&bytes) {
                            Ok(f) => f,
                            Err(e) => {
                                send_protocol_error(&outbound_tx, &e.to_string());
                                break 'session Err(ClientError::Protocol(
                                    format!("bad frame from broker: {e}")));
                            }
                        };
                        match dispatch_frame(
                            frame, config, &mut streams, &mut udp_registry,
                            &mut session_window,
                            initial_window, max_streams,
                            &outbound_tx, &stream_event_tx, &mut anomalies,
                        ) {
                            Ok(()) => {}
                            Err(e) => break 'session Err(e),
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = outbound_tx.try_send(Outbound::WsPong(payload.to_vec()));
                    }
                    Message::Pong(_) => {}
                    Message::Close(_) => break 'session Ok(info.clone()),
                    Message::Text(_) => {
                        break 'session Err(ClientError::Protocol(
                            "text WebSocket message from broker (protocol is binary frames)".into()));
                    }
                    _ => {}
                }
            }
        }
    };

    for (_, state) in streams.drain() {
        state.task.abort();
    }
    udp_registry.shutdown();
    writer.abort();
    match &result {
        Ok(_) => emit(
            &events,
            ClientEvent::Disconnected {
                reason: "broker closed the session".into(),
            },
        ),
        Err(e) => emit(
            &events,
            ClientEvent::Disconnected {
                reason: e.to_string(),
            },
        ),
    }
    result
}

fn send_protocol_error(outbound: &mpsc::Sender<Outbound>, message: &str) {
    if let Ok(frame) = frame_json(
        Opcode::Error,
        0,
        &ErrorPayload {
            code: "protocol_error".into(),
            message: sanitize_terminal(message),
        },
    ) {
        let _ = outbound.try_send(Outbound::Frame(frame));
    }
}

fn error_frame_to_client_error(err: &ErrorPayload) -> ClientError {
    let message = sanitize_terminal(&err.message);
    match err.code.as_str() {
        "auth_failed" => ClientError::Auth(format!("broker rejected the token: {message}")),
        "version_unsupported" => {
            ClientError::Fatal(format!("broker does not support protocol v2: {message}"))
        }
        other => ClientError::Transient(format!(
            "broker error {}: {message}",
            sanitize_terminal(other)
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_frame(
    frame: Frame,
    config: &ClientConfig,
    streams: &mut HashMap<u32, StreamState>,
    udp_registry: &mut udp::UdpRegistry,
    session_window: &mut SessionWindow,
    initial_window: u32,
    max_streams: u32,
    outbound: &mpsc::Sender<Outbound>,
    stream_events: &mpsc::Sender<StreamEvent>,
    anomalies: &mut u32,
) -> Result<()> {
    let id = frame.stream_id;
    match frame.opcode {
        Opcode::Open => {
            let open: Open = frame
                .parse_json()
                .map_err(|e| ClientError::Protocol(format!("bad Open: {e}")))?;
            let reject = |reason: &str| -> Result<()> {
                let ack = frame_json(
                    Opcode::OpenAck,
                    id,
                    &OpenAck {
                        ok: false,
                        error: Some(reason.into()),
                    },
                )?;
                outbound
                    .try_send(Outbound::Frame(ack))
                    .map_err(|_| ClientError::Transient("outbound queue full".into()))
            };
            if id.is_multiple_of(2) {
                return reject("invalid stream id");
            }
            if streams.contains_key(&id) {
                return reject("duplicate stream id");
            }
            // SSRF invariant: destination comes only from local config.
            let target = match config.target_for(open.kind) {
                Some(t) => t,
                None => return reject("tunnel kind not configured"),
            };
            if streams.len() as u32 >= max_streams {
                return reject("too many streams");
            }
            if session_window.try_grant(initial_window).is_err() {
                return reject("session window exhausted");
            }
            let (tx, rx) = mpsc::channel::<StreamMsg>(16);
            let task = tokio::spawn(relay_stream(
                id,
                target,
                config.dial_timeout,
                initial_window,
                rx,
                outbound.clone(),
                stream_events.clone(),
            ));
            streams.insert(
                id,
                StreamState {
                    tx,
                    recv_window: RecvWindow::new(initial_window),
                    task,
                },
            );
            Ok(())
        }
        Opcode::Data => {
            let Some(state) = streams.get_mut(&id) else {
                return note_anomaly(anomalies);
            };
            state
                .recv_window
                .on_data(frame.payload.len() as u32)
                .map_err(|e| {
                    ClientError::Protocol(format!("broker exceeded stream credit: {e}"))
                })?;
            match state.tx.try_send(StreamMsg::Data(frame.payload)) {
                Ok(()) => Ok(()),
                Err(_) => {
                    // Slow stream: close only this stream, keep the session.
                    close_stream(streams, session_window, outbound, id);
                    Ok(())
                }
            }
        }
        Opcode::WindowUpdate => {
            let update: WindowUpdate = frame
                .parse_json()
                .map_err(|e| ClientError::Protocol(format!("bad WindowUpdate: {e}")))?;
            let Some(state) = streams.get(&id) else {
                return note_anomaly(anomalies);
            };
            if state
                .tx
                .try_send(StreamMsg::WindowUpdate(update.credit))
                .is_err()
            {
                close_stream(streams, session_window, outbound, id);
            }
            Ok(())
        }
        Opcode::HalfClose => {
            let Some(state) = streams.get(&id) else {
                return note_anomaly(anomalies);
            };
            if state.tx.try_send(StreamMsg::HalfClose).is_err() {
                close_stream(streams, session_window, outbound, id);
            }
            Ok(())
        }
        Opcode::Close => {
            if udp_registry.on_close(id) {
                // Mapping expired/closed broker-side: socket dropped,
                // nothing sent back for that ID.
            } else if let Some(state) = streams.remove(&id) {
                session_window.release(state.recv_window.available());
                state.task.abort();
            } else {
                return note_anomaly(anomalies);
            }
            Ok(())
        }
        Opcode::Ping => {
            let ping: PingPong = frame
                .parse_json()
                .map_err(|e| ClientError::Protocol(format!("bad Ping: {e}")))?;
            let pong = frame_json(Opcode::Pong, 0, &ping)?;
            outbound
                .try_send(Outbound::Frame(pong))
                .map_err(|_| ClientError::Transient("outbound queue full".into()))
        }
        Opcode::Pong => Ok(()),
        Opcode::Error => {
            let err: ErrorPayload = frame.parse_json().unwrap_or(ErrorPayload {
                code: "internal".into(),
                message: String::new(),
            });
            Err(error_frame_to_client_error(&err))
        }
        Opcode::UdpDatagram => {
            // Destination is only ever config.udp_target (fixed
            // local configuration); the frame selects a mapping ID.
            // Not registered / bad ID = anomaly, table full or
            // over-cap = drop, per udp::DatagramPlan.
            match udp_registry.plan(id, frame.payload.len()) {
                udp::DatagramPlan::Anomaly => note_anomaly(anomalies),
                udp::DatagramPlan::Drop => Ok(()),
                udp::DatagramPlan::Forward => {
                    udp_registry.forward(id, frame.payload);
                    Ok(())
                }
                udp::DatagramPlan::Create => {
                    let (Some(target), Some(caps)) = (config.udp_target, udp_registry.caps())
                    else {
                        return note_anomaly(anomalies);
                    };
                    let (tx, rx) = mpsc::channel::<Vec<u8>>(udp::MAPPING_QUEUE);
                    let task = tokio::spawn(udp::relay_udp(
                        id,
                        target,
                        caps,
                        rx,
                        outbound.clone(),
                        stream_events.clone(),
                    ));
                    udp_registry.insert(id, tx, task);
                    udp_registry.forward(id, frame.payload);
                    Ok(())
                }
            }
        }
        // Registration is settled during the handshake; a second
        // ack is unsolicited and dropped as an anomaly.
        Opcode::UdpRegisterAck => note_anomaly(anomalies),
        Opcode::Hello | Opcode::HelloAck | Opcode::OpenAck | Opcode::UdpRegister => Err(
            ClientError::Protocol(format!("unexpected {:?} frame from broker", frame.opcode)),
        ),
    }
}

fn close_stream(
    streams: &mut HashMap<u32, StreamState>,
    session_window: &mut SessionWindow,
    outbound: &mpsc::Sender<Outbound>,
    id: u32,
) {
    if let Some(state) = streams.remove(&id) {
        session_window.release(state.recv_window.available());
        state.task.abort();
        if let Ok(frame) = Frame::new(Opcode::Close, id, Vec::new()) {
            let _ = outbound.try_send(Outbound::Frame(frame));
        }
    }
}

fn note_anomaly(anomalies: &mut u32) -> Result<()> {
    *anomalies = anomalies.saturating_add(1);
    if *anomalies > 1000 {
        return Err(ClientError::Protocol(
            "too many frames for unknown streams".into(),
        ));
    }
    Ok(())
}

// -------------------------------------------------------------- reconnect

/// Endpoint rotation for HA failover (Wave 6). Pure state machine so
/// the policy is unit-testable without sockets:
///
/// - endpoints are tried in order starting from the last one that
///   produced a session (stickiness: no failback flap to a primary
///   that just died and came back);
/// - a transient failure moves to the next untried endpoint in the
///   same cycle with only a short pause — that is the failover path;
/// - backoff applies once per full cycle (every endpoint failed),
///   exactly as single-broker reconnect behaved before.
#[derive(Debug, Clone)]
pub struct EndpointRotation {
    endpoints: Vec<String>,
    /// Index of the endpoint to try next.
    next: usize,
    /// Endpoints already tried since the last session/cycle reset.
    tried_in_cycle: usize,
}

impl EndpointRotation {
    /// Short pause before trying the next endpoint in a cycle:
    /// long enough to avoid a hot spin against a refusing peer,
    /// short enough that failover is dominated by lease staleness
    /// on the broker side, not by client sleep.
    pub const FAILOVER_PAUSE: Duration = Duration::from_millis(100);

    pub fn new(primary: &str, fallbacks: &[String]) -> Self {
        let mut endpoints = vec![primary.to_string()];
        endpoints.extend(fallbacks.iter().cloned());
        Self {
            endpoints,
            next: 0,
            tried_in_cycle: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    /// Endpoint for the next attempt.
    pub fn current(&self) -> &str {
        &self.endpoints[self.next]
    }

    /// Record that the current endpoint produced a session: it
    /// becomes the sticky starting point and the cycle resets.
    pub fn on_session(&mut self) {
        self.tried_in_cycle = 0;
    }

    /// Record a transient failure / clean close of the current
    /// endpoint. Returns `true` when another untried endpoint
    /// remains in this cycle (fail over now, short pause), `false`
    /// when the cycle is exhausted (caller applies backoff, then
    /// the cycle restarts from the sticky endpoint).
    pub fn on_failure(&mut self) -> bool {
        self.tried_in_cycle += 1;
        if self.tried_in_cycle < self.endpoints.len() {
            self.next = (self.next + 1) % self.endpoints.len();
            true
        } else {
            // Cycle exhausted: next cycle starts at the endpoint
            // after the last tried one only if we never had a
            // session there... simpler and flap-free: restart from
            // the current (last tried) endpoint is wrong after a
            // full outage, so rotate back to the cycle start.
            self.next = (self.next + 1) % self.endpoints.len();
            self.tried_in_cycle = 0;
            false
        }
    }
}

/// Reconnecting client loop. Returns `Ok(())` on graceful shutdown, and a
/// fatal [`ClientError`] (auth/config/cert) without hot-retrying. Transient
/// failures retry with [`BackoffPolicy`] (250ms -> 5s, jitter, flap
/// damping), so a broker restart is normally picked up within ~10s.
///
/// Wave 6 HA: with `fallback_server_urls` set, a transient failure
/// first fails over to the next broker endpoint (100ms pause); the
/// exponential backoff applies only after every endpoint in the
/// cycle has failed. Fatal errors never rotate.
pub async fn run_client(config: ClientConfig, shutdown: CancellationToken) -> Result<()> {
    run_client_with_events(config, shutdown, None).await
}

pub async fn run_client_with_events(
    config: ClientConfig,
    shutdown: CancellationToken,
    events: Option<EventSender>,
) -> Result<()> {
    validate_config(&config)?;
    let mut backoff = BackoffPolicy::new();
    let mut rotation = EndpointRotation::new(&config.server_url, &config.fallback_server_urls);
    loop {
        if shutdown.is_cancelled() {
            return Ok(());
        }
        let mut attempt_config = config.clone();
        attempt_config.server_url = rotation.current().to_string();
        // The rotation owns the endpoint list; a single attempt must
        // not carry fallbacks (the standby would duplicate itself
        // as "primary" and fail validation as a fatal config error).
        attempt_config.fallback_server_urls.clear();
        let started = Instant::now();
        let outcome =
            connect_once_inner(&attempt_config, shutdown.clone(), events.clone(), false).await;
        match outcome {
            Ok(_) => {
                // Broker closed cleanly: still reconnect (broker
                // restart). A clean close after a real session is
                // not a failover trigger by itself — stick to this
                // endpoint first, backoff as before. But if the
                // session was very short (broker dying), rotate.
                if started.elapsed() < BackoffPolicy::STABLE_SESSION
                    && rotation.len() > 1
                    && rotation.on_failure()
                {
                    emit(
                        &events,
                        ClientEvent::Reconnecting {
                            attempt: backoff.attempt(),
                            delay: EndpointRotation::FAILOVER_PAUSE,
                        },
                    );
                    if sleep_or_shutdown(EndpointRotation::FAILOVER_PAUSE, &shutdown).await {
                        return Ok(());
                    }
                    continue;
                }
                rotation.on_session();
                let delay = backoff.next_delay(started.elapsed());
                emit(
                    &events,
                    ClientEvent::Reconnecting {
                        attempt: backoff.attempt(),
                        delay,
                    },
                );
                if sleep_or_shutdown(delay, &shutdown).await {
                    return Ok(());
                }
            }
            Err(ClientError::Shutdown) => return Ok(()),
            Err(e) if e.is_fatal() => return Err(e),
            Err(e) => {
                // A session that lived long enough proves this
                // endpoint was good: reset the cycle so its death
                // fails over immediately instead of counting stale
                // attempts from before the session.
                if started.elapsed() >= BackoffPolicy::STABLE_SESSION {
                    rotation.on_session();
                }
                if rotation.len() > 1 && rotation.on_failure() {
                    eprintln!("tunnello-client: {e}; failing over to next broker endpoint");
                    emit(
                        &events,
                        ClientEvent::Reconnecting {
                            attempt: backoff.attempt(),
                            delay: EndpointRotation::FAILOVER_PAUSE,
                        },
                    );
                    if sleep_or_shutdown(EndpointRotation::FAILOVER_PAUSE, &shutdown).await {
                        return Ok(());
                    }
                    continue;
                }
                // HA mode caps the cycle backoff at 1s: failover is
                // gated by lease staleness on the broker side, and a
                // 5s client sleep would add pure overshoot after the
                // standby becomes claimable. One attempt/second per
                // client against the operator's own brokers is cheap.
                let delay = if rotation.len() > 1 {
                    backoff
                        .next_delay(started.elapsed())
                        .min(Duration::from_secs(1))
                } else {
                    backoff.next_delay(started.elapsed())
                };
                eprintln!(
                    "tunnello-client: {e}; reconnecting in {:?} (attempt {})",
                    delay,
                    backoff.attempt()
                );
                emit(
                    &events,
                    ClientEvent::Reconnecting {
                        attempt: backoff.attempt(),
                        delay,
                    },
                );
                if sleep_or_shutdown(delay, &shutdown).await {
                    return Ok(());
                }
            }
        }
    }
}

/// Returns true if shutdown was requested during the sleep.
async fn sleep_or_shutdown(delay: Duration, shutdown: &CancellationToken) -> bool {
    tokio::select! {
        _ = shutdown.cancelled() => true,
        _ = tokio::time::sleep(delay) => false,
    }
}

// Keep Ipv4Addr referenced for documentation of the metadata address check.
#[allow(dead_code)]
const METADATA_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn test_config() -> ClientConfig {
        let mut config =
            ClientConfig::new("wss://broker.example:443", tunnello_proto::generate_token());
        config.http_target = Some(addr("127.0.0.1:8080"));
        config
    }

    #[test]
    fn loopback_targets_ok() {
        assert!(validate_target(addr("127.0.0.1:8080"), false).is_ok());
        assert!(validate_target(addr("127.0.0.53:53"), false).is_ok());
        assert!(validate_target(addr("[::1]:8080"), false).is_ok());
    }

    #[test]
    fn private_target_rejected_without_flag_allowed_with() {
        assert!(validate_target(addr("192.168.1.10:8080"), false).is_err());
        assert!(validate_target(addr("10.0.0.5:22"), false).is_err());
        assert!(validate_target(addr("8.8.8.8:53"), false).is_err());
        assert!(validate_target(addr("192.168.1.10:8080"), true).is_ok());
    }

    #[test]
    fn metadata_and_link_local_always_blocked() {
        for target in [
            "169.254.169.254:80",
            "169.254.1.1:80",
            "[fe80::1]:80",
            "[fd00:ec2::254]:80",
        ] {
            assert!(
                validate_target(addr(target), true).is_err(),
                "{target} must be blocked even with allow_private_target"
            );
            assert!(validate_target(addr(target), false).is_err());
        }
        assert!(validate_target(addr("0.0.0.0:8080"), true).is_err());
    }

    #[test]
    fn token_on_argv_rejected() {
        for args in [
            vec![
                "--server",
                "wss://h",
                "--http-target",
                "127.0.0.1:80",
                "--token",
                "tnl_x",
            ],
            vec![
                "--server",
                "wss://h",
                "--http-target",
                "127.0.0.1:80",
                "--token=tnl_x",
            ],
        ] {
            let err = parse_args(args.into_iter().map(String::from)).unwrap_err();
            assert!(err.to_string().contains("command line"), "{err}");
        }
        assert!(!HELP.contains("--token <"), "help must not offer --token");
    }

    #[test]
    fn duplicate_flags_refused_fallback_repeats() {
        // Lab.20 lane C: repeats refuse instead of last-one-wins.
        for args in [
            vec![
                "--server",
                "wss://a",
                "--server",
                "wss://b",
                "--http-target",
                "127.0.0.1:80",
            ],
            vec![
                "--server",
                "wss://a",
                "--http-target",
                "127.0.0.1:80",
                "--token-file",
                "a.txt",
                "--token-stdin",
            ],
            vec![
                "--server",
                "wss://a",
                "--http-target",
                "127.0.0.1:80",
                "--allow-private-target",
                "--allow-private-target",
            ],
            vec![
                "--server",
                "wss://a",
                "--http-target",
                "127.0.0.1:80",
                "--insecure-dev=true",
            ],
        ] {
            assert!(
                parse_args(args.into_iter().map(String::from)).is_err(),
                "duplicate/conflicting flags must refuse"
            );
        }
        // --fallback-server is the one repeatable flag.
        let ok = parse_args(
            [
                "--server",
                "wss://a",
                "--fallback-server",
                "wss://b",
                "--fallback-server",
                "wss://c",
                "--http-target",
                "127.0.0.1:80",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert!(matches!(ok, CliAction::Run(_)));
    }

    #[test]
    fn token_env_and_file_and_reader() {
        let token = tunnello_proto::generate_token();
        let from_env = token_from_env_value(Some(format!("  {} \n", token.as_str()))).unwrap();
        assert_eq!(from_env.as_str(), token.as_str());
        assert!(token_from_env_value(None).is_err());
        assert!(token_from_env_value(Some("not-a-token".into())).is_err());

        let dir = std::env::temp_dir().join(format!("tunnello-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("token.txt");
        std::fs::write(&path, format!("{}\n", token.as_str())).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let from_file = token_from_file(&path).unwrap();
        assert_eq!(from_file.as_str(), token.as_str());
        let _ = std::fs::remove_dir_all(&dir);

        let from_reader = token_from_reader(token.as_str().as_bytes()).unwrap();
        assert_eq!(from_reader.as_str(), token.as_str());
    }

    #[test]
    fn endpoint_rotation_fails_over_then_backs_off_per_cycle() {
        let mut r = EndpointRotation::new(
            "wss://a.example",
            &["wss://b.example".to_string(), "wss://c.example".to_string()],
        );
        assert_eq!(r.current(), "wss://a.example");
        assert!(r.on_failure());
        assert_eq!(r.current(), "wss://b.example");
        assert!(r.on_failure());
        assert_eq!(r.current(), "wss://c.example");
        // Cycle exhausted: caller backs off, next cycle restarts at a.
        assert!(!r.on_failure());
        assert_eq!(r.current(), "wss://a.example");
    }

    #[test]
    fn endpoint_rotation_sticks_to_last_good_endpoint() {
        let mut r = EndpointRotation::new("wss://a.example", &["wss://b.example".to_string()]);
        assert!(r.on_failure()); // a down -> fail over to b
        assert_eq!(r.current(), "wss://b.example");
        r.on_session(); // b served a session: sticky
        assert!(r.on_failure()); // b dies later -> try a again
        assert_eq!(r.current(), "wss://a.example");
        assert!(!r.on_failure()); // both tried: backoff cycle
        assert_eq!(r.current(), "wss://b.example");
    }

    #[test]
    fn endpoint_rotation_single_broker_never_rotates() {
        let mut r = EndpointRotation::new("wss://a.example", &[]);
        assert_eq!(r.len(), 1);
        assert!(!r.on_failure());
        assert_eq!(r.current(), "wss://a.example");
    }

    #[test]
    fn fallback_urls_validated_like_primary() {
        let mut config = test_config();
        config.fallback_server_urls = vec!["ws://broker.example:9000".to_string()];
        assert!(
            validate_config(&config).is_err(),
            "plain ws fallback refused"
        );
        config.fallback_server_urls = vec![config.server_url.clone()];
        assert!(
            validate_config(&config).is_err(),
            "duplicate fallback refused"
        );
        config.fallback_server_urls = vec!["wss://standby.example:443".to_string()];
        assert!(validate_config(&config).is_ok());
        let cli = parse_args([
            "--server".to_string(),
            "wss://a.example".to_string(),
            "--fallback-server".to_string(),
            "wss://b.example".to_string(),
            "--fallback-server=wss://c.example".to_string(),
            "--http-target".to_string(),
            "127.0.0.1:8080".to_string(),
        ])
        .unwrap();
        match cli {
            CliAction::Run(cli) => assert_eq!(cli.fallback_server_urls.len(), 2),
            CliAction::Help => panic!("expected Run"),
        }
    }

    #[test]
    fn backoff_bounds_and_jitter_range() {
        assert_eq!(BackoffPolicy::base_delay(0), Duration::from_millis(250));
        assert_eq!(BackoffPolicy::base_delay(1), Duration::from_millis(500));
        assert_eq!(BackoffPolicy::base_delay(4), Duration::from_millis(4000));
        assert_eq!(BackoffPolicy::base_delay(5), Duration::from_millis(5000));
        assert_eq!(BackoffPolicy::base_delay(100), Duration::from_millis(5000));
        for attempt in 0..8 {
            let base = BackoffPolicy::base_delay(attempt);
            for jitter in [0.0, 0.25, 0.5, 1.0] {
                let delay = BackoffPolicy::delay_for_attempt(attempt, jitter);
                assert!(
                    delay >= base / 2,
                    "attempt {attempt} jitter {jitter}: {delay:?}"
                );
                assert!(
                    delay <= base,
                    "attempt {attempt} jitter {jitter}: {delay:?}"
                );
            }
        }
        // Random jitter stays in bounds too.
        let mut policy = BackoffPolicy::new();
        for _ in 0..50 {
            let delay = policy.next_delay(Duration::from_millis(10));
            assert!(delay >= Duration::from_millis(125));
            assert!(delay <= Duration::from_millis(5000));
        }
    }

    #[test]
    fn flap_damping_escalates_then_stable_session_resets() {
        let mut policy = BackoffPolicy::new();
        let d1 = policy.next_delay(Duration::from_secs(1)); // base 250
        let d2 = policy.next_delay(Duration::from_secs(1)); // base 500
        let d3 = policy.next_delay(Duration::from_secs(1)); // base 1000
        assert!(d1 <= Duration::from_millis(250), "{d1:?}");
        assert!(
            d2 >= Duration::from_millis(250) && d2 <= Duration::from_millis(500),
            "{d2:?}"
        );
        assert!(
            d3 >= Duration::from_millis(500) && d3 <= Duration::from_millis(1000),
            "{d3:?}"
        );
        // A long-lived session resets the escalation.
        let d4 = policy.next_delay(Duration::from_secs(60));
        assert!(d4 <= Duration::from_millis(250), "{d4:?}");
        assert_eq!(policy.attempt(), 1);
    }

    #[test]
    fn config_debug_redacts_token_and_sanitize_strips_ansi() {
        let config = test_config();
        let debug = format!("{config:?}");
        assert!(!debug.contains(config.token.as_str()), "{debug}");
        assert!(debug.contains("***"), "{debug}");
        assert_eq!(
            sanitize_terminal("\x1b[31mred\x1b[0m\nslug"),
            "[31mred[0mslug"
        );
    }

    #[test]
    fn server_url_rules() {
        let mut config = test_config();
        config.server_url = "ws://broker.example:8080".into();
        assert!(validate_config(&config).is_err(), "plain ws non-loopback");
        config.server_url = "ws://127.0.0.1:8080".into();
        assert!(validate_config(&config).is_ok(), "plain ws loopback dev");
        config.server_url = "wss://broker.example:443".into();
        config.insecure_dev = true;
        assert!(validate_config(&config).is_err(), "insecure non-loopback");
        config.server_url = "wss://127.0.0.1:443".into();
        assert!(validate_config(&config).is_ok(), "insecure loopback dev");
        config.server_url = "https://broker.example".into();
        assert!(validate_config(&config).is_err());
        config.server_url = "wss://user:pass@broker.example".into();
        config.insecure_dev = false;
        assert!(validate_config(&config).is_err(), "userinfo refused");
    }

    #[test]
    fn cli_parse_ok_and_errors() {
        let action = parse_args(
            [
                "--server",
                "wss://broker.example:443",
                "--http-target",
                "127.0.0.1:8080",
                "--tcp-target=127.0.0.1:22",
                "--token-file",
                "/tmp/token",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        match action {
            CliAction::Run(cli) => {
                assert_eq!(cli.http_target, Some(addr("127.0.0.1:8080")));
                assert_eq!(cli.tcp_target, Some(addr("127.0.0.1:22")));
                assert_eq!(
                    cli.token_source,
                    TokenSource::File(PathBuf::from("/tmp/token"))
                );
            }
            CliAction::Help => panic!("expected Run"),
        }
        assert!(parse_args(
            ["--http-target", "127.0.0.1:80"]
                .into_iter()
                .map(String::from)
        )
        .is_err());
        assert!(parse_args(
            ["--server", "wss://h", "--http-target", "localhost:80"]
                .into_iter()
                .map(String::from)
        )
        .is_err());
        assert!(matches!(
            parse_args(["--help"].into_iter().map(String::from)).unwrap(),
            CliAction::Help
        ));
    }

    #[test]
    fn heartbeat_config_bounds() {
        let mut config = test_config();
        config.ping_interval = Duration::ZERO;
        assert!(validate_config(&config).is_err());
        config.ping_interval = Duration::from_secs(20);
        config.silence_timeout = Duration::from_secs(20);
        assert!(validate_config(&config).is_err());
    }
    #[test]
    fn udp_target_config_and_cli() {
        // UDP-only client is a valid configuration.
        let mut config =
            ClientConfig::new("wss://broker.example:443", tunnello_proto::generate_token());
        config.udp_target = Some(addr("127.0.0.1:51820"));
        assert!(validate_config(&config).is_ok());
        // Same anti-SSRF rules as http/tcp targets.
        config.udp_target = Some(addr("192.168.1.10:53"));
        assert!(validate_config(&config).is_err(), "private without flag");
        config.allow_private_target = true;
        assert!(validate_config(&config).is_ok());
        config.udp_target = Some(addr("169.254.169.254:53"));
        assert!(validate_config(&config).is_err(), "metadata always refused");
        config.udp_target = Some(addr("127.0.0.1:0"));
        assert!(validate_config(&config).is_err(), "port 0 refused");

        let action = parse_args(
            [
                "--server",
                "wss://broker.example:443",
                "--udp-target=127.0.0.1:51820",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        match action {
            CliAction::Run(cli) => {
                assert_eq!(cli.udp_target, Some(addr("127.0.0.1:51820")));
                assert!(cli.http_target.is_none() && cli.tcp_target.is_none());
            }
            CliAction::Help => panic!("expected Run"),
        }
        assert!(HELP.contains("--udp-target"));
    }

    /// Lab.17 lane A: token file, token stdin reader and CA
    /// file are size-capped while reading, with clean errors.
    #[test]
    fn oversized_token_and_ca_rejected_cleanly() {
        let marker = "OVERSIZE-OPERATOR-MARKER";
        let dir = std::env::temp_dir().join(format!(
            "tunnello-client-caps-{marker}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let token_path = dir.join("token.txt");
        std::fs::write(&token_path, marker.repeat(64 * 1024 / marker.len() + 1)).unwrap();
        let err = token_from_file(&token_path).unwrap_err().to_string();
        assert!(
            err.contains("file token vượt giới hạn kích thước (65536 byte)"),
            "{err}"
        );
        assert!(!err.contains(marker), "content leaked: {err}");
        assert!(!err.contains("token.txt"), "path leaked: {err}");

        // Unbounded stdin-shaped reader stops at the cap.
        let err = token_from_reader(std::io::repeat(b'x'))
            .unwrap_err()
            .to_string();
        assert!(err.contains("vượt giới hạn kích thước"), "{err}");

        let ca_path = dir.join("ca.pem");
        std::fs::write(&ca_path, marker.repeat(1024 * 1024 / marker.len() + 1)).unwrap();
        let mut config = test_config();
        config.ca_pem = Some(ca_path);
        let server = parse_server_url(&config.server_url).unwrap();
        let err = match build_tls_connector(&config, &server) {
            Ok(_) => panic!("oversized CA must refuse"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("file CA vượt giới hạn kích thước (1048576 byte)"),
            "{err}"
        );
        assert!(!err.contains(marker), "content leaked: {err}");
        assert!(!err.contains("ca.pem"), "path leaked: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
