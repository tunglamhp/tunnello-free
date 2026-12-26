//! QUIC transport prototype for Tunnello Wave 4 Track A.
//!
//! Scope: minimal authenticated echo/mux over quinn + rustls to decide
//! GO/NO-GO against the pre-registered criteria in docs/quic-benchmark.md.
//! Not production code: self-signed cert with client-side DER pinning
//! (verification stays ON), fixed local target validation, Retry address
//! validation policy, per-IP handshake rate limit, connection/stream caps.
//! No hand-rolled cryptography: TLS 1.3 via rustls/ring, SHA-256 via sha2
//! only for the same token-hash model as WSS (broker stores hash only).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use sha2::{Digest, Sha256};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub const ALPN: &[u8] = b"tunnello-quic/1";
pub const MAX_STREAMS: u32 = 256;
pub const MAX_CONNECTIONS: usize = 64;
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TOKEN_LEN: usize = 256;

// ---------- token hash (same model as tunnello-proto::token) ----------

pub fn hash_token_hex(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
        hex.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap_or('0'));
    }
    hex
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn verify_token_hash(token: &str, expected_hex: &str) -> bool {
    constant_time_eq(hash_token_hex(token).as_bytes(), expected_hex.as_bytes())
}

// ---------- anti-SSRF: fixed local target ----------

/// Client-side fixed target must be a literal loopback / RFC1918 / ULA
/// address chosen at startup. Hostnames never reach here (no DNS), public,
/// link-local (incl. cloud metadata 169.254.169.254), multicast and
/// unspecified addresses are rejected. The broker cannot supply host/port.
pub fn validate_fixed_target(addr: SocketAddr) -> Result<SocketAddr, BoxError> {
    if addr.port() == 0 {
        return Err("target port must be non-zero".into());
    }
    let ok = match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
        }
    };
    if ok {
        Ok(addr)
    } else {
        Err(format!("target {addr} is not loopback/private/ULA").into())
    }
}

// ---------- per-IP handshake rate limit (token bucket) ----------

/// Hard cap on tracked source IPs. The map can never grow past this,
/// however many distinct (or spoofed) source addresses arrive: memory
/// stays bounded at MAX_RATE_LIMIT_BUCKETS small entries (QC Wave 4 M1).
pub const MAX_RATE_LIMIT_BUCKETS: usize = 4096;
/// A bucket untouched for this long is stale and evictable at the cap
/// even if it has not refilled to full.
const BUCKET_TTL: Duration = Duration::from_secs(600);

#[derive(Debug)]
pub struct RateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

impl RateLimiter {
    pub fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self {
            capacity,
            refill_per_sec,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// True if a new handshake from `ip` is allowed (consumes one token).
    pub fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        let mut map = self.buckets.lock().unwrap();
        if !map.contains_key(&ip) && map.len() >= MAX_RATE_LIMIT_BUCKETS {
            // At the cap, first evict buckets that carry no information:
            // idle past the TTL, or refilled to full by now (a fresh
            // bucket would behave identically). The pre-fix cleanup only
            // dropped buckets *stored* at full capacity, but a consumed
            // bucket stores tokens < capacity and never refills in the
            // map, so it was never evicted and the map grew without
            // bound under distinct source IPs (QC Wave 4 M1).
            let (capacity, refill) = (self.capacity, self.refill_per_sec);
            map.retain(|_, (tokens, last)| {
                let idle = now.checked_duration_since(*last).unwrap_or(Duration::ZERO);
                let refilled = (*tokens + idle.as_secs_f64() * refill).min(capacity);
                idle < BUCKET_TTL && refilled < capacity
            });
            // Still full of live buckets: evict least-recently-seen until
            // there is room. The cap is hard; a flood of new source IPs
            // can only rotate old buckets out, never grow the map.
            while map.len() >= MAX_RATE_LIMIT_BUCKETS {
                let oldest = map
                    .iter()
                    .min_by_key(|(_, (_, last))| *last)
                    .map(|(ip, _)| *ip);
                match oldest {
                    Some(ip) => {
                        map.remove(&ip);
                    }
                    None => break,
                }
            }
        }
        let entry = map.entry(ip).or_insert((self.capacity, now));
        let elapsed = now
            .checked_duration_since(entry.1)
            .unwrap_or(Duration::ZERO)
            .as_secs_f64();
        entry.0 = (entry.0 + elapsed * self.refill_per_sec).min(self.capacity);
        entry.1 = now;
        if entry.0 >= 1.0 {
            entry.0 -= 1.0;
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    fn bucket_count(&self) -> usize {
        self.buckets.lock().unwrap().len()
    }
}

// ---------- TLS: self-signed server cert + client DER pinning ----------

pub struct ServerIdentity {
    pub cert_der: Vec<u8>,
    server_config: quinn::ServerConfig,
}

fn transport_config() -> quinn::TransportConfig {
    let mut tc = quinn::TransportConfig::default();
    tc.max_concurrent_bidi_streams(MAX_STREAMS.into());
    tc.max_concurrent_uni_streams(0u32.into());
    tc.stream_receive_window((8 * 1024 * 1024u32).into());
    tc.receive_window((64 * 1024 * 1024u32).into());
    tc.send_window(64 * 1024 * 1024);
    tc.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    tc.keep_alive_interval(Some(Duration::from_secs(10)));
    tc
}

/// The single crypto provider for this prototype: ring, matching the
/// workspace choice. Upstream deprecates ring for lacking post-quantum
/// groups; switching providers is a workspace decision, not a prototype
/// one (same scoped allow as broker/client/acme).
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn make_server_identity() -> Result<ServerIdentity, BoxError> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_der = cert.cert.der().to_vec();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let mut rustls_cfg = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key_der),
        )?;
    rustls_cfg.alpn_protocols = vec![ALPN.to_vec()];
    let mut server_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(rustls_cfg)?));
    server_config.transport_config(Arc::new(transport_config()));
    Ok(ServerIdentity {
        cert_der,
        server_config,
    })
}

/// Verifier that accepts exactly one pinned certificate (SHA-256 of DER,
/// constant-time). Signature verification still goes through rustls/ring;
/// only chain-of-trust is replaced by the pin, as in SSH host keys.
#[derive(Debug)]
struct PinnedVerifier {
    pin_hex: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let digest = Sha256::digest(end_entity.as_ref());
        let mut hex = String::with_capacity(64);
        for byte in digest {
            hex.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
            hex.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap_or('0'));
        }
        if constant_time_eq(hex.as_bytes(), self.pin_hex.as_bytes()) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn make_client_config(pinned_cert_der: &[u8]) -> Result<quinn::ClientConfig, BoxError> {
    let pin_hex = {
        let digest = Sha256::digest(pinned_cert_der);
        let mut hex = String::with_capacity(64);
        for byte in digest {
            hex.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
            hex.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap_or('0'));
        }
        hex
    };
    let provider = ring_provider();
    let mut rustls_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedVerifier { pin_hex, provider }))
        .with_no_client_auth();
    rustls_cfg.alpn_protocols = vec![ALPN.to_vec()];
    // No 0-RTT: authenticated sessions must not be replayable.
    rustls_cfg.enable_early_data = false;
    let mut client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(rustls_cfg)?));
    client_config.transport_config(Arc::new(transport_config()));
    Ok(client_config)
}

// ---------- server ----------

#[derive(Clone, Copy)]
pub struct ServerPolicy {
    pub require_retry: bool,
    pub max_connections: usize,
}

impl Default for ServerPolicy {
    fn default() -> Self {
        // Retry address validation ON by default (QC Wave 4 M3): a new
        // source must prove it can receive at its address before the
        // server allocates handshake state. Turning it off is an
        // explicit opt-out (the bench clean-handshake scenario does so
        // to keep its no-Retry measurement comparable).
        Self {
            require_retry: true,
            max_connections: MAX_CONNECTIONS,
        }
    }
}

pub struct QuicEchoServer {
    pub addr: SocketAddr,
    pub cert_der: Vec<u8>,
    pub accepted: Arc<AtomicUsize>,
    pub rejected_auth: Arc<AtomicUsize>,
    pub retried: Arc<AtomicUsize>,
    endpoint: quinn::Endpoint,
    task: tokio::task::JoinHandle<()>,
}

impl QuicEchoServer {
    pub fn shutdown(self) {
        self.endpoint.close(0u32.into(), b"shutdown");
        self.task.abort();
    }
}

/// Spawn echo server. First bidi stream must present the token whose
/// SHA-256 hex equals `expected_token_hash`; data streams are only served
/// after auth succeeds, anything else closes the connection.
pub fn spawn_server(
    bind: SocketAddr,
    expected_token_hash: String,
    policy: ServerPolicy,
    limiter: Arc<RateLimiter>,
) -> Result<QuicEchoServer, BoxError> {
    let identity = make_server_identity()?;
    let cert_der = identity.cert_der.clone();
    let endpoint = quinn::Endpoint::server(identity.server_config, bind)?;
    let addr = endpoint.local_addr()?;
    let accepted = Arc::new(AtomicUsize::new(0));
    let rejected_auth = Arc::new(AtomicUsize::new(0));
    let retried = Arc::new(AtomicUsize::new(0));
    let (a2, r2, t2) = (accepted.clone(), rejected_auth.clone(), retried.clone());
    let ep = endpoint.clone();
    let task = tokio::spawn(async move {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(policy.max_connections));
        while let Some(incoming) = ep.accept().await {
            let remote = incoming.remote_address();
            if policy.require_retry && !incoming.remote_address_validated() {
                // Address validation before allocating handshake state
                // AND before the per-IP rate limiter: a spoofed source
                // must not burn the real owner's bucket (QC Wave 4 M1).
                // quinn-proto additionally caps pre-validation responses
                // at 3x received bytes (RFC 9000 section 8.1).
                match incoming.retry() {
                    Ok(()) => {
                        t2.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    Err(_) => continue,
                }
            }
            if !limiter.allow(remote.ip()) {
                incoming.refuse();
                continue;
            }
            let permit = match semaphore.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    incoming.refuse();
                    continue;
                }
            };
            let hash = expected_token_hash.clone();
            let (a3, r3) = (a2.clone(), r2.clone());
            tokio::spawn(async move {
                let _permit = permit;
                let conn = match incoming.accept() {
                    Ok(c) => match c.await {
                        Ok(conn) => conn,
                        Err(_) => return,
                    },
                    Err(_) => return,
                };
                if !authenticate(&conn, &hash).await {
                    r3.fetch_add(1, Ordering::Relaxed);
                    conn.close(1u32.into(), b"auth failed");
                    return;
                }
                a3.fetch_add(1, Ordering::Relaxed);
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 256 * 1024];
                        while let Ok(Some(n)) = recv.read(&mut buf).await {
                            if send.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        let _ = send.finish();
                    });
                }
            });
        }
    });
    Ok(QuicEchoServer {
        addr,
        cert_der,
        accepted,
        rejected_auth,
        retried,
        endpoint,
        task,
    })
}

async fn authenticate(conn: &quinn::Connection, expected_hash: &str) -> bool {
    let fut = async {
        let (mut send, mut recv) = conn.accept_bi().await.ok()?;
        let mut buf = vec![0u8; MAX_TOKEN_LEN];
        let mut total = 0usize;
        // Token is length-prefixed: u16 BE length + bytes.
        let mut hdr = [0u8; 2];
        read_exact(&mut recv, &mut hdr).await.ok()?;
        let len = u16::from_be_bytes(hdr) as usize;
        if len == 0 || len > MAX_TOKEN_LEN {
            return None;
        }
        while total < len {
            match recv.read(&mut buf[total..len]).await {
                Ok(Some(n)) => total += n,
                _ => return None,
            }
        }
        let token = std::str::from_utf8(&buf[..len]).ok()?;
        let ok = verify_token_hash(token, expected_hash);
        let _ = send.write_all(if ok { b"OK" } else { b"NO" }).await;
        let _ = send.finish();
        Some(ok)
    };
    matches!(
        tokio::time::timeout(AUTH_TIMEOUT, fut).await,
        Ok(Some(true))
    )
}

pub async fn read_exact(recv: &mut quinn::RecvStream, buf: &mut [u8]) -> Result<(), BoxError> {
    let mut total = 0;
    while total < buf.len() {
        match recv.read(&mut buf[total..]).await? {
            Some(n) => total += n,
            None => return Err("stream closed early".into()),
        }
    }
    Ok(())
}

// ---------- client ----------

pub struct QuicClient {
    pub endpoint: quinn::Endpoint,
    pub conn: quinn::Connection,
}

/// Connect + authenticate. Returns error if the server rejects the token.
pub async fn connect_client(
    server_addr: SocketAddr,
    pinned_cert_der: &[u8],
    token: &str,
) -> Result<QuicClient, BoxError> {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(make_client_config(pinned_cert_der)?);
    let conn = endpoint.connect(server_addr, "localhost")?.await?;
    authenticate_client(&conn, token).await?;
    Ok(QuicClient { endpoint, conn })
}

pub async fn authenticate_client(conn: &quinn::Connection, token: &str) -> Result<(), BoxError> {
    let (mut send, mut recv) = conn.open_bi().await?;
    let bytes = token.as_bytes();
    send.write_all(&(bytes.len() as u16).to_be_bytes()).await?;
    send.write_all(bytes).await?;
    send.finish()?;
    let mut reply = [0u8; 2];
    tokio::time::timeout(AUTH_TIMEOUT, read_exact(&mut recv, &mut reply)).await??;
    if &reply == b"OK" {
        Ok(())
    } else {
        Err("server rejected token".into())
    }
}

/// One echo round-trip on a fresh stream; returns elapsed.
pub async fn echo_once(conn: &quinn::Connection, payload: &[u8]) -> Result<Duration, BoxError> {
    let start = Instant::now();
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(payload).await?;
    send.finish()?;
    let mut got = vec![0u8; payload.len()];
    read_exact(&mut recv, &mut got).await?;
    if got != payload {
        return Err("echo payload mismatch".into());
    }
    Ok(start.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(n))
    }

    fn fill(rl: &RateLimiter, now: Instant) {
        for n in 0..MAX_RATE_LIMIT_BUCKETS as u32 {
            assert!(rl.allow_at(ip(n), now));
        }
        assert_eq!(rl.bucket_count(), MAX_RATE_LIMIT_BUCKETS);
    }

    /// QC Wave 4 M1 regression: consumed buckets store tokens < capacity;
    /// once they have refilled to full by wall-clock they must be
    /// evictable, or the map grows without bound under distinct IPs.
    #[test]
    fn rate_limiter_evicts_refilled_buckets_at_cap() {
        let rl = RateLimiter::new(3.0, 1.0);
        let t0 = Instant::now();
        fill(&rl, t0);
        // 10 s later every bucket has refilled to full (2 + 10, capped 3).
        assert!(rl.allow_at(ip(0x0a00_0001), t0 + Duration::from_secs(10)));
        assert_eq!(rl.bucket_count(), 1, "refilled buckets must be evicted");
    }

    /// QC Wave 4 M1 regression: buckets idle past the TTL are evicted at
    /// the cap even when they never refill (refill rate 0).
    #[test]
    fn rate_limiter_evicts_ttl_expired_buckets_at_cap() {
        let rl = RateLimiter::new(100.0, 0.0);
        let t0 = Instant::now();
        fill(&rl, t0);
        assert!(rl.allow_at(ip(0x0a00_0001), t0 + BUCKET_TTL + Duration::from_secs(1)));
        assert_eq!(rl.bucket_count(), 1, "TTL-expired buckets must be evicted");
    }

    /// QC Wave 4 M1 regression: with every bucket live (not refilled, not
    /// TTL-expired) the map is still hard-capped; new IPs rotate the
    /// least-recently-seen buckets out instead of growing the map.
    #[test]
    fn rate_limiter_map_is_hard_capped() {
        let rl = RateLimiter::new(3.0, 0.0);
        let t0 = Instant::now();
        fill(&rl, t0);
        for n in 0..500u32 {
            assert!(rl.allow_at(ip(0x0a00_0000 + n), t0));
            assert!(
                rl.bucket_count() <= MAX_RATE_LIMIT_BUCKETS,
                "map must never exceed the hard cap"
            );
        }
        assert_eq!(rl.bucket_count(), MAX_RATE_LIMIT_BUCKETS);
    }

    /// QC Wave 4 M3: Retry address validation is on unless explicitly
    /// opted out.
    #[test]
    fn server_policy_requires_retry_by_default() {
        assert!(ServerPolicy::default().require_retry);
    }
}
