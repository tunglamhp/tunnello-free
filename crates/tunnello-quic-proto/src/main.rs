//! Wave 4 QUIC vs TCP-mux benchmark. Criteria were fixed before measuring
//! in docs/quic-benchmark.md (Q1..Q6). Impairment is application-layer
//! simulation on loopback (no netem/sudo): UDP proxy drops/delays
//! datagrams (real QUIC retransmit), TCP proxy delays chunks in-order
//! (models retransmit stall + head-of-line of one TCP connection).
//! Numbers are loopback/simulation only, never Internet claims.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex};

use tunnello_quic_proto::{
    connect_client, echo_once, hash_token_hex, read_exact, spawn_server, BoxError, RateLimiter,
    ServerPolicy,
};

const TOKEN: &str = "tnl_wave4-prototype-token-not-a-real-credential";
const CHUNK: usize = 256 * 1024;

fn pattern() -> Vec<u8> {
    (0..CHUNK).map(|i| (i % 251) as u8).collect()
}
fn pattern_sum(total: usize) -> u64 {
    let p = pattern();
    let per: u64 = p.iter().map(|b| *b as u64).sum();
    (total / CHUNK) as u64 * per + p[..total % CHUNK].iter().map(|b| *b as u64).sum::<u64>()
}
fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let idx = ((sorted.len() as f64 - 1.0) * q).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}
fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    percentile(v, 0.5)
}
fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1).and_then(|n| n.parse().ok()))
        })
        .unwrap_or(0)
}
fn fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|d| d.count())
        .unwrap_or(0)
}
fn cpu_seconds() -> f64 {
    // utime+stime in clock ticks (100/s on Linux x86_64).
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let fields: Vec<&str> = stat
        .rsplit(')')
        .next()
        .unwrap_or("")
        .split_whitespace()
        .collect();
    // After comm: field3=state is fields[0]; utime=field14 -> fields[11].
    let ut: u64 = fields.get(11).and_then(|s| s.parse().ok()).unwrap_or(0);
    let st: u64 = fields.get(12).and_then(|s| s.parse().ok()).unwrap_or(0);
    (ut + st) as f64 / 100.0
}

/// Tiny deterministic RNG for impairment decisions (not cryptography).
struct Rng(AtomicU64);
impl Rng {
    fn next_f64(&self) -> f64 {
        let mut x = self.0.load(Ordering::Relaxed);
        loop {
            let mut y = x;
            y ^= y << 13;
            y ^= y >> 7;
            y ^= y << 17;
            match self
                .0
                .compare_exchange_weak(x, y, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return (y >> 11) as f64 / (1u64 << 53) as f64,
                Err(v) => x = v,
            }
        }
    }
}

// ---------- UDP impairment proxy (for QUIC) ----------

struct UdpProxy {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for UdpProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_udp_proxy(
    backend: SocketAddr,
    one_way_delay: Duration,
    loss: f64,
) -> Result<UdpProxy, BoxError> {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let addr = front.local_addr()?;
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    back.connect(backend).await?;
    let rng = Arc::new(Rng(AtomicU64::new(0x9e3779b97f4a7c15)));
    let client_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let (f2, b2, r2, c2) = (
        front.clone(),
        back.clone(),
        rng.clone(),
        client_addr.clone(),
    );
    let up = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, src) = match f2.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            *c2.lock().await = Some(src);
            if r2.next_f64() < loss {
                continue;
            }
            let data = buf[..n].to_vec();
            let b3 = b2.clone();
            tokio::spawn(async move {
                tokio::time::sleep(one_way_delay).await;
                let _ = b3.send(&data).await;
            });
        }
    });
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let n = match back.recv(&mut buf).await {
                Ok(n) => n,
                Err(_) => break,
            };
            if rng.next_f64() < loss {
                continue;
            }
            let dst = *client_addr.lock().await;
            if let Some(dst) = dst {
                let data = buf[..n].to_vec();
                let f3 = front.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(one_way_delay).await;
                    let _ = f3.send_to(&data, dst).await;
                });
            }
        }
    });
    // Keep both directions alive under one handle via abort of `task`
    // plus process exit; `up` is detached but bound to ephemeral ports.
    std::mem::forget(up);
    Ok(UdpProxy { addr, task })
}

// ---------- TCP-mux echo (WSS-mux proxy) + TCP impairment proxy ----------

async fn spawn_tcp_mux_server() -> Result<SocketAddr, BoxError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            let (mut rd, mut wr) = sock.into_split();
            tokio::spawn(async move {
                let mut hdr = [0u8; 8];
                loop {
                    if rd.read_exact(&mut hdr).await.is_err() {
                        break;
                    }
                    let len = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
                    let mut payload = vec![0u8; len];
                    if rd.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    if wr.write_all(&hdr).await.is_err() || wr.write_all(&payload).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Ok(addr)
}

struct TcpMux {
    writer: mpsc::Sender<(u32, Vec<u8>)>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    next_id: AtomicU64,
}

impl TcpMux {
    async fn connect(addr: SocketAddr) -> Result<Arc<Self>, BoxError> {
        let sock = TcpStream::connect(addr).await?;
        sock.set_nodelay(true)?;
        let (mut rd, mut wr) = sock.into_split();
        let (tx, mut rx) = mpsc::channel::<(u32, Vec<u8>)>(1024);
        tokio::spawn(async move {
            while let Some((id, payload)) = rx.recv().await {
                let mut hdr = [0u8; 8];
                hdr[0..4].copy_from_slice(&id.to_be_bytes());
                hdr[4..8].copy_from_slice(&(payload.len() as u32).to_be_bytes());
                if wr.write_all(&hdr).await.is_err() || wr.write_all(&payload).await.is_err() {
                    break;
                }
            }
        });
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let s2 = streams.clone();
        tokio::spawn(async move {
            let mut hdr = [0u8; 8];
            loop {
                if rd.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let id = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
                let len = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
                let mut payload = vec![0u8; len];
                if rd.read_exact(&mut payload).await.is_err() {
                    break;
                }
                let target = { s2.lock().await.get(&id).cloned() };
                if let Some(t) = target {
                    let _ = t.send(payload).await;
                }
            }
        });
        Ok(Arc::new(Self {
            writer: tx,
            streams,
            next_id: AtomicU64::new(1),
        }))
    }

    async fn open_stream(self: &Arc<Self>) -> (u32, mpsc::Receiver<Vec<u8>>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) as u32;
        let (tx, rx) = mpsc::channel(1024);
        self.streams.lock().await.insert(id, tx);
        (id, rx)
    }
    async fn send(&self, id: u32, payload: Vec<u8>) -> Result<(), BoxError> {
        self.writer
            .send((id, payload))
            .await
            .map_err(|_| "mux writer closed".into())
    }
}

/// In-order delay queue: each chunk released at max(arrival+delay,
/// previous release); with prob `loss` an extra `stall` is added to that
/// chunk and everything behind it (head-of-line), modelling a TCP
/// retransmit stall on a single connection.
async fn spawn_tcp_proxy(
    backend: SocketAddr,
    one_way_delay: Duration,
    loss: f64,
    stall: Duration,
) -> Result<SocketAddr, BoxError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let rng = Arc::new(Rng(AtomicU64::new(0x2545f4914f6cdd1d)));
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let rng = rng.clone();
            tokio::spawn(async move {
                let server = match TcpStream::connect(backend).await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let _ = client.set_nodelay(true);
                let _ = server.set_nodelay(true);
                let (cr, cw) = client.into_split();
                let (sr, sw) = server.into_split();
                tokio::spawn(delay_copy(cr, sw, one_way_delay, loss, stall, rng.clone()));
                tokio::spawn(delay_copy(sr, cw, one_way_delay, loss, stall, rng));
            });
        }
    });
    Ok(addr)
}

async fn delay_copy(
    mut rd: tokio::net::tcp::OwnedReadHalf,
    mut wr: tokio::net::tcp::OwnedWriteHalf,
    delay: Duration,
    loss: f64,
    stall: Duration,
    rng: Arc<Rng>,
) {
    let (tx, mut rx) = mpsc::channel::<(Instant, Vec<u8>)>(4096);
    tokio::spawn(async move {
        let mut release_floor = Instant::now();
        let mut buf = vec![0u8; 65536];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut release = Instant::now() + delay;
                    if rng.next_f64() < loss {
                        release += stall;
                    }
                    if release < release_floor {
                        release = release_floor;
                    }
                    release_floor = release;
                    if tx.send((release, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    while let Some((release, data)) = rx.recv().await {
        tokio::time::sleep_until(release.into()).await;
        if wr.write_all(&data).await.is_err() {
            break;
        }
    }
}

// ---------- scenarios ----------

async fn quic_latency(conn: &quinn::Connection, rounds: usize) -> Result<Vec<f64>, BoxError> {
    let (mut send, mut recv) = conn.open_bi().await?;
    let payload = vec![7u8; 64];
    let mut out = Vec::new();
    for _ in 0..rounds {
        let t = Instant::now();
        send.write_all(&payload).await?;
        let mut got = [0u8; 64];
        read_exact(&mut recv, &mut got).await?;
        out.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    let _ = send.finish();
    Ok(out)
}

async fn tcp_latency(mux: &Arc<TcpMux>, rounds: usize) -> Result<Vec<f64>, BoxError> {
    let (id, mut rx) = mux.open_stream().await;
    let mut out = Vec::new();
    for _ in 0..rounds {
        let t = Instant::now();
        mux.send(id, vec![7u8; 64]).await?;
        let got = rx.recv().await.ok_or("mux closed")?;
        assert_eq!(got.len(), 64);
        out.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    Ok(out)
}

async fn quic_hol(
    conn: &quinn::Connection,
    streams: usize,
    rounds: usize,
) -> Result<Vec<f64>, BoxError> {
    let mut handles = Vec::new();
    for _ in 0..streams {
        let c = conn.clone();
        handles.push(tokio::spawn(async move { quic_latency(&c, rounds).await }));
    }
    let mut all = Vec::new();
    for h in handles {
        all.extend(h.await??);
    }
    Ok(all)
}

async fn tcp_hol(mux: &Arc<TcpMux>, streams: usize, rounds: usize) -> Result<Vec<f64>, BoxError> {
    let mut handles = Vec::new();
    for _ in 0..streams {
        let m = mux.clone();
        handles.push(tokio::spawn(async move { tcp_latency(&m, rounds).await }));
    }
    let mut all = Vec::new();
    for h in handles {
        all.extend(h.await??);
    }
    Ok(all)
}

async fn quic_throughput(
    conn: &quinn::Connection,
    streams: usize,
    bytes_each: usize,
) -> Result<f64, BoxError> {
    let start = Instant::now();
    let mut handles = Vec::new();
    for _ in 0..streams {
        let c = conn.clone();
        handles.push(tokio::spawn(async move {
            let (mut send, mut recv) = c.open_bi().await.map_err(|e| e.to_string())?;
            let writer = tokio::spawn(async move {
                let p = pattern();
                let mut sent = 0usize;
                while sent < bytes_each {
                    let n = CHUNK.min(bytes_each - sent);
                    send.write_all(&p[..n]).await.map_err(|e| e.to_string())?;
                    sent += n;
                }
                send.finish().map_err(|e| e.to_string())?;
                Ok::<(), String>(())
            });
            let mut got = 0usize;
            let mut sum: u64 = 0;
            let mut buf = vec![0u8; 64 * 1024];
            while got < bytes_each {
                match recv.read(&mut buf).await.map_err(|e| e.to_string())? {
                    Some(n) => {
                        sum += buf[..n].iter().map(|b| *b as u64).sum::<u64>();
                        got += n;
                    }
                    None => break,
                }
            }
            writer.await.map_err(|e| e.to_string())??;
            if got != bytes_each || sum != pattern_sum(bytes_each) {
                return Err("quic throughput verify failed".to_string());
            }
            Ok::<(), String>(())
        }));
    }
    for h in handles {
        h.await?.map_err(|e: String| -> BoxError { e.into() })?;
    }
    let secs = start.elapsed().as_secs_f64();
    Ok((streams * bytes_each) as f64 * 8.0 / secs / 1e6)
}

async fn tcp_throughput(
    mux: &Arc<TcpMux>,
    streams: usize,
    bytes_each: usize,
) -> Result<f64, BoxError> {
    let start = Instant::now();
    let mut handles = Vec::new();
    for _ in 0..streams {
        let m = mux.clone();
        handles.push(tokio::spawn(async move {
            let (id, mut rx) = m.open_stream().await;
            let m2 = m.clone();
            let writer = tokio::spawn(async move {
                let p = pattern();
                let mut sent = 0usize;
                while sent < bytes_each {
                    let n = CHUNK.min(bytes_each - sent);
                    m2.send(id, p[..n].to_vec())
                        .await
                        .map_err(|e| e.to_string())?;
                    sent += n;
                }
                Ok::<(), String>(())
            });
            let mut got = 0usize;
            let mut sum: u64 = 0;
            while got < bytes_each {
                let chunk = rx.recv().await.ok_or("mux closed".to_string())?;
                sum += chunk.iter().map(|b| *b as u64).sum::<u64>();
                got += chunk.len();
            }
            writer.await.map_err(|e| e.to_string())??;
            if got != bytes_each || sum != pattern_sum(bytes_each) {
                return Err("tcp throughput verify failed".to_string());
            }
            Ok::<(), String>(())
        }));
    }
    for h in handles {
        h.await?.map_err(|e: String| -> BoxError { e.into() })?;
    }
    let secs = start.elapsed().as_secs_f64();
    Ok((streams * bytes_each) as f64 * 8.0 / secs / 1e6)
}

fn stats(label: &str, mut samples: Vec<f64>) -> (f64, f64) {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = percentile(&samples, 0.5);
    let p95 = percentile(&samples, 0.95);
    println!(
        "{label}: n={} p50={p50:.3} ms p95={p95:.3} ms",
        samples.len()
    );
    (p50, p95)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<(), BoxError> {
    let runs: usize = std::env::args()
        .skip_while(|a| a != "--runs")
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    println!("tunnello-quic-proto bench runs={runs} (loopback + app-layer impairment simulation)");
    println!("rss_start_kib={} fd_start={}", rss_kib(), fd_count());

    let limiter = Arc::new(RateLimiter::new(10_000.0, 10_000.0));
    // Clean-handshake/latency/throughput scenarios explicitly opt out of
    // Retry (the ServerPolicy default is Retry ON since the QC Wave 4 M3
    // fix) so these measurements stay comparable with the recorded
    // no-Retry numbers; the Retry scenario below enables it explicitly.
    let server = spawn_server(
        "127.0.0.1:0".parse()?,
        hash_token_hex(TOKEN),
        ServerPolicy {
            require_retry: false,
            ..Default::default()
        },
        limiter.clone(),
    )?;
    let tcp_addr = spawn_tcp_mux_server().await?;

    // (a) clean latency, median of runs
    let client = connect_client(server.addr, &server.cert_der, TOKEN).await?;
    let mux = TcpMux::connect(tcp_addr).await?;
    let _ = quic_latency(&client.conn, 20).await?; // warmup
    let _ = tcp_latency(&mux, 20).await?;
    let (mut q_p95s, mut t_p95s) = (Vec::new(), Vec::new());
    for _ in 0..runs {
        q_p95s.push(stats("quic_latency_clean", quic_latency(&client.conn, 300).await?).1);
        t_p95s.push(stats("tcp_mux_latency_clean", tcp_latency(&mux, 300).await?).1);
    }
    let q_lat_p95 = median(&mut q_p95s);
    let t_lat_p95 = median(&mut t_p95s);
    println!("RESULT latency_clean_p95_ms quic={q_lat_p95:.3} tcp_mux={t_lat_p95:.3}");

    // (b) head-of-line under simulated RTT 40ms + loss 2%
    let udp_proxy = spawn_udp_proxy(server.addr, Duration::from_millis(20), 0.02).await?;
    let impaired_client = connect_client(udp_proxy.addr, &server.cert_der, TOKEN).await?;
    let tcp_proxy_addr = spawn_tcp_proxy(
        tcp_addr,
        Duration::from_millis(20),
        0.02,
        Duration::from_millis(40),
    )
    .await?;
    let impaired_mux = TcpMux::connect(tcp_proxy_addr).await?;
    let (mut q_hol, mut t_hol) = (Vec::new(), Vec::new());
    for _ in 0..runs {
        q_hol.push(
            stats(
                "quic_hol_10s_rtt40_loss2",
                quic_hol(&impaired_client.conn, 10, 30).await?,
            )
            .1,
        );
        t_hol.push(
            stats(
                "tcp_mux_hol_10s_rtt40_loss2",
                tcp_hol(&impaired_mux, 10, 30).await?,
            )
            .1,
        );
    }
    let q_hol_p95 = median(&mut q_hol);
    let t_hol_p95 = median(&mut t_hol);
    println!(
        "RESULT hol_p95_ms quic={q_hol_p95:.3} tcp_mux={t_hol_p95:.3} ratio={:.3}",
        q_hol_p95 / t_hol_p95
    );

    // (c) clean throughput
    let cpu0 = cpu_seconds();
    let (mut q1, mut t1, mut q100, mut t100) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for _ in 0..runs {
        q1.push(quic_throughput(&client.conn, 1, 32 * 1024 * 1024).await?);
        t1.push(tcp_throughput(&mux, 1, 32 * 1024 * 1024).await?);
        q100.push(quic_throughput(&client.conn, 100, 1024 * 1024).await?);
        t100.push(tcp_throughput(&mux, 100, 1024 * 1024).await?);
        println!(
            "throughput run Mbit/s quic1={:.1} tcp1={:.1} quic100={:.1} tcp100={:.1}",
            q1.last().unwrap(),
            t1.last().unwrap(),
            q100.last().unwrap(),
            t100.last().unwrap()
        );
    }
    println!(
        "RESULT throughput_median_mbit_s quic1={:.1} tcp1={:.1} quic100={:.1} tcp100={:.1} cpu_s={:.2}",
        median(&mut q1), median(&mut t1), median(&mut q100), median(&mut t100),
        cpu_seconds() - cpu0
    );

    // (d) handshake / reconnect
    let mut hs = Vec::new();
    for _ in 0..15 {
        let t = Instant::now();
        let c = connect_client(server.addr, &server.cert_der, TOKEN).await?;
        echo_once(&c.conn, b"ping").await?;
        hs.push(t.elapsed().as_secs_f64() * 1000.0);
        c.conn.close(0u32.into(), b"done");
    }
    println!(
        "RESULT handshake_clean_ms quic_median={:.3}",
        median(&mut hs)
    );

    let retry_server = spawn_server(
        "127.0.0.1:0".parse()?,
        hash_token_hex(TOKEN),
        ServerPolicy {
            require_retry: true,
            ..Default::default()
        },
        limiter.clone(),
    )?;
    let mut hs_retry = Vec::new();
    for _ in 0..15 {
        let t = Instant::now();
        let c = connect_client(retry_server.addr, &retry_server.cert_der, TOKEN).await?;
        echo_once(&c.conn, b"ping").await?;
        hs_retry.push(t.elapsed().as_secs_f64() * 1000.0);
        c.conn.close(0u32.into(), b"done");
    }
    println!(
        "RESULT handshake_clean_retry_ms quic_median={:.3} retries_issued={}",
        median(&mut hs_retry),
        retry_server.retried.load(Ordering::Relaxed)
    );
    retry_server.shutdown();

    let delay_proxy = spawn_udp_proxy(server.addr, Duration::from_millis(20), 0.0).await?;
    let mut hs_imp = Vec::new();
    for _ in 0..9 {
        let t = Instant::now();
        let c = connect_client(delay_proxy.addr, &server.cert_der, TOKEN).await?;
        echo_once(&c.conn, b"ping").await?;
        hs_imp.push(t.elapsed().as_secs_f64() * 1000.0);
        c.conn.close(0u32.into(), b"done");
    }
    println!(
        "RESULT handshake_rtt40_ms quic_median={:.3}",
        median(&mut hs_imp)
    );

    let mut hs_tcp = Vec::new();
    for _ in 0..15 {
        let t = Instant::now();
        let m = TcpMux::connect(tcp_addr).await?;
        let _ = tcp_latency(&m, 1).await?;
        hs_tcp.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    println!(
        "RESULT handshake_clean_ms tcp_mux_no_tls_no_auth_median={:.3}",
        median(&mut hs_tcp)
    );

    // (e) 1000 streams open/echo/close, fd/RSS
    let (fd0, rss0) = (fd_count(), rss_kib());
    let t = Instant::now();
    for _batch in 0..10 {
        let mut handles = Vec::new();
        for _ in 0..100 {
            let c = client.conn.clone();
            handles.push(tokio::spawn(async move { echo_once(&c, &[9u8; 64]).await }));
        }
        for h in handles {
            h.await??;
        }
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    println!(
        "RESULT streams1000 quic_secs={:.3} fd_before={} fd_after={} rss_before_kib={} rss_after_kib={}",
        t.elapsed().as_secs_f64(), fd0, fd_count(), rss0, rss_kib()
    );
    println!(
        "server accepted={} rejected_auth={}",
        server.accepted.load(Ordering::Relaxed),
        server.rejected_auth.load(Ordering::Relaxed)
    );
    server.shutdown();
    Ok(())
}
