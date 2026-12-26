//! tunnello-bench: loopback benchmark with a real broker (plain dev
//! loopback) + real client + real echo origin, all in-process.
//!
//! Measurements (each repeated `--runs` times, default 3; raw values and
//! medians are reported, thresholds were fixed before measuring):
//!   a. HTTP latency p50/p95 direct vs through tunnel (added latency)
//!   b. TCP throughput, 1 stream and 100 streams (Mbit/s, payload verified)
//!   c. 1,000 stream open/close (batches of 100 concurrent, echo verified)
//!      with fd count and RSS before/after
//!   d. Reconnect after broker restart on the same ports
//!
//! Thresholds (Wave 1 QC contract QC-08..QC-10, fixed before measuring):
//!   added p95 <= 5 ms, 1 stream >= 200 Mbit/s, 100 streams >= 500 Mbit/s,
//!   fd back to baseline +/-5, reconnect <= 10 s.
//! A missed threshold is reported as-is; exit code 3 means at least one
//! threshold missed (measurements themselves completed).

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use tunnello_bench::{
    fd_count, load1, median, percentile, rss_kib, start_broker_on, start_stack, BoxError, HttpConn,
    Stack,
};

struct Args {
    json_path: Option<String>,
    runs: usize,
    quick: bool,
}

fn parse_args() -> Result<Args, BoxError> {
    let mut args = Args {
        json_path: None,
        runs: 3,
        quick: false,
    };
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" => {
                args.json_path = Some(iter.next().ok_or("--json needs a path")?);
            }
            "--runs" => {
                args.runs = iter
                    .next()
                    .ok_or("--runs needs a number")?
                    .parse()
                    .map_err(|_| "--runs needs a number")?;
                if args.runs == 0 {
                    return Err("--runs must be >= 1".into());
                }
            }
            "--quick" => args.quick = true,
            "--help" | "-h" => {
                println!(
                    "tunnello-bench [--json <path>] [--runs N] [--quick]\n\
                     Loopback benchmark: real broker (plain dev) + client + echo in-process.\n\
                     --quick shrinks payloads for a smoke run; numbers are not QC evidence."
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    Ok(args)
}

struct Sizes {
    latency_requests: usize,
    thr1_bytes: usize,
    thr100_streams: usize,
    thr100_bytes_each: usize,
    stream_total: usize,
    stream_batch: usize,
}

fn sizes(quick: bool) -> Sizes {
    if quick {
        Sizes {
            latency_requests: 200,
            thr1_bytes: 8 * 1024 * 1024,
            thr100_streams: 100,
            thr100_bytes_each: 512 * 1024,
            stream_total: 100,
            stream_batch: 50,
        }
    } else {
        Sizes {
            latency_requests: 1000,
            thr1_bytes: 128 * 1024 * 1024,
            thr100_streams: 100,
            thr100_bytes_each: 4 * 1024 * 1024,
            stream_total: 1000,
            stream_batch: 100,
        }
    }
}

const CHUNK: usize = 32 * 1024;

fn pattern_chunk() -> Vec<u8> {
    (0..CHUNK).map(|i| (i % 251) as u8).collect()
}

fn pattern_sum(total_bytes: usize) -> u64 {
    let chunk = pattern_chunk();
    let per_chunk: u64 = chunk.iter().map(|b| *b as u64).sum();
    let full = (total_bytes / CHUNK) as u64;
    let rem = total_bytes % CHUNK;
    per_chunk * full + chunk[..rem].iter().map(|b| *b as u64).sum::<u64>()
}

/// One TCP echo stream: write `total` pattern bytes while reading them back,
/// verify length + byte sum. Returns elapsed seconds.
async fn tcp_stream_echo(addr: SocketAddr, total: usize) -> Result<f64, BoxError> {
    let started = Instant::now();
    let stream = TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    let (mut read_half, mut write_half) = stream.into_split();
    let chunk = pattern_chunk();
    let writer = tokio::spawn(async move {
        let mut sent = 0usize;
        while sent < total {
            let n = CHUNK.min(total - sent);
            write_half.write_all(&chunk[..n]).await?;
            sent += n;
        }
        write_half.shutdown().await?;
        Ok::<(), std::io::Error>(())
    });
    let mut received = 0usize;
    let mut sum: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    while received < total {
        let n = read_half.read(&mut buf).await?;
        if n == 0 {
            return Err(format!("tcp stream EOF after {received}/{total} bytes").into());
        }
        sum += buf[..n].iter().map(|b| *b as u64).sum::<u64>();
        received += n;
    }
    writer.await??;
    if sum != pattern_sum(total) {
        return Err("tcp echo payload checksum mismatch".into());
    }
    Ok(started.elapsed().as_secs_f64())
}

/// Throughput over `streams` concurrent TCP echo streams through the tunnel.
async fn throughput(
    tcp_addr: SocketAddr,
    streams: usize,
    bytes_each: usize,
) -> Result<(f64, f64), BoxError> {
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..streams {
        tasks.push(tokio::spawn(async move {
            tcp_stream_echo(tcp_addr, bytes_each).await
        }));
    }
    for task in tasks {
        task.await??;
    }
    let secs = started.elapsed().as_secs_f64();
    let total_bits = (streams * bytes_each) as f64 * 8.0;
    Ok((secs, total_bits / secs / 1_000_000.0))
}

/// Sequential keep-alive HTTP GET latency samples (ms) against `addr`.
async fn http_latency(addr: SocketAddr, host: &str, requests: usize) -> Result<Vec<f64>, BoxError> {
    let mut conn = HttpConn::connect(addr).await?;
    // Warmup (not measured).
    for _ in 0..20 {
        let (status, _, _) = conn.request("GET", host, "/bench-warmup", &[]).await?;
        if status != 200 {
            return Err(format!("warmup HTTP status {status}").into());
        }
    }
    let mut samples = Vec::with_capacity(requests);
    for i in 0..requests {
        let started = Instant::now();
        let (status, _, body) = conn
            .request("GET", host, &format!("/bench?i={i}"), &[])
            .await?;
        samples.push(started.elapsed().as_secs_f64() * 1000.0);
        if status != 200 || !String::from_utf8_lossy(&body).contains("\"method\":\"GET\"") {
            return Err(format!("latency HTTP status {status} or bad body").into());
        }
    }
    Ok(samples)
}

/// Open/close `total` TCP streams in concurrent batches, small echo each,
/// exact payload check. Returns elapsed seconds.
async fn stream_churn(tcp_addr: SocketAddr, total: usize, batch: usize) -> Result<f64, BoxError> {
    let started = Instant::now();
    let mut done = 0usize;
    while done < total {
        let this_batch = batch.min(total - done);
        let mut tasks = Vec::new();
        for i in 0..this_batch {
            let seq = done + i;
            tasks.push(tokio::spawn(async move {
                let payload = format!("stream-{seq:04}-payload-0123456789abcdef");
                let mut stream = TcpStream::connect(tcp_addr).await?;
                let _ = stream.set_nodelay(true);
                stream.write_all(payload.as_bytes()).await?;
                let mut got = vec![0u8; payload.len()];
                stream.read_exact(&mut got).await?;
                if got != payload.as_bytes() {
                    return Err::<(), BoxError>("stream echo payload mismatch".into());
                }
                stream.shutdown().await?;
                Ok::<(), BoxError>(())
            }));
        }
        for task in tasks {
            task.await??;
        }
        done += this_batch;
    }
    Ok(started.elapsed().as_secs_f64())
}

#[tokio::main]
async fn main() {
    let code = match run().await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("tunnello-bench: ERROR: {e}");
            1
        }
    };
    std::process::exit(code);
}

async fn run() -> Result<i32, BoxError> {
    let args = parse_args()?;
    let sizes = sizes(args.quick);
    let load_start = load1();
    let started_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut stack: Stack = timeout(Duration::from_secs(30), start_stack())
        .await
        .map_err(|_| "start_stack timed out")??;
    println!(
        "stack up: slug={} hostname={} tcp_port={} broker_http={} echo_http={}",
        stack.info.slug,
        stack.info.hostname,
        stack.tcp_port(),
        stack.http_addr(),
        stack.echo_http_addr()
    );

    // (a) HTTP latency direct vs tunnel.
    let mut latency_runs = Vec::new();
    for run in 0..args.runs {
        let direct =
            http_latency(stack.echo_http_addr(), "127.0.0.1", sizes.latency_requests).await?;
        let tunnel = http_latency(
            stack.http_addr(),
            &stack.info.hostname.clone(),
            sizes.latency_requests,
        )
        .await?;
        let row = serde_json::json!({
            "run": run + 1,
            "requests": sizes.latency_requests,
            "direct_p50_ms": percentile(&direct, 50.0),
            "direct_p95_ms": percentile(&direct, 95.0),
            "tunnel_p50_ms": percentile(&tunnel, 50.0),
            "tunnel_p95_ms": percentile(&tunnel, 95.0),
            "added_p50_ms": percentile(&tunnel, 50.0) - percentile(&direct, 50.0),
            "added_p95_ms": percentile(&tunnel, 95.0) - percentile(&direct, 95.0),
        });
        println!(
            "latency run {}: direct p50={:.3}ms p95={:.3}ms | tunnel p50={:.3}ms p95={:.3}ms | added p50={:.3}ms p95={:.3}ms",
            run + 1,
            row["direct_p50_ms"].as_f64().unwrap(),
            row["direct_p95_ms"].as_f64().unwrap(),
            row["tunnel_p50_ms"].as_f64().unwrap(),
            row["tunnel_p95_ms"].as_f64().unwrap(),
            row["added_p50_ms"].as_f64().unwrap(),
            row["added_p95_ms"].as_f64().unwrap(),
        );
        latency_runs.push(row);
    }

    // (b) TCP throughput 1 stream, then 100 streams.
    let tcp_addr: SocketAddr = format!("127.0.0.1:{}", stack.tcp_port()).parse().unwrap();
    let mut thr1_runs = Vec::new();
    for run in 0..args.runs {
        let (secs, mbit) = timeout(
            Duration::from_secs(300),
            throughput(tcp_addr, 1, sizes.thr1_bytes),
        )
        .await
        .map_err(|_| "throughput 1 stream timed out")??;
        println!(
            "throughput 1 stream run {}: {:.1} Mbit/s ({} MiB in {:.2}s)",
            run + 1,
            mbit,
            sizes.thr1_bytes / (1024 * 1024),
            secs
        );
        thr1_runs.push(serde_json::json!({
            "run": run + 1, "streams": 1, "bytes_each": sizes.thr1_bytes,
            "seconds": secs, "mbit_per_s": mbit,
        }));
    }
    let mut thr100_runs = Vec::new();
    for run in 0..args.runs {
        let (secs, mbit) = timeout(
            Duration::from_secs(300),
            throughput(tcp_addr, sizes.thr100_streams, sizes.thr100_bytes_each),
        )
        .await
        .map_err(|_| "throughput 100 streams timed out")??;
        println!(
            "throughput {} streams run {}: {:.1} Mbit/s ({} MiB total in {:.2}s)",
            sizes.thr100_streams,
            run + 1,
            mbit,
            sizes.thr100_streams * sizes.thr100_bytes_each / (1024 * 1024),
            secs
        );
        thr100_runs.push(serde_json::json!({
            "run": run + 1, "streams": sizes.thr100_streams,
            "bytes_each": sizes.thr100_bytes_each,
            "seconds": secs, "mbit_per_s": mbit,
        }));
    }

    // (c) Stream churn with fd/RSS before/after.
    let mut churn_runs = Vec::new();
    for run in 0..args.runs {
        // Let previous run's sockets settle before taking the baseline.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let fd_before = fd_count();
        let rss_before = rss_kib();
        let secs = timeout(
            Duration::from_secs(300),
            stream_churn(tcp_addr, sizes.stream_total, sizes.stream_batch),
        )
        .await
        .map_err(|_| "stream churn timed out")??;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let fd_after = fd_count();
        let rss_after = rss_kib();
        println!(
            "stream churn run {}: {} streams in {:.2}s | fd {} -> {} (delta {:+}) | RSS {} -> {} KiB (delta {:+} KiB)",
            run + 1,
            sizes.stream_total,
            secs,
            fd_before,
            fd_after,
            fd_after as i64 - fd_before as i64,
            rss_before,
            rss_after,
            rss_after as i64 - rss_before as i64,
        );
        churn_runs.push(serde_json::json!({
            "run": run + 1, "streams": sizes.stream_total, "batch": sizes.stream_batch,
            "seconds": secs,
            "fd_before": fd_before, "fd_after": fd_after,
            "fd_delta": fd_after as i64 - fd_before as i64,
            "rss_before_kib": rss_before, "rss_after_kib": rss_after,
            "rss_delta_kib": rss_after as i64 - rss_before as i64,
        }));
    }

    // (d) Reconnect after broker restart on the same ports.
    let mut reconnect_runs = Vec::new();
    for run in 0..args.runs {
        let ws_addr = stack.ws_addr();
        let http_addr = stack.http_addr();
        let old_slug = stack.info.slug.clone();
        let broker = stack.broker.take().expect("broker running");
        let down_started = Instant::now();
        broker.shutdown().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        // Timer starts when the broker restart begins (bind included; that is
        // the conservative reading of "from broker back up to Connected").
        let restart_started = Instant::now();
        let new_broker = start_broker_on(&stack.record, ws_addr, http_addr).await?;
        stack.broker = Some(new_broker);
        let info = stack.wait_connected(Duration::from_secs(30)).await?;
        let restart_to_connected = restart_started.elapsed().as_secs_f64();
        let down_to_connected = down_started.elapsed().as_secs_f64();
        // Tunnel must actually work again, not just handshake.
        let (status, _, body) = tunnello_bench::http_once(
            stack.http_addr(),
            "GET",
            &info.hostname,
            "/after-reconnect",
            &[],
        )
        .await?;
        if status != 200 || !String::from_utf8_lossy(&body).contains("\"method\":\"GET\"") {
            return Err(format!("HTTP after reconnect failed with status {status}").into());
        }
        println!(
            "reconnect run {}: restart->Connected {:.2}s (down->Connected {:.2}s), slug {} -> {}, tcp_port {}, HTTP after reconnect OK",
            run + 1,
            restart_to_connected,
            down_to_connected,
            old_slug,
            info.slug,
            info.tcp_port.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
        );
        reconnect_runs.push(serde_json::json!({
            "run": run + 1,
            "broker_restart_to_connected_s": restart_to_connected,
            "broker_down_to_connected_s": down_to_connected,
            "http_after_reconnect_status": status,
        }));
    }

    let load_end = load1();
    let broker_stats = stack.broker.as_ref().map(|b| b.stats()).unwrap_or_default();
    stack.stop().await;

    // Medians + thresholds (fixed before measuring; do not lower after).
    let added_p95: Vec<f64> = latency_runs
        .iter()
        .map(|r| r["added_p95_ms"].as_f64().unwrap())
        .collect();
    let added_p50: Vec<f64> = latency_runs
        .iter()
        .map(|r| r["added_p50_ms"].as_f64().unwrap())
        .collect();
    let thr1: Vec<f64> = thr1_runs
        .iter()
        .map(|r| r["mbit_per_s"].as_f64().unwrap())
        .collect();
    let thr100: Vec<f64> = thr100_runs
        .iter()
        .map(|r| r["mbit_per_s"].as_f64().unwrap())
        .collect();
    let fd_deltas: Vec<f64> = churn_runs
        .iter()
        .map(|r| r["fd_delta"].as_i64().unwrap() as f64)
        .collect();
    let rss_deltas: Vec<f64> = churn_runs
        .iter()
        .map(|r| r["rss_delta_kib"].as_i64().unwrap() as f64)
        .collect();
    let reconnect: Vec<f64> = reconnect_runs
        .iter()
        .map(|r| r["broker_restart_to_connected_s"].as_f64().unwrap())
        .collect();

    let med_added_p95 = median(&added_p95);
    let med_thr1 = median(&thr1);
    let med_thr100 = median(&thr100);
    let med_fd_delta = median(&fd_deltas);
    let med_reconnect = median(&reconnect);

    let pass_latency = med_added_p95 <= 5.0;
    let pass_thr1 = med_thr1 >= 200.0;
    let pass_thr100 = med_thr100 >= 500.0;
    let pass_fd = fd_deltas.iter().all(|d| d.abs() <= 5.0);
    let pass_reconnect = med_reconnect <= 10.0;
    let all_pass = pass_latency && pass_thr1 && pass_thr100 && pass_fd && pass_reconnect;

    println!("\n== MEDIANS vs THRESHOLDS (fixed before measuring) ==");
    println!(
        "added HTTP p95 latency: median {:.3} ms (p50 added {:.3} ms)  threshold <= 5 ms   {}",
        med_added_p95,
        median(&added_p50),
        if pass_latency { "PASS" } else { "FAIL" }
    );
    println!(
        "TCP throughput 1 stream: median {:.1} Mbit/s  threshold >= 200   {}",
        med_thr1,
        if pass_thr1 { "PASS" } else { "FAIL" }
    );
    println!(
        "TCP throughput {} streams: median {:.1} Mbit/s  threshold >= 500   {}",
        sizes.thr100_streams,
        med_thr100,
        if pass_thr100 { "PASS" } else { "FAIL" }
    );
    println!(
        "fd delta after {} streams: median {:+.0} (runs {:?})  threshold within +/-5   {}",
        sizes.stream_total,
        med_fd_delta,
        fd_deltas,
        if pass_fd { "PASS" } else { "FAIL" }
    );
    println!(
        "RSS delta after churn: median {:+.0} KiB (runs {:?})",
        median(&rss_deltas),
        rss_deltas
    );
    println!(
        "reconnect broker-restart->Connected: median {:.2} s  threshold <= 10 s   {}",
        med_reconnect,
        if pass_reconnect { "PASS" } else { "FAIL" }
    );
    println!("load1 start={load_start:.2} end={load_end:.2}");
    println!(
        "OVERALL: {}",
        if all_pass {
            "ALL THRESHOLDS PASS"
        } else {
            "THRESHOLD MISS (see above; numbers reported as measured)"
        }
    );

    let report = serde_json::json!({
        "tool": "tunnello-bench",
        "mode": if args.quick { "quick-smoke-not-qc-evidence" } else { "full" },
        "transport": "plain WS loopback dev (no TLS); broker+client+echo in-process",
        "started_unix": started_unix,
        "runs": args.runs,
        "load1_start": load_start,
        "load1_end": load_end,
        "sizes": {
            "latency_requests": sizes.latency_requests,
            "thr1_bytes": sizes.thr1_bytes,
            "thr100_streams": sizes.thr100_streams,
            "thr100_bytes_each": sizes.thr100_bytes_each,
            "stream_total": sizes.stream_total,
            "stream_batch": sizes.stream_batch,
        },
        "latency_http": latency_runs,
        "throughput_1_stream": thr1_runs,
        "throughput_100_streams": thr100_runs,
        "stream_churn": churn_runs,
        "reconnect": reconnect_runs,
        "broker_stats_at_end": {
            "sessions": broker_stats.sessions,
            "streams": broker_stats.streams,
            "bytes_in": broker_stats.bytes_in,
            "bytes_out": broker_stats.bytes_out,
        },
        "medians": {
            "added_p50_ms": median(&added_p50),
            "added_p95_ms": med_added_p95,
            "thr1_mbit_per_s": med_thr1,
            "thr100_mbit_per_s": med_thr100,
            "fd_delta": med_fd_delta,
            "rss_delta_kib": median(&rss_deltas),
            "reconnect_s": med_reconnect,
        },
        "thresholds": {
            "added_p95_ms_max": 5.0,
            "thr1_mbit_per_s_min": 200.0,
            "thr100_mbit_per_s_min": 500.0,
            "fd_delta_abs_max": 5,
            "reconnect_s_max": 10.0,
        },
        "pass": {
            "latency": pass_latency,
            "thr1": pass_thr1,
            "thr100": pass_thr100,
            "fd": pass_fd,
            "reconnect": pass_reconnect,
            "all": all_pass,
        },
    });

    if let Some(path) = &args.json_path {
        std::fs::write(path, serde_json::to_string_pretty(&report)?)?;
        println!("raw JSON written to {path}");
    } else {
        println!("\n{}", serde_json::to_string_pretty(&report)?);
    }

    Ok(if all_pass { 0 } else { 3 })
}
