//! Memory-budget full-load harness (QC Wave 4 M2, lab.4).
//!
//! Server and load clients run as separate processes so the server
//! RSS sampled from /proc/<pid>/status contains no client buffers.
//!
//! Modes:
//!   server
//!       Spawn the echo server with the default policy (Retry on,
//!       MAX_CONNECTIONS cap, budgeted windows). Prints
//!       "READY <addr> <cert_hex> budget=<bytes> ceiling=<bytes>".
//!   halfopen <addr> <cert_hex> <conns> <hold_secs>
//!       Complete the handshake on <conns> connections but never
//!       authenticate (server frees each permit at the auth timeout,
//!       so sample RSS within that window). Prints READY when all
//!       handshakes are done, then holds.
//!   fullload <addr> <cert_hex> <conns> <streams_per_conn> <hold_secs>
//!       Authenticate <conns> connections, open streams and write
//!       without ever reading the echo, filling the server receive
//!       window, send window and echo buffers. Prints READY once
//!       writers are running, then holds.
//!   streams <addr> <cert_hex> <conns> <streams_per_conn> <hold_secs>
//!       Authenticate and open the maximum stream count per
//!       connection, sending one byte on each, to materialise
//!       per-stream state. Prints READY, then holds.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tunnello_quic_proto::{
    connect_client, hash_token_hex, make_client_config, memory_budget_bytes, spawn_server,
    BoxError, RateLimiter, ServerPolicy, MEMORY_BUDGET_CEILING_BYTES,
};

const TOKEN: &str = "tnl_mem-budget-load-not-a-real-credential";

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("cert hex"))
        .collect()
}

async fn hold(secs: u64) {
    println!("READY");
    tokio::time::sleep(Duration::from_secs(secs)).await;
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("server") => {
            let limiter = Arc::new(RateLimiter::new(100_000.0, 100_000.0));
            let server = spawn_server(
                "127.0.0.1:0".parse()?,
                hash_token_hex(TOKEN),
                ServerPolicy::default(),
                limiter,
            )?;
            println!(
                "READY {} {} budget={} ceiling={}",
                server.addr,
                to_hex(&server.cert_der),
                memory_budget_bytes(),
                MEMORY_BUDGET_CEILING_BYTES
            );
            tokio::time::sleep(Duration::from_secs(3600)).await;
            server.shutdown();
        }
        Some("halfopen") => {
            let addr: SocketAddr = args[2].parse()?;
            let cert = from_hex(&args[3]);
            let conns: usize = args[4].parse()?;
            let hold_secs: u64 = args[5].parse()?;
            let mut held = Vec::new();
            for _ in 0..conns {
                let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
                endpoint.set_default_client_config(make_client_config(&cert)?);
                let conn = endpoint.connect(addr, "localhost")?.await?;
                held.push((endpoint, conn));
            }
            println!("halfopen conns={}", held.len());
            hold(hold_secs).await;
        }
        Some("fullload") => {
            let addr: SocketAddr = args[2].parse()?;
            let cert = from_hex(&args[3]);
            let conns: usize = args[4].parse()?;
            let streams: usize = args[5].parse()?;
            let hold_secs: u64 = args[6].parse()?;
            let mut held_recvs = Vec::new();
            let mut held_clients = Vec::new();
            for _ in 0..conns {
                let client = connect_client(addr, &cert, TOKEN).await?;
                for _ in 0..streams {
                    let (mut send, recv) = client.conn.open_bi().await?;
                    // Write far more than every window combined and
                    // never read the echo: server receive window,
                    // send window and echo buffers all fill and block.
                    tokio::spawn(async move {
                        let chunk = vec![0x5au8; 64 * 1024];
                        for _ in 0..128 {
                            if send.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                        let _ = send.finish();
                    });
                    // Keep the receive half alive without reading it.
                    held_recvs.push(recv);
                }
                held_clients.push(client);
            }
            println!("fullload conns={conns} streams_per_conn={streams}");
            // Give writers time to fill every window before READY.
            tokio::time::sleep(Duration::from_secs(2)).await;
            hold(hold_secs).await;
        }
        Some("streams") => {
            let addr: SocketAddr = args[2].parse()?;
            let cert = from_hex(&args[3]);
            let conns: usize = args[4].parse()?;
            let streams: usize = args[5].parse()?;
            let hold_secs: u64 = args[6].parse()?;
            let mut clients = Vec::new();
            for _ in 0..conns {
                let client = connect_client(addr, &cert, TOKEN).await?;
                let mut opened = Vec::new();
                for _ in 0..streams {
                    let (mut send, recv) = client.conn.open_bi().await?;
                    send.write_all(b"x").await?;
                    opened.push((send, recv));
                }
                clients.push((client, opened));
            }
            println!("streams conns={conns} streams_per_conn={streams}");
            tokio::time::sleep(Duration::from_secs(2)).await;
            hold(hold_secs).await;
        }
        _ => {
            eprintln!("usage: mem_budget_load server|halfopen|fullload|streams ...");
            std::process::exit(2);
        }
    }
    Ok(())
}
