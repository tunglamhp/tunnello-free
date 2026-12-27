#![forbid(unsafe_code)]

use tunnello_echo::{parse_args, start_echo, HELP};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match parse_args(args) {
        Ok(Some(config)) => config,
        Ok(None) => {
            print!("{HELP}");
            return;
        }
        Err(e) => {
            eprintln!("tunnello-echo: {e}\n\n{HELP}");
            std::process::exit(2);
        }
    };
    let handle = match start_echo(config).await {
        Ok(handle) => handle,
        Err(e) => {
            eprintln!("tunnello-echo: {e}");
            std::process::exit(1);
        }
    };
    println!(
        "tunnello-echo: http http://{} tcp {} (loopback only, Ctrl-C to stop)",
        handle.http_addr, handle.tcp_addr
    );
    let _ = tokio::signal::ctrl_c().await;
    handle.shutdown();
}
