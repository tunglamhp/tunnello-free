use tunnello_client::{load_token, parse_args, run_client, CancellationToken, CliAction, HELP};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_args(args) {
        Ok(CliAction::Help) => {
            print!("{HELP}");
            return;
        }
        Ok(CliAction::Run(cli)) => *cli,
        Err(e) => {
            eprintln!("tunnello-client: {e}\n\n{HELP}");
            std::process::exit(2);
        }
    };
    let token = match load_token(&cli.token_source) {
        Ok(token) => token,
        Err(e) => {
            eprintln!("tunnello-client: {e}");
            std::process::exit(2);
        }
    };
    let config = cli.into_config(token);
    let shutdown = CancellationToken::new();
    let signal_shutdown = shutdown.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        eprintln!("tunnello-client: shutting down");
        signal_shutdown.cancel();
    });
    match run_client(config, shutdown).await {
        Ok(()) => {}
        Err(e) => {
            eprintln!("tunnello-client: {e}");
            std::process::exit(e.exit_code());
        }
    }
}
