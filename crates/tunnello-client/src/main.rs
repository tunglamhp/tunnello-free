#![forbid(unsafe_code)]

use std::io::{BufRead, IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use tunnello_client::connect::{
    ask_confirm, default_config_path, load_config, mint_code, now_unix, parse_connect_input,
    save_config, ConnectBundle, InstanceLock, CODE_HELP, CONNECT_HELP, DEFAULT_CODE_TTL_HOURS,
};
use tunnello_client::doctor::{run_doctor_cli, Check, DoctorOptions, Fix, Status, DOCTOR_HELP};
use tunnello_client::{
    connect_once, load_token, parse_args, run_client, run_client_with_events, CancellationToken,
    CliAction, ClientError, ClientEvent, HELP, MAX_TOKEN_FILE_BYTES,
};

/// Token from stdin, bounded like the token file (lab.17
/// lane A): at most `MAX_TOKEN_FILE_BYTES + 1` bytes are read;
/// oversize/empty/unreadable all return `None` for the caller
/// to report with its fixed message (no content echoed).
fn read_token_stdin() -> Option<String> {
    let mut raw = String::new();
    std::io::stdin()
        .take(MAX_TOKEN_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_TOKEN_FILE_BYTES || raw.trim().is_empty() {
        return None;
    }
    Some(raw)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Phase 3 two-touch subcommands; the legacy flag form below is
    // unchanged for existing scripts.
    match args.first().map(String::as_str) {
        Some("connect") => std::process::exit(cmd_connect(&args[1..]).await),
        Some("doctor") => std::process::exit(cmd_doctor(&args[1..]).await),
        Some("code") => std::process::exit(cmd_code(&args[1..])),
        _ => {}
    }
    let cli = match parse_args(args) {
        Ok(CliAction::Help) => {
            print!("{HELP}");
            println!(
                "\nLệnh mới (kết nối 2 chạm): `tunnello-client connect`, \
                      kiểm tra/sửa lỗi: `tunnello-client doctor`, \
                      tạo mã cho người dùng: `tunnello-client code`."
            );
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
    spawn_ctrl_c(shutdown.clone());
    match run_client(config, shutdown).await {
        Ok(()) => {}
        Err(e) => {
            eprintln!("tunnello-client: {e}");
            std::process::exit(e.exit_code());
        }
    }
}

fn spawn_ctrl_c(shutdown: CancellationToken) {
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        eprintln!("tunnello-client: shutting down");
        shutdown.cancel();
    });
}

/// Split `--flag value` / `--flag=value`; returns (flag, inline value).
fn split_flag(arg: &str) -> (String, Option<String>) {
    match arg.split_once('=') {
        Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
        _ => (arg.to_string(), None),
    }
}

/// Duplicate-flag guard (lab.20 lane C): returns false when `flag`
/// was already seen. Repeatable flags are exempted by the caller.
fn first_seen(seen: &mut Vec<String>, flag: &str) -> bool {
    if seen.iter().any(|f| f == flag) {
        false
    } else {
        seen.push(flag.to_string());
        true
    }
}

fn take_value(
    iter: &mut std::slice::Iter<'_, String>,
    flag: &str,
    inline: Option<String>,
) -> Result<String, String> {
    match inline {
        Some(v) => Ok(v),
        None => iter
            .next()
            .cloned()
            .ok_or_else(|| format!("{flag} cần một giá trị")),
    }
}

// ---------------------------------------------------------------- connect

async fn cmd_connect(args: &[String]) -> i32 {
    let mut config_path = default_config_path();
    let mut yes = false;
    let mut dry_run = false;
    let mut code_arg: Option<String> = None;
    let mut iter = args.iter();
    let mut seen: Vec<String> = Vec::new();
    while let Some(arg) = iter.next() {
        let (flag, inline) = split_flag(arg);
        if !matches!(flag.as_str(), "-h" | "--help") && !first_seen(&mut seen, &flag) {
            eprintln!("tunnello-client connect: cờ {flag} lặp lại (xem --help)");
            return 2;
        }
        if matches!(flag.as_str(), "--yes" | "--dry-run") && inline.is_some() {
            eprintln!("tunnello-client connect: cờ {flag} không nhận giá trị (xem --help)");
            return 2;
        }
        match flag.as_str() {
            "-h" | "--help" => {
                print!("{CONNECT_HELP}");
                return 0;
            }
            "--yes" => yes = true,
            "--dry-run" => dry_run = true,
            "--config" => match take_value(&mut iter, &flag, inline) {
                Ok(v) => config_path = PathBuf::from(v),
                Err(e) => {
                    eprintln!("tunnello-client connect: {e}\n\n{CONNECT_HELP}");
                    return 2;
                }
            },
            other if !other.starts_with('-') && code_arg.is_none() => {
                code_arg = Some(other.to_string());
            }
            other => {
                eprintln!(
                    "tunnello-client connect: tham số lạ {other} (xem --help)\n\n{CONNECT_HELP}"
                );
                return 2;
            }
        }
    }

    // Resolve the saved config: explicit code > env code > saved file >
    // paste prompt. Touch 1 is the code/link; touch 2 is confirmation.
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let saved = if let Some(code) = code_arg {
        eprintln!(
            "CẢNH BÁO: mã trên dòng lệnh nằm trong lịch sử shell và `ps`. \
             Lần sau hãy chạy `tunnello-client connect` rồi dán mã khi được hỏi."
        );
        match confirm_and_save(&code, &config_path, yes, &mut input) {
            Ok(s) => s,
            Err(code) => return code,
        }
    } else if let Ok(code) = std::env::var("TUNNELLO_CONNECT_CODE") {
        if code.trim().is_empty() {
            eprintln!("tunnello-client connect: TUNNELLO_CONNECT_CODE trống");
            return 2;
        }
        match confirm_and_save(&code, &config_path, yes, &mut input) {
            Ok(s) => s,
            Err(code) => return code,
        }
    } else if config_path.exists() {
        match load_config(&config_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("tunnello-client connect: {e}");
                return 2;
            }
        }
    } else {
        // First run, no saved config: one paste, then confirmation.
        eprint!("Dán mã kết nối (tnlc1.…) hoặc link người vận hành gửi, rồi Enter: ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        // Bounded paste read (lab.17 lane A): a connect code is
        // a few hundred bytes; never buffer an unbounded line.
        if input
            .by_ref()
            .take(MAX_TOKEN_FILE_BYTES + 1)
            .read_line(&mut line)
            .unwrap_or(0)
            == 0
            || line.trim().is_empty()
            || line.len() as u64 > MAX_TOKEN_FILE_BYTES
        {
            eprintln!(
                "tunnello-client connect: chưa có mã và chưa có cấu hình đã lưu. \
                 Xin mã từ người vận hành (lệnh `tunnello-client code` phía họ)."
            );
            return 2;
        }
        match confirm_and_save(line.trim(), &config_path, yes, &mut input) {
            Ok(s) => s,
            Err(code) => return code,
        }
    };

    let config = match saved.to_client_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("tunnello-client connect: {e}");
            eprintln!("Chạy `tunnello-client doctor` để kiểm tra/sửa.");
            return e.exit_code();
        }
    };
    if dry_run {
        println!("Đã kiểm tra và lưu cấu hình tại {}", config_path.display());
        print!("{}", saved.summary());
        println!("--dry-run: chưa kết nối.");
        return 0;
    }
    let _lock = match InstanceLock::acquire(&config_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("tunnello-client connect: {e}");
            return 2;
        }
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<ClientEvent>();
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            match event {
                ClientEvent::Connected(info) => {
                    println!(
                        "Đã kết nối: {} (slug {}, broker {})",
                        info.hostname, info.slug, info.server_url
                    );
                    if let Some(port) = info.tcp_port {
                        println!("Cổng TCP công khai: {port}");
                    }
                    if let Some(port) = info.udp_port {
                        println!("Cổng UDP công khai: {port}");
                    }
                    println!("Giữ cửa sổ này mở; Ctrl-C để dừng.");
                }
                ClientEvent::Disconnected { reason } => {
                    eprintln!("Mất kết nối: {reason}");
                }
                ClientEvent::Reconnecting { attempt, delay } => {
                    eprintln!(
                        "Đang nối lại (lần {attempt}, chờ {:.1}s)…",
                        delay.as_secs_f64()
                    );
                }
            }
        }
    });
    let shutdown = CancellationToken::new();
    spawn_ctrl_c(shutdown.clone());
    match run_client_with_events(config, shutdown, Some(tx)).await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("tunnello-client connect: {e}");
            if matches!(e, ClientError::Auth(_)) {
                eprintln!(
                    "Token có thể đã hết hạn/bị thu hồi. Xin token hoặc mã mới từ \
                     người vận hành, rồi `tunnello-client doctor --fix --token-stdin` \
                     hoặc dán mã mới bằng `tunnello-client connect <mã>`."
                );
            }
            e.exit_code()
        }
    }
}

/// Parse + validate a code, show the summary, confirm (touch 2), save.
/// Returns the saved config or a process exit code.
fn confirm_and_save(
    code: &str,
    config_path: &std::path::Path,
    yes: bool,
    input: &mut dyn BufRead,
) -> Result<tunnello_client::connect::SavedConfig, i32> {
    let saved = parse_connect_input(code)
        .and_then(|b| b.into_saved(now_unix()))
        .map_err(|e| {
            eprintln!("tunnello-client connect: {e}");
            2
        })?;
    println!("Sắp kết nối với cấu hình sau:");
    print!("{}", saved.summary());
    if !yes {
        if !std::io::stdin().is_terminal() {
            eprintln!(
                "tunnello-client connect: cần xác nhận tương tác, hoặc thêm --yes \
                 nếu đây là tự động hoá đã được duyệt."
            );
            return Err(2);
        }
        let mut out = std::io::stdout();
        if !ask_confirm(input, &mut out, "Xác nhận kết nối và lưu cấu hình này?") {
            eprintln!("Đã huỷ, chưa lưu và chưa kết nối.");
            return Err(1);
        }
    }
    match save_config(config_path, &saved) {
        Ok(outcome) => {
            println!("Đã lưu cấu hình tại {} (quyền 600).", config_path.display());
            if let Some(bak) = outcome.backup {
                println!("Bản cũ sao lưu tại {} để rollback.", bak.display());
            }
            Ok(saved)
        }
        Err(e) => {
            eprintln!("tunnello-client connect: {e}");
            Err(2)
        }
    }
}

// ----------------------------------------------------------------- doctor

async fn cmd_doctor(args: &[String]) -> i32 {
    let mut config_path = default_config_path();
    let mut fix = false;
    let mut yes = false;
    let mut online = false;
    let mut token_stdin = false;
    let mut opts = DoctorOptions {
        probe_targets: true,
        now_unix: now_unix(),
        connect_code: std::env::var("TUNNELLO_CONNECT_CODE")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        ..DoctorOptions::default()
    };
    let mut iter = args.iter();
    let mut seen: Vec<String> = Vec::new();
    while let Some(arg) = iter.next() {
        let (flag, inline) = split_flag(arg);
        if !matches!(flag.as_str(), "-h" | "--help") && !first_seen(&mut seen, &flag) {
            eprintln!("tunnello-client doctor: cờ {flag} lặp lại (xem --help)");
            return 2;
        }
        if matches!(
            flag.as_str(),
            "--fix" | "--yes" | "--online" | "--token-stdin"
        ) && inline.is_some()
        {
            eprintln!("tunnello-client doctor: cờ {flag} không nhận giá trị (xem --help)");
            return 2;
        }
        let value =
            |iter: &mut std::slice::Iter<'_, String>| take_value(iter, &flag, inline.clone());
        match flag.as_str() {
            "-h" | "--help" => {
                print!("{DOCTOR_HELP}");
                return 0;
            }
            "--fix" => fix = true,
            "--yes" => yes = true,
            "--online" => online = true,
            "--token-stdin" => token_stdin = true,
            "--config" => match value(&mut iter) {
                Ok(v) => config_path = PathBuf::from(v),
                Err(e) => {
                    eprintln!("tunnello-client doctor: {e}");
                    return 2;
                }
            },
            "--http-target" | "--tcp-target" | "--udp-target" => {
                let raw = match value(&mut iter) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("tunnello-client doctor: {e}");
                        return 2;
                    }
                };
                match raw.parse::<SocketAddr>() {
                    Ok(addr) => match flag.as_str() {
                        "--http-target" => opts.new_http_target = Some(addr),
                        "--tcp-target" => opts.new_tcp_target = Some(addr),
                        _ => opts.new_udp_target = Some(addr),
                    },
                    Err(_) => {
                        eprintln!("tunnello-client doctor: {flag} cần ip:port, nhận {raw:?}");
                        return 2;
                    }
                }
            }
            other => {
                eprintln!("tunnello-client doctor: tham số lạ {other} (xem --help)");
                return 2;
            }
        }
    }
    if token_stdin {
        let Some(raw) = read_token_stdin() else {
            eprintln!("tunnello-client doctor: không đọc được token từ stdin");
            return 2;
        };
        opts.new_token = Some(raw.trim().to_string());
    }

    let online_check = if online {
        Some(probe_online(&config_path, opts.new_token.is_some()).await)
    } else {
        None
    };
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut out = std::io::stdout();
    // When the token came from stdin there is nothing left to confirm
    // with interactively; require --yes for --fix in that combination.
    if fix && token_stdin && !yes && !std::io::stdin().is_terminal() {
        eprintln!(
            "tunnello-client doctor: --fix cùng --token-stdin cần thêm --yes \
             (stdin đã dùng cho token, không còn kênh xác nhận)."
        );
        return 2;
    }
    run_doctor_cli(
        &config_path,
        fix,
        yes,
        &opts,
        online_check,
        &mut input,
        &mut out,
    )
}

/// One real session attempt against the broker: proves whether the token
/// is still accepted. Connects, waits for the session, disconnects.
/// Side effect is one short-lived session/slug claim, stated in help.
async fn probe_online(config_path: &std::path::Path, has_replacement: bool) -> Check {
    let saved = match load_config(config_path) {
        Ok(s) => s,
        Err(e) => {
            return Check {
                id: "online",
                status: Status::Fail,
                detail: format!("không kiểm tra online được: {e}"),
                fix: None,
            }
        }
    };
    let config = match saved.to_client_config() {
        Ok(c) => c,
        Err(e) => {
            return Check {
                id: "online",
                status: Status::Fail,
                detail: format!("không kiểm tra online được: {e}"),
                fix: None,
            }
        }
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<ClientEvent>();
    let shutdown = CancellationToken::new();
    let task_shutdown = shutdown.clone();
    let mut task =
        tokio::spawn(async move { connect_once(&config, task_shutdown, Some(tx)).await });
    let outcome = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            tokio::select! {
                event = rx.recv() => {
                    if let Some(ClientEvent::Connected(info)) = event {
                        return Ok(info.hostname);
                    }
                }
                joined = &mut task => {
                    return match joined {
                        Ok(Ok(info)) => Ok(info.hostname),
                        Ok(Err(e)) => Err(e),
                        Err(_) => Err(ClientError::Transient("probe task failed".into())),
                    };
                }
            }
        }
    })
    .await;
    shutdown.cancel();
    match outcome {
        Ok(Ok(hostname)) => Check {
            id: "online",
            status: Status::Pass,
            detail: format!("broker chấp nhận token (phiên thử tới {hostname} đã đóng)"),
            fix: None,
        },
        Ok(Err(ClientError::Auth(msg))) => Check {
            id: "online",
            status: Status::Fail,
            detail: format!(
                "broker từ chối token ({msg}) — token đã hết hạn, bị thu hồi hoặc sai. \
                 Xin token/mã mới từ người vận hành; doctor không tự cấp được token."
            ),
            fix: if has_replacement {
                Some(Fix::ReplaceToken)
            } else {
                None
            },
        },
        Ok(Err(e)) => Check {
            id: "online",
            status: Status::Warn,
            detail: format!("chưa kết luận được về token: {e}"),
            fix: None,
        },
        Err(_) => Check {
            id: "online",
            status: Status::Warn,
            detail: "hết 8 giây chờ broker — mạng/broker chậm, chưa kết luận về token".into(),
            fix: None,
        },
    }
}

// ------------------------------------------------------------------- code

fn cmd_code(args: &[String]) -> i32 {
    let mut server: Option<String> = None;
    let mut fallback: Vec<String> = Vec::new();
    let mut http: Option<String> = None;
    let mut tcp: Option<String> = None;
    let mut udp: Option<String> = None;
    let mut allow_private = false;
    let mut ttl_hours = DEFAULT_CODE_TTL_HOURS;
    let mut as_link = false;
    let mut token_stdin = false;
    let mut iter = args.iter();
    let mut seen: Vec<String> = Vec::new();
    while let Some(arg) = iter.next() {
        let (flag, inline) = split_flag(arg);
        if !matches!(flag.as_str(), "-h" | "--help" | "--fallback-server")
            && !first_seen(&mut seen, &flag)
        {
            eprintln!("tunnello-client code: cờ {flag} lặp lại (xem --help)");
            return 2;
        }
        if matches!(
            flag.as_str(),
            "--allow-private-target" | "--link" | "--token-stdin"
        ) && inline.is_some()
        {
            eprintln!("tunnello-client code: cờ {flag} không nhận giá trị (xem --help)");
            return 2;
        }
        let value =
            |iter: &mut std::slice::Iter<'_, String>| take_value(iter, &flag, inline.clone());
        match flag.as_str() {
            "-h" | "--help" => {
                print!("{CODE_HELP}");
                return 0;
            }
            "--allow-private-target" => allow_private = true,
            "--link" => as_link = true,
            "--token-stdin" => token_stdin = true,
            "--server" | "--fallback-server" | "--http-target" | "--tcp-target"
            | "--udp-target" | "--ttl-hours" => {
                let raw = match value(&mut iter) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("tunnello-client code: {e}");
                        return 2;
                    }
                };
                match flag.as_str() {
                    "--server" => server = Some(raw),
                    "--fallback-server" => fallback.push(raw),
                    "--http-target" => http = Some(raw),
                    "--tcp-target" => tcp = Some(raw),
                    "--udp-target" => udp = Some(raw),
                    "--ttl-hours" => match raw.parse::<u64>() {
                        Ok(n) if (1..=720).contains(&n) => ttl_hours = n,
                        _ => {
                            eprintln!(
                                "tunnello-client code: --ttl-hours cần số 1..=720, nhận {raw:?}"
                            );
                            return 2;
                        }
                    },
                    _ => unreachable!(),
                }
            }
            other => {
                eprintln!("tunnello-client code: tham số lạ {other} (xem --help)");
                return 2;
            }
        }
    }
    let Some(server) = server else {
        eprintln!("tunnello-client code: thiếu --server wss://host\n\n{CODE_HELP}");
        return 2;
    };
    if http.is_none() && tcp.is_none() && udp.is_none() {
        eprintln!(
            "tunnello-client code: cần ít nhất một trong --http-target / --tcp-target / --udp-target"
        );
        return 2;
    }
    if !token_stdin {
        eprintln!(
            "tunnello-client code: token chỉ đọc từ stdin (--token-stdin), \
             không bao giờ qua dòng lệnh"
        );
        return 2;
    }
    let Some(raw_token) = read_token_stdin() else {
        eprintln!("tunnello-client code: không đọc được token từ stdin");
        return 2;
    };
    let bundle = ConnectBundle {
        v: 1,
        server,
        fallback,
        http,
        tcp,
        udp,
        allow_private,
        token: raw_token.trim().to_string(),
        exp: Some(now_unix() + ttl_hours * 3600),
    };
    match mint_code(&bundle, as_link) {
        Ok(code) => {
            eprintln!(
                "Mã dưới đây chứa token (ngang mật khẩu), hạn {ttl_hours} giờ. \
                 Gửi qua kênh riêng tư; hết hạn mã không thu hồi token ở broker."
            );
            println!("{code}");
            0
        }
        Err(e) => {
            eprintln!("tunnello-client code: {e}");
            2
        }
    }
}
