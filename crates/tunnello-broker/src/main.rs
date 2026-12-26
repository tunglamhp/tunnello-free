//! `tunnello-broker` CLI: token store management + serve.
//!
//! Hand-rolled argument parsing (no clap). The raw token is printed exactly
//! once by `token create` and is never accepted on argv anywhere: there is
//! deliberately no `--token` flag (SEC-05). Logs go to stderr and never
//! contain tokens or tunnel content.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

use tunnello_broker::{
    create_token_record_with_expiry, expires_at_from_ttl, load_slug_freeze_file, load_token_store,
    load_token_store_or_empty, now_unix_secs, save_slug_freeze_file, save_token_store,
    slug_freeze_path_for_store, start_broker, upsert_frozen_slug, validate_fixed_slug,
    BrokerConfig, TlsConfig, TokenRecord, TunnelKind, DEFAULT_SLUG_FREEZE,
};

fn usage() -> &'static str {
    "tunnello-broker — WSS tunnel broker (Wave 1)\n\
     \n\
     USAGE:\n\
     \x20 tunnello-broker token create --store <file> [--slug <slug>] [--scope http,tcp]\n\
     \x20     [--ttl <30d|12h|90m|3600s>] [--bandwidth-bps <n>]\n\
     \x20 tunnello-broker token list --store <file>\n\
     \x20 tunnello-broker token revoke --store <file> <id-or-hash>\n\
     \x20 tunnello-broker serve --store <file> [--ws-bind <addr>] [--http-bind <addr>]\n\
     \x20     [--tcp-bind-ip <ip>] [--base-domain <domain>]\n\
     \x20     [--tls-cert <cert.pem> --tls-key <key.pem>] [--allow-plain-dev]\n\
     \x20     [--max-sessions <n>] [--slug-freeze-days <n>]\n\
     \n\
     --ttl sets token expiry (omit for no expiry); expired tokens are refused.\n\
     --bandwidth-bps caps aggregate Data payload both directions per session;\n\
     0 explicitly means unlimited (stored as no cap). A released slug stays\n\
     frozen for --slug-freeze-days (default 30) against other tokens.\n\
     \n\
     The raw token is printed once by `token create`; only its SHA-256 hash is\n\
     stored. Plain WebSocket on a non-loopback bind is refused without TLS\n\
     unless --allow-plain-dev is given (development only, not encrypted)."
}

struct Args {
    positional: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}

fn parse_args(raw: &[String]) -> Result<Args, String> {
    let mut positional = Vec::new();
    let mut flags = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let arg = &raw[i];
        if let Some(flag) = arg.strip_prefix("--") {
            if flag == "allow-plain-dev" || flag == "help" {
                flags.push((flag.to_string(), None));
                i += 1;
            } else {
                let value = raw
                    .get(i + 1)
                    .ok_or_else(|| format!("flag --{flag} needs a value"))?;
                flags.push((flag.to_string(), Some(value.clone())));
                i += 2;
            }
        } else {
            positional.push(arg.clone());
            i += 1;
        }
    }
    Ok(Args { positional, flags })
}

impl Args {
    fn get(&self, name: &str) -> Option<&str> {
        self.flags
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| v.as_deref())
    }
    fn has(&self, name: &str) -> bool {
        self.flags.iter().any(|(n, _)| n == name)
    }
    fn store_path(&self) -> Result<PathBuf, String> {
        self.get("store")
            .map(PathBuf::from)
            .ok_or_else(|| "--store <file> is required".to_string())
    }
}

fn parse_scopes(raw: Option<&str>) -> Result<Vec<TunnelKind>, String> {
    let raw = raw.unwrap_or("http,tcp");
    let mut scopes = Vec::new();
    for part in raw.split(',') {
        let kind = match part.trim() {
            "http" => TunnelKind::Http,
            "tcp" => TunnelKind::Tcp,
            other => {
                return Err(format!(
                    "unknown scope {other:?} (expected http and/or tcp)"
                ))
            }
        };
        if !scopes.contains(&kind) {
            scopes.push(kind);
        }
    }
    if scopes.is_empty() {
        return Err("scope must include at least one of http,tcp".to_string());
    }
    Ok(scopes)
}

/// Parse a TTL like `30d`, `12h`, `90m`, `3600s` or bare seconds.
fn parse_ttl(raw: &str) -> Result<std::time::Duration, String> {
    let (digits, mult) = match raw.chars().last() {
        Some('d') => (&raw[..raw.len() - 1], 86_400u64),
        Some('h') => (&raw[..raw.len() - 1], 3_600),
        Some('m') => (&raw[..raw.len() - 1], 60),
        Some('s') => (&raw[..raw.len() - 1], 1),
        _ => (raw, 1),
    };
    let value: u64 = digits
        .parse()
        .map_err(|_| format!("invalid --ttl {raw:?} (expected e.g. 30d, 12h, 90m, 3600s)"))?;
    let secs = value
        .checked_mul(mult)
        .ok_or_else(|| format!("--ttl {raw:?} is too large"))?;
    if secs == 0 {
        return Err("--ttl must be > 0 (omit --ttl for a token without expiry)".to_string());
    }
    Ok(std::time::Duration::from_secs(secs))
}

/// Parse `--bandwidth-bps`: 0 explicitly means unlimited (stored as `None`);
/// any positive value is the aggregate both-directions cap.
fn parse_bandwidth_bps(raw: Option<&str>) -> Result<Option<u64>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let bps: u64 = v.parse().map_err(|_| {
                format!("invalid --bandwidth-bps {v:?} (expected bits per second, 0 = unlimited)")
            })?;
            Ok(if bps == 0 { None } else { Some(bps) })
        }
    }
}

fn token_create(args: &Args) -> Result<(), String> {
    let store = args.store_path()?;
    let slug = args.get("slug").map(|s| s.to_string());
    if let Some(slug) = &slug {
        validate_fixed_slug(slug).map_err(|e| e.to_string())?;
    }
    let scopes = parse_scopes(args.get("scope"))?;
    let expires_at = match args.get("ttl") {
        Some(raw) => {
            Some(expires_at_from_ttl(now_unix_secs(), parse_ttl(raw)?).map_err(|e| e.to_string())?)
        }
        None => None,
    };
    let bandwidth_bps = parse_bandwidth_bps(args.get("bandwidth-bps"))?;
    let mut records = load_token_store_or_empty(&store).map_err(|e| e.to_string())?;
    if let Some(slug) = &slug {
        if records.iter().any(|r| r.slug.as_deref() == Some(slug)) {
            return Err(format!("slug {slug:?} is already assigned to a token"));
        }
        // A slug frozen after release (SEC-10) cannot be re-issued to a new
        // token until the freeze expires.
        let freeze_path = slug_freeze_path_for_store(&store);
        let frozen = load_slug_freeze_file(&freeze_path).map_err(|e| e.to_string())?;
        let now = now_unix_secs();
        if let Some(entry) = frozen
            .iter()
            .find(|f| &f.slug == slug && f.frozen_until_unix > now)
        {
            return Err(format!(
                "slug {slug:?} is frozen until unix {} after release (SEC-10);                  wait for the freeze to expire or remove its entry from {}",
                entry.frozen_until_unix,
                freeze_path.display()
            ));
        }
    }
    // Unique id (collision is astronomically unlikely; retry anyway).
    let (mut record, token) = loop {
        let (record, token) =
            create_token_record_with_expiry(slug.clone(), scopes.clone(), expires_at)
                .map_err(|e| e.to_string())?;
        if records.iter().all(|r| r.id != record.id) {
            break (record, token);
        }
    };
    record.limits.bandwidth_bps = bandwidth_bps;
    eprintln!(
        "tunnello-broker: created token id {} slug {} scope {:?} expires_at {} bandwidth_bps {}",
        record.id,
        record.slug.as_deref().unwrap_or("(random per session)"),
        record.scopes,
        record
            .expires_at
            .map(|e| e.to_string())
            .unwrap_or_else(|| "never".to_string()),
        record
            .limits
            .bandwidth_bps
            .map(|b| b.to_string())
            .unwrap_or_else(|| "unlimited".to_string())
    );
    records.push(record);
    save_token_store(&store, &records).map_err(|e| e.to_string())?;
    // The raw token, exactly once, on stdout. Nothing else goes to stdout.
    println!("{}", token.as_str());
    Ok(())
}

fn token_list(args: &Args) -> Result<(), String> {
    let store = args.store_path()?;
    let records = load_token_store(&store).map_err(|e| e.to_string())?;
    for record in &records {
        let hash_prefix: String = record.token_hash.chars().take(8).collect();
        let scopes: Vec<&str> = record
            .scopes
            .iter()
            .map(|k| match k {
                TunnelKind::Http => "http",
                TunnelKind::Tcp => "tcp",
            })
            .collect();
        println!(
            "{}\tslug={}\tscope={}\tstatus={}\texpires_at={}\tbandwidth_bps={}\thash={}…",
            record.id,
            record.slug.as_deref().unwrap_or("-"),
            scopes.join(","),
            record.status_at(now_unix_secs()),
            record
                .expires_at
                .map(|e| e.to_string())
                .unwrap_or_else(|| "never".to_string()),
            record
                .limits
                .bandwidth_bps
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unlimited".to_string()),
            hash_prefix
        );
    }
    eprintln!("tunnello-broker: {} token(s)", records.len());
    Ok(())
}

fn token_revoke(args: &Args) -> Result<(), String> {
    let store = args.store_path()?;
    let target = args
        .positional
        .first()
        .ok_or_else(|| "token revoke needs an <id-or-hash>".to_string())?;
    let mut records: Vec<TokenRecord> = load_token_store(&store).map_err(|e| e.to_string())?;
    let revoked: Vec<TokenRecord> = records
        .iter()
        .filter(|r| &r.id == target || &r.token_hash == target)
        .cloned()
        .collect();
    if revoked.is_empty() {
        return Err(format!("no token with id or hash {target:?}"));
    }
    records.retain(|r| &r.id != target && &r.token_hash != target);
    save_token_store(&store, &records).map_err(|e| e.to_string())?;
    // Freeze any fixed slug the revoked token held (SEC-10), so it cannot
    // be re-issued to a different token during the freeze period.
    let now = now_unix_secs();
    let freeze_secs = match args.get("slug-freeze-days") {
        Some(v) => v
            .parse::<u64>()
            .map_err(|e| format!("invalid --slug-freeze-days {v:?}: {e}"))?
            .checked_mul(86_400)
            .ok_or_else(|| format!("--slug-freeze-days {v:?} is too large"))?,
        None => DEFAULT_SLUG_FREEZE.as_secs(),
    };
    let freeze_path = slug_freeze_path_for_store(&store);
    let mut frozen = load_slug_freeze_file(&freeze_path).map_err(|e| e.to_string())?;
    let mut froze_any = false;
    for record in &revoked {
        if let Some(slug) = &record.slug {
            upsert_frozen_slug(
                &mut frozen,
                slug,
                &record.token_hash,
                now.saturating_add(freeze_secs as i64),
                now,
            );
            froze_any = true;
        }
    }
    if froze_any {
        save_slug_freeze_file(&freeze_path, &frozen).map_err(|e| e.to_string())?;
    }
    eprintln!(
        "tunnello-broker: revoked token {target}; a running broker picks this up on its next \
         store reload (<=0.5s) and closes live sessions"
    );
    Ok(())
}

async fn serve(args: &Args) -> Result<(), String> {
    let store = args.store_path()?;
    let tokens = load_token_store(&store).map_err(|e| e.to_string())?;
    if tokens.is_empty() {
        return Err(
            "token store is empty; create a token first (broker refuses anonymous tunnels)"
                .to_string(),
        );
    }
    let mut config = BrokerConfig {
        tokens,
        ..BrokerConfig::default()
    };
    if let Some(v) = args.get("ws-bind") {
        config.ws_bind = v
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid --ws-bind {v:?}: {e}"))?;
    } else {
        config.ws_bind = "127.0.0.1:8443".parse().unwrap();
    }
    if let Some(v) = args.get("http-bind") {
        config.http_bind = v
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid --http-bind {v:?}: {e}"))?;
    } else {
        config.http_bind = "127.0.0.1:8080".parse().unwrap();
    }
    if let Some(v) = args.get("tcp-bind-ip") {
        config.tcp_bind_ip = v
            .parse::<IpAddr>()
            .map_err(|e| format!("invalid --tcp-bind-ip {v:?}: {e}"))?;
    }
    if let Some(v) = args.get("base-domain") {
        config.base_domain = v.to_string();
    }
    match (args.get("tls-cert"), args.get("tls-key")) {
        (Some(cert), Some(key)) => {
            config.tls = Some(TlsConfig {
                cert_pem: PathBuf::from(cert),
                key_pem: PathBuf::from(key),
            });
        }
        (None, None) => {}
        _ => return Err("--tls-cert and --tls-key must be given together".to_string()),
    }
    config.allow_plain_dev = args.has("allow-plain-dev");
    if let Some(v) = args.get("max-sessions") {
        config.max_sessions = v
            .parse::<usize>()
            .map_err(|e| format!("invalid --max-sessions {v:?}: {e}"))?;
    }
    if let Some(v) = args.get("slug-freeze-days") {
        let days: u64 = v
            .parse()
            .map_err(|e| format!("invalid --slug-freeze-days {v:?}: {e}"))?;
        config.slug_freeze = std::time::Duration::from_secs(
            days.checked_mul(86_400)
                .ok_or_else(|| format!("--slug-freeze-days {v:?} is too large"))?,
        );
    }
    // Persist slug freezes next to the token store so they survive restarts.
    config.slug_freeze_file = Some(slug_freeze_path_for_store(&store));

    let broker = start_broker(config).await.map_err(|e| e.to_string())?;
    eprintln!(
        "tunnello-broker: ws={} http={} (Ctrl-C to stop)",
        broker.ws_addr(),
        broker.http_addr()
    );
    // Poll the store file so `token create/revoke` against a running broker
    // takes effect promptly (revocation closes live sessions, SEC-04).
    let mut last_store = std::fs::read_to_string(&store).unwrap_or_default();
    loop {
        tokio::select! {
            r = tokio::signal::ctrl_c() => {
                r.map_err(|e| format!("signal error: {e}"))?;
                break;
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {
                if let Ok(current) = std::fs::read_to_string(&store) {
                    if current != last_store {
                        last_store = current;
                        match load_token_store(&store) {
                            Ok(records) => {
                                eprintln!("tunnello-broker: token store reloaded ({} token(s))", records.len());
                                broker.replace_tokens(records);
                            }
                            Err(e) => eprintln!("tunnello-broker: token store reload failed, keeping previous set: {e}"),
                        }
                    }
                }
            }
        }
    }
    eprintln!("tunnello-broker: shutting down");
    broker.shutdown().await;
    Ok(())
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() || raw.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!("{}", usage());
        return if raw.is_empty() {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }
    let result: Result<(), String> = match raw[0].as_str() {
        "token" => {
            if raw.len() < 2 {
                Err("token subcommand required: create|list|revoke".to_string())
            } else {
                match parse_args(&raw[2..]) {
                    Ok(args) => match raw[1].as_str() {
                        "create" => token_create(&args),
                        "list" => token_list(&args),
                        "revoke" => token_revoke(&args),
                        other => Err(format!("unknown token subcommand {other:?}")),
                    },
                    Err(e) => Err(e),
                }
            }
        }
        "serve" => match parse_args(&raw[1..]) {
            Ok(args) => {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build();
                match runtime {
                    Ok(rt) => rt.block_on(serve(&args)),
                    Err(e) => Err(format!("cannot start runtime: {e}")),
                }
            }
            Err(e) => Err(e),
        },
        other => Err(format!("unknown command {other:?}\n\n{}", usage())),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tunnello-broker: error: {e}");
            ExitCode::from(1)
        }
    }
}
