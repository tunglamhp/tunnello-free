//! `tunnello-acme` — separate-privilege ACME DNS-01 wildcard manager.
//! This binary is the only process that sees the DNS token; the broker never
//! does. Secrets come from env vars or 0600 files, never argv.
//!
//! Exit codes: 0 ok · 1 unhealthy/failed · 2 usage/config error ·
//! 3 renewal failed but existing certificate still valid (alert, no outage).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use tunnello_acme::cert::now_unix;
use tunnello_acme::dns::ChallengeGuard;
use tunnello_acme::doctor::{doctor_check, DoctorInputs};
use tunnello_acme::driver::InstantAcmeDriver;
use tunnello_acme::error::AcmeError;
use tunnello_acme::hook::{CommandHook, NoopHook, ReloadHook};
use tunnello_acme::manager::{CertManager, EnsureOutcome};
use tunnello_acme::secret::{reject_secret_argv, SecretSource};
use tunnello_acme::store::CertPaths;
use tunnello_acme::{
    AcmeConfig, CertStore, ChallTestSrvProvider, CloudflareProvider, Directory, DnsProvider,
    HyperTransport, PorkbunProvider,
};

const USAGE: &str = "\
tunnello-acme <doctor|ensure|renew> [options]

Required:
  --domain <domain>            base domain; cert covers it and *.domain
  --provider <cloudflare|porkbun|challtestsrv>
                               challtestsrv = local Pebble lab mock DNS only
  --zone <zone-name>           DNS zone the token is scoped to (challenge zone)
  --zone-id <id>               Cloudflare zone ID (cloudflare only)

Options:
  --state-dir <path>           default /var/lib/tunnello-acme (0700, ACME user)
  --challenge-name <name>      default _acme-challenge.<domain>;
                               set to the delegated target for B3 delegation
  --directory <staging|production|https://…>
                               default staging; production must be explicit
  --directory-ca-file <path>   lab only: root CA PEM for a custom directory
                               (local Pebble); refused for staging/production
  --challtestsrv-url <url>     lab only: challtestsrv management URL,
                               http:// loopback (default http://127.0.0.1:8055)
  --contact <email>            ACME account contact
  --renew-before-days <n>      default 30
  --propagation-secs <n>       default 30
  --reload-program <path>      zero-downtime reload hook program (no shell)
  --reload-arg <arg>           hook argument (repeatable)
  --dns-token-env <name>       Cloudflare token env var (default TUNNELLO_ACME_DNS_TOKEN)
  --dns-token-file <path>      Cloudflare token file (must be 0600)
  --porkbun-key-env <name>     default TUNNELLO_ACME_PORKBUN_API_KEY
  --porkbun-key-file <path>    Porkbun API key file (0600)
  --porkbun-secret-env <name>  default TUNNELLO_ACME_PORKBUN_SECRET_KEY
  --porkbun-secret-file <path> Porkbun secret key file (0600)

Secrets are never accepted on the command line. See docs/acme.md.
";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Command {
    Doctor,
    Ensure,
    Renew,
}

struct Args {
    command: Command,
    domain: String,
    provider: String,
    zone: Option<String>,
    zone_id: Option<String>,
    state_dir: PathBuf,
    challenge_name: Option<String>,
    directory: Directory,
    directory_ca_file: Option<PathBuf>,
    challtestsrv_url: String,
    contact: Option<String>,
    renew_before_days: i64,
    propagation_secs: u64,
    reload_program: Option<PathBuf>,
    reload_args: Vec<String>,
    cf_token: SecretSource,
    porkbun_key: SecretSource,
    porkbun_secret: SecretSource,
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    reject_secret_argv(argv.iter().map(String::as_str)).map_err(|e| e.to_string())?;
    let command = match argv.first().map(String::as_str) {
        Some("doctor") => Command::Doctor,
        Some("ensure") => Command::Ensure,
        Some("renew") => Command::Renew,
        Some("--help" | "-h" | "help") => return Err(USAGE.to_owned()),
        _ => return Err(format!("missing/unknown subcommand\n\n{USAGE}")),
    };
    let mut args = Args {
        command,
        domain: String::new(),
        provider: String::new(),
        zone: None,
        zone_id: None,
        state_dir: PathBuf::from("/var/lib/tunnello-acme"),
        challenge_name: None,
        directory: Directory::Staging,
        directory_ca_file: None,
        challtestsrv_url: "http://127.0.0.1:8055".into(),
        contact: None,
        renew_before_days: 30,
        propagation_secs: 30,
        reload_program: None,
        reload_args: Vec::new(),
        cf_token: SecretSource::Env("TUNNELLO_ACME_DNS_TOKEN".into()),
        porkbun_key: SecretSource::Env("TUNNELLO_ACME_PORKBUN_API_KEY".into()),
        porkbun_secret: SecretSource::Env("TUNNELLO_ACME_PORKBUN_SECRET_KEY".into()),
    };
    let mut i = 1;
    while i < argv.len() {
        let flag = argv[i].as_str();
        let mut value = || -> Result<String, String> {
            i += 1;
            argv.get(i)
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag {
            "--domain" => args.domain = value()?,
            "--provider" => args.provider = value()?,
            "--zone" => args.zone = Some(value()?),
            "--zone-id" => args.zone_id = Some(value()?),
            "--state-dir" => args.state_dir = PathBuf::from(value()?),
            "--challenge-name" => args.challenge_name = Some(value()?),
            "--directory" => {
                args.directory =
                    Directory::parse(&value()?).map_err(|e: AcmeError| e.to_string())?
            }
            "--directory-ca-file" => args.directory_ca_file = Some(PathBuf::from(value()?)),
            "--challtestsrv-url" => args.challtestsrv_url = value()?,
            "--contact" => args.contact = Some(value()?),
            "--renew-before-days" => {
                args.renew_before_days = value()?
                    .parse()
                    .map_err(|_| "--renew-before-days must be a number".to_owned())?
            }
            "--propagation-secs" => {
                args.propagation_secs = value()?
                    .parse()
                    .map_err(|_| "--propagation-secs must be a number".to_owned())?
            }
            "--reload-program" => args.reload_program = Some(PathBuf::from(value()?)),
            "--reload-arg" => args.reload_args.push(value()?),
            "--dns-token-env" => args.cf_token = SecretSource::Env(value()?),
            "--dns-token-file" => args.cf_token = SecretSource::File(PathBuf::from(value()?)),
            "--porkbun-key-env" => args.porkbun_key = SecretSource::Env(value()?),
            "--porkbun-key-file" => args.porkbun_key = SecretSource::File(PathBuf::from(value()?)),
            "--porkbun-secret-env" => args.porkbun_secret = SecretSource::Env(value()?),
            "--porkbun-secret-file" => {
                args.porkbun_secret = SecretSource::File(PathBuf::from(value()?))
            }
            other => return Err(format!("unknown option {other}\n\n{USAGE}")),
        }
        i += 1;
    }
    if args.domain.is_empty() {
        return Err(format!("--domain is required\n\n{USAGE}"));
    }
    if !matches!(
        args.provider.as_str(),
        "cloudflare" | "porkbun" | "challtestsrv"
    ) {
        return Err("--provider must be cloudflare, porkbun or challtestsrv".into());
    }
    if args.provider == "challtestsrv" && !args.directory.is_custom_loopback() {
        return Err(
            "--provider challtestsrv is lab-only and requires a custom loopback              --directory (e.g. https://localhost:14000/dir for Pebble)"
                .into(),
        );
    }
    Ok(args)
}

enum HookKind {
    Noop(NoopHook),
    Command(CommandHook),
}

impl ReloadHook for HookKind {
    async fn reload(&self, paths: &CertPaths) -> tunnello_acme::Result<()> {
        match self {
            HookKind::Noop(hook) => hook.reload(paths).await,
            HookKind::Command(hook) => hook.reload(paths).await,
        }
    }
}

async fn run_with<D: DnsProvider>(
    args: &Args,
    config: AcmeConfig,
    store: CertStore,
    dns: D,
    secret_sources: Vec<(&'static str, SecretSource)>,
    guard: ChallengeGuard,
) -> ExitCode {
    let now = now_unix();
    if args.command == Command::Doctor {
        let report = doctor_check(
            &config,
            &store,
            &DoctorInputs {
                secret_sources: &secret_sources,
                guard: Some(&guard),
                provider_name: Some(dns.provider_name()),
            },
            now,
        );
        print!("{}", report.render());
        return if report.healthy() {
            ExitCode::from(0)
        } else {
            ExitCode::from(1)
        };
    }

    let hook = match &args.reload_program {
        Some(program) => {
            HookKind::Command(CommandHook::new(program.clone(), args.reload_args.clone()))
        }
        None => {
            eprintln!(
                "warning: no --reload-program given; broker must watch the current symlink itself"
            );
            HookKind::Noop(NoopHook)
        }
    };
    let driver = InstantAcmeDriver::new(store.clone());
    let mut manager = CertManager::new(config, store, dns, driver, hook);
    let result = match args.command {
        Command::Ensure => manager.ensure(now).await,
        Command::Renew => manager.renew_now(now).await,
        Command::Doctor => unreachable!(),
    };
    match result {
        Ok(EnsureOutcome::AlreadyValid {
            days_remaining,
            expiry_warning,
            reload_retried,
        }) => {
            println!(
                "certificate already valid ({days_remaining} day(s) remaining){}",
                if reload_retried {
                    "; pending reload completed"
                } else {
                    ""
                }
            );
            if let Some(warning) = expiry_warning {
                eprintln!("warning: {warning}");
            }
            ExitCode::from(0)
        }
        Ok(EnsureOutcome::Renewed {
            days_remaining,
            warnings,
        }) => {
            for warning in &warnings {
                eprintln!("warning: {warning}");
            }
            println!(
                "certificate installed at {} ({days_remaining} day(s) remaining); reload hook succeeded",
                manager.current_paths().cert.display()
            );
            ExitCode::from(0)
        }
        Ok(EnsureOutcome::RenewalFailedButValid {
            days_remaining,
            error,
            retry_after,
        }) => {
            eprintln!(
                "renewal failed but existing certificate is still valid ({days_remaining} day(s) remaining): {error}; retry after {retry_after:?}"
            );
            ExitCode::from(3)
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&argv) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };

    let mut config = match AcmeConfig::new(&args.domain, args.state_dir.clone()) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    config.directory = args.directory.clone();
    config.directory_ca_file = args.directory_ca_file.clone();
    config.contact_email = args.contact.clone();
    config.renew_before_days = args.renew_before_days;
    config.warn_before_days = (args.renew_before_days + 15).max(45);
    config.propagation_delay = Duration::from_secs(args.propagation_secs);
    if let Some(challenge_name) = &args.challenge_name {
        config.challenge_name = challenge_name.clone();
    }
    if let Err(e) = config.validate() {
        eprintln!("error: {e}");
        return ExitCode::from(2);
    }

    // Zone defaults to the domain only when not delegated; a delegated
    // challenge name needs its zone stated explicitly so the token scope is
    // a conscious choice.
    let zone = match &args.zone {
        Some(zone) => zone.clone(),
        None if !config.is_delegated() => config.domain.clone(),
        None => {
            eprintln!("error: --zone is required when --challenge-name is delegated");
            return ExitCode::from(2);
        }
    };
    let guard = match ChallengeGuard::new(&zone, &config.challenge_name) {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let store = CertStore::new(args.state_dir.clone());
    let transport = match HyperTransport::new() {
        Ok(transport) => transport,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    match args.provider.as_str() {
        "cloudflare" => {
            let Some(zone_id) = args.zone_id.clone() else {
                eprintln!("error: --zone-id is required for cloudflare");
                return ExitCode::from(2);
            };
            // Doctor must work without loading the token value into a
            // provider; it checks the source separately. For ensure/renew
            // the token is loaded here (env / 0600 file only).
            let token = if args.command == Command::Doctor {
                tunnello_acme::SecretString::new("doctor-placeholder".into()).unwrap()
            } else {
                match args.cf_token.load() {
                    Ok(token) => token,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(2);
                    }
                }
            };
            let provider = match CloudflareProvider::new(transport, guard.clone(), zone_id, token) {
                Ok(provider) => provider,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            run_with(
                &args,
                config,
                store,
                provider,
                vec![("cloudflare token", args.cf_token.clone())],
                guard,
            )
            .await
        }
        "porkbun" => {
            let (api_key, secret_key) = if args.command == Command::Doctor {
                (
                    tunnello_acme::SecretString::new("doctor-placeholder".into()).unwrap(),
                    tunnello_acme::SecretString::new("doctor-placeholder".into()).unwrap(),
                )
            } else {
                match (args.porkbun_key.load(), args.porkbun_secret.load()) {
                    (Ok(k), Ok(s)) => (k, s),
                    (Err(e), _) | (_, Err(e)) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(2);
                    }
                }
            };
            let provider = PorkbunProvider::new(transport, guard.clone(), api_key, secret_key);
            run_with(
                &args,
                config,
                store,
                provider,
                vec![
                    ("porkbun api key", args.porkbun_key.clone()),
                    ("porkbun secret key", args.porkbun_secret.clone()),
                ],
                guard,
            )
            .await
        }
        "challtestsrv" => {
            // Lab mock DNS: no secret exists, so doctor has no secret
            // source to check; the loopback gates in parse_args and
            // ChallTestSrvProvider::new keep this off real DNS/CA.
            let provider =
                match ChallTestSrvProvider::new(transport, guard.clone(), &args.challtestsrv_url) {
                    Ok(provider) => provider,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(2);
                    }
                };
            run_with(&args, config, store, provider, Vec::new(), guard).await
        }
        _ => unreachable!(),
    }
}
