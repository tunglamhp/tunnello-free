//! `tunnello-broker` CLI: token store management + serve.
//!
//! Hand-rolled argument parsing (no clap). The raw token is printed exactly
//! once by `token create` and is never accepted on argv anywhere: there is
//! deliberately no `--token` flag (SEC-05). Logs go to stderr and never
//! contain tokens or tunnel content.

#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Arc;

use tunnello_broker::{
    create_token_record_with_policy, enroll_totp, expires_at_from_ttl,
    generate_portal_mfa_key_file, hash_admin_password, hash_token, load_slug_freeze_file,
    load_slug_list_file, load_token_store, load_token_store_or_empty, now_unix_secs,
    read_secret_file, restore_snapshot, save_slug_freeze_file, save_token_store,
    slug_freeze_path_for_store, start_broker, token_store_fingerprint, upsert_frozen_slug,
    utc_period, validate_fixed_slug_policy, AccountStatus, BrokerConfig, BrokerHandle,
    CustomDomainTlsConfig, DashboardConfig, FrozenSlug, HaConfig, Limits, NewToken, OidcConfig,
    PortalWebauthnConfig, PublicTlsConfig, QuotaUpdate, ReportStatus, ReportTargetKind, Role,
    TlsConfig, TokenRecord, TokenStore, TotpConfig, TunnelKind, UdpLimits,
    DEFAULT_AUDIT_RETENTION_DAYS, DEFAULT_SLUG_FREEZE, MAX_ADMIN_CONNECTIONS, MAX_BROKER_SESSIONS,
    MAX_CONCURRENT_ADMISSIONS, MAX_CONCURRENT_HANDSHAKES, MAX_PUBLIC_CONNECTIONS,
    MAX_PUBLIC_IDLE_TIMEOUT, MAX_PUBLIC_MAX_CONCURRENT_PER_IP, MAX_SECRET_FILE_BYTES, MAX_STREAMS,
    MAX_TUNNELS,
};

fn usage() -> &'static str {
    "tunnello-broker — WSS tunnel broker\n\
     \n\
     USAGE:\n\
     \x20 tunnello-broker token create (--db <sqlite> | --store <json>) [--slug <slug>]\n\
     \x20     [--scope http,tcp,udp] [--tenant <name>] [--ttl <30d|12h|90m|3600s>]\n\
     \x20     [--bandwidth-bps <n>] [--monthly-bytes <n>] [--max-sessions <n>]\n\
     \x20     [--max-streams <n>] [--max-tunnels <n>] [--account <id-or-label>]\n\
     \x20     [--blocked-slug-file <file>] [--allowed-slug-file <file>]\n\
     \x20 tunnello-broker token list (--db <sqlite> | --store <json>) [--include-revoked] [--json]\n\
     \x20 tunnello-broker token revoke (--db <sqlite> | --store <json>) <id-or-hash>\n\
     \x20 tunnello-broker token rotate (--db <sqlite> | --store <json>) <id-or-hash>\n\
     \x20 tunnello-broker quota show --db <sqlite> [--token <id>] [--json]\n\
     \x20 tunnello-broker quota set (--db <sqlite> | --store <json>) <id-or-hash>\n\
     \x20     [--bandwidth-bps <n>] [--monthly-bytes <n>] [--max-sessions <n>]\n\
     \x20     [--max-streams <n>] [--max-tunnels <n>]\n\
     \x20 tunnello-broker audit list --db <sqlite> [--limit <n>] [--json]\n\
     \x20 tunnello-broker audit prune --db <sqlite> [--retention-days <n>]\n\
     \x20 tunnello-broker store import-legacy --db <sqlite> --from <json>\n\
     \x20 tunnello-broker store info --db <sqlite>\n\
     \x20 tunnello-broker store backup --db <sqlite> --to <file>\n\
     \x20 tunnello-broker store restore --from <snapshot> --db <sqlite> [--force]\n\
     \x20 tunnello-broker ha status --db <sqlite> [--json]\n\
     \x20 tunnello-broker domain add --db <sqlite> --token <id> <domain> [--method txt|cname]\n\
     \x20     [--base-domain <domain>]\n\
     \x20 tunnello-broker domain list --db <sqlite> [--token <id>] [--include-revoked] [--json]\n\
     \x20 tunnello-broker domain verify --db <sqlite> --token <id> <domain>\n\
     \x20     [--base-domain <domain>] [--dns-server <ip:port>]\n\
     \x20 tunnello-broker domain remove --db <sqlite> --token <id> <domain>\n\
     \x20 tunnello-broker domain reverify-due --db <sqlite>\n\
     \x20     [--base-domain <domain>] [--dns-server <ip:port>] [--limit <n>] [--json]\n\
     \x20 tunnello-broker domain acme-begin --db <sqlite> --token <id> <domain> --mock\n\
     \x20     [--challenge http-01|dns-01]\n\
     \x20 tunnello-broker domain acme-complete --db <sqlite> --token <id> <domain> --mock\n\
     \x20 tunnello-broker account create --db <sqlite> <label>\n\
     \x20     [--monthly-bytes <n>] [--max-sessions <n>] [--json]\n\
     \x20 tunnello-broker account list --db <sqlite> [--json]\n\
     \x20 tunnello-broker account suspend --db <sqlite> <id-or-label> [--reason <code>]\n\
     \x20 tunnello-broker account reactivate --db <sqlite> <id-or-label>\n\
     \x20 tunnello-broker account assign --db <sqlite> --token <id> [--account <id-or-label>]\n\
     \x20 tunnello-broker abuse report --db <sqlite> --kind slug|token|domain|account\n\
     \x20     --target <ref> --category <code> [--detail <text>] [--json]\n\
     \x20 tunnello-broker abuse list --db <sqlite> [--open] [--limit <n>] [--json]\n\
     \x20 tunnello-broker abuse takedown --db <sqlite> --kind slug|token|domain|account\n\
     \x20     --target <ref> [--reason <code>] [--report <id>] [--json]\n\
     \x20 tunnello-broker abuse dismiss --db <sqlite> <report-id>\n\
     \x20 tunnello-broker admin set-password --admin-password-file <file>\n\
     \x20 tunnello-broker admin totp-enroll --admin-totp-file <file>\n\
     \x20     [--admin-totp-key-file <file>] [--force]\n\
     \x20 tunnello-broker admin portal-mfa-keygen --portal-mfa-key-file <file>\n\
     \x20 tunnello-broker admin user-add --db <sqlite> <username> --role viewer|operator|admin|owner\n\
     \x20 tunnello-broker admin user-list --db <sqlite> [--json]\n\
     \x20 tunnello-broker admin user-role --db <sqlite> <username> --role viewer|operator|admin|owner\n\
     \x20 tunnello-broker admin user-disable --db <sqlite> <username>\n\
     \x20 tunnello-broker admin user-enable --db <sqlite> <username>\n\
     \x20 tunnello-broker admin user-password --db <sqlite> <username>\n\
     \x20 tunnello-broker serve (--db <sqlite> | --store <json>) [--ws-bind <addr>]\n\
     \x20     [--http-bind <addr>] [--tcp-bind-ip <ip>] [--udp-bind-ip <ip>]\n\
     \x20     [--udp-rate-source-packets <n>] [--udp-rate-source-bytes <n>]\n\
     \x20     [--udp-rate-session-packets <n>] [--udp-rate-session-bytes <n>]\n\
     \x20     [--udp-reply-factor <n>] [--udp-reply-allowance-bytes <n>]\n\
     \x20     [--max-tunnels-per-session <n>] [--max-streams-per-session <n>]\n     \x20     [--base-domain <domain>]\n\
     \x20     [--tls-cert <cert.pem> --tls-key <key.pem>\n\
     \x20      [--tls-expected-name <host>]...] [--allow-plain-dev]\n\
     \x20     [--https-bind <addr> --https-tls-cert <cert.pem> --https-tls-key <key.pem>\n\
     \x20      [--custom-domain-tls <domain>=<cert.pem>:<key.pem>]...]\n\
     \x20     [--max-sessions <n>] [--ws-max-handshakes <n>] [--ws-max-admissions <n>]\n\
     \x20     [--public-max-connections <n>] [--public-max-per-ip <n>]\n\
     \x20     [--public-idle-timeout-secs <n>]\n\
     \x20     [--slug-freeze-days <n>]\n\
     \x20     [--audit-retention-days <n>] [--no-domain-reverify]\n\
     \x20     [--domain-reverify-tick-secs <n>]\n\
     \x20     [--admin-bind <addr> --admin-password-file <file>\n\
     \x20      [--admin-max-connections <n>]]\n\
     \x20     [--admin-tls-cert <cert.pem> --admin-tls-key <key.pem>\n\
     \x20      [--admin-tls-expected-name <host>]...]\n\
     \x20     [--admin-secure-cookie] [--admin-demo-label] [--portal [--portal-mfa-key-file <file>] [--portal-mail-outbox <dir>]\n\
     \x20     [--portal-webauthn-rp-id <domain> --portal-webauthn-origin <https://host>]]\n\
     \x20     [--blocked-slug-file <file>]\n\
     \x20     [--allowed-slug-file <file>] [--broker-id <id>]\n\
     \x20     [--ha-heartbeat-secs <n>] [--ha-stale-secs <n>] [--ha-lease-ttl-secs <n>]\n\
     \x20     [--admin-totp-file <file> [--admin-totp-key-file <file>]]\n\
     \x20     [--admin-oidc-issuer <url> --admin-oidc-client-id <id>\n\
     \x20      --admin-oidc-redirect-uri <url> --admin-oidc-allowed-subject <sub>\n\
     \x20      [--admin-oidc-client-secret-file <file>] [--admin-oidc-ca-file <pem>]]\n\
     \x20     (SIGHUP reloads TLS certificates immediately, ack in log/metrics)\n\
     \n\
     --db is the SQLite token/quota/audit store (schema-migrated with a\n\
     pre-migration backup); --store is the legacy JSON token file, kept\n\
     working. Exactly one of them is required. Import a legacy file with\n\
     `store import-legacy` to move to --db without reissuing tokens.\n\
     \n\
     --ttl sets token expiry (omit for no expiry); expired tokens are refused.\n\
     --bandwidth-bps caps aggregate Data payload both directions per token\n\
     across all its sessions; --monthly-bytes caps Data payload per UTC\n\
     calendar month (resets 00:00 UTC on the 1st). For both, and for\n\
     --max-sessions, 0 explicitly means unlimited (stored as no cap).\n\
     --max-streams caps concurrent streams per token across sessions.\n\
     A released slug stays frozen for --slug-freeze-days (default 30)\n\
     against other tokens. Audit entries (event + token id, never slug,\n\
     tenant, session id or IP) are kept for --audit-retention-days\n\
     (default 90, accepted 1..=3650; no keep-forever value): serve\n\
     prunes older rows at startup and daily, `audit prune` prunes now. Revoke/rotate against a running broker takes\n\
     effect on its next store reload (<=0.5s) and closes live sessions.\n\
     \n\
     UDP caps (defaults are the lab.18 constants): --udp-rate-source-\n\
     packets/bytes and --udp-rate-session-packets/bytes bound datagrams\n\
     per second, both directions combined; --udp-reply-factor and\n\
     --udp-reply-allowance-bytes bound total reply bytes per mapping\n\
     (factor x inbound + allowance). Values are validated fail-closed\n\
     against hard ceilings (source 10000 packets/64MiB, session 40000/\n\
     256MiB, factor 16, allowance 65507; session must be >= source);\n\
     0 is never unlimited, a repeated or unknown --udp-* flag refuses\n\
     startup instead of silently keeping the default.\n\
     \n\
     --max-tunnels-per-session is the broker-wide tunnel ceiling for\n\
     one session (HTTP+TCP+UDP together; default 2). The effective\n\
     cap is the narrower of this ceiling and the token's own\n\
     --max-tunnels, so a session opening HTTP+TCP+UDP needs both\n\
     raised to at least 3. Accepted 1..=16 (hard cap); 0 is never\n\
     unlimited, and a repeated or mistyped --max-tunnel* flag\n\
     (including the token flag --max-tunnels, which serve does not\n\
     take) refuses startup instead of silently keeping 2.\n\
     \n\
     --max-streams-per-session is the broker-wide stream ceiling\n\
     for one session (default 2048, the protocol hard cap). The\n\
     effective cap is the narrower of this ceiling and the\n\
     token's own --max-streams (token default 128), so it only\n\
     ever lowers what a raised token could open. Accepted\n\
     1..=2048; 0 is never unlimited, and a repeated or mistyped\n\
     --max-stream* flag (including the token flag --max-streams)\n\
     refuses startup. --max-sessions caps broker-wide concurrent\n\
     sessions (default 1024, accepted 1..=65536, 0 never\n\
     unlimited).\n\
     \n\
     --ws-max-handshakes caps concurrent WebSocket handshakes on\n\
     the tunnel listener (default 256, accepted 1..=4096, 0 never\n\
     unlimited): one permit per accepted connection, held from\n\
     accept until the Hello is acked, so an unauthenticated or\n\
     slowloris flood cannot consume every session permit or\n\
     connection task; excess connections get a uniform 503 at\n\
     accept time. TLS, the WS upgrade and the Hello share one\n\
     overall 10 s handshake deadline measured from accept.\n\
     \n\
     --ws-max-admissions caps concurrent blocking store tasks\n\
     (post-Hello admission, session cleanup, auth-reload and\n\
     quota background refresh, session-open audit) run off\n\
     async workers (default 32, accepted 1..=128, 0 never\n\
     unlimited), so a hung store cannot accumulate unbounded\n\
     blocking threads or hold a handshake/session permit or a\n\
     metrics/doctor scrape hostage; excess admission/cleanup\n\
     queues asynchronously and auth reload/quota reads defer\n\
     with counters. The running value is in metrics\n\
     (tunnello_admission_gate_*) and the doctor handshake_pool\n\
     check.\n\
     \n\
     --public-max-connections caps concurrent public visitor\n\
     connections on the shared HTTP/HTTPS/TCP relay pool\n\
     (default 4096, accepted 1..=16384, 0 never unlimited);\n\
     --public-max-per-ip caps how many of those one source IP\n\
     may hold at once (default 256, accepted 1..=4096), on top\n\
     of the per-IP new-connection rate limit, so one source\n\
     is bounded to its allowance instead of accumulating idle\n\
     relays without limit; excess HTTP visitors get 429\n\
     (per-IP) or 503 (pool)\n\
     at accept time, HTTPS/TCP excess is dropped.\n\
     --public-idle-timeout-secs closes a public relay with no\n\
     bytes in either direction for that long (default 900,\n\
     accepted 1..=86400, no disable value); activity resets\n\
     the deadline, so moving SSE/WebSocket/TCP streams are\n\
     unaffected. Running values and refusal/idle counters are\n\
     in metrics (tunnello_public_*), aggregate only.\n\
     \n\
     --admin-max-connections caps concurrent connections on the\n\
     admin/portal listener (default 256, accepted 1..=4096, 0 never\n\
     unlimited); excess connections are dropped at accept time and\n\
     one request (head + body) must arrive within a total 10 s\n\
     deadline, so a slowloris flood cannot hold the listener. The\n\
     flag needs --admin-bind/--admin-password-file; without the\n\
     dashboard it refuses startup instead of being silently inert.\n\
     \n\
     `admin set-password` reads the new admin password from stdin (never\n\
     argv) and writes only its Argon2id hash to the password file (mode\n\
     600). With --admin-bind, serve also runs the embedded dashboard and\n\
     /metrics /healthz /readyz on that listener; a plain-HTTP dashboard\n\
     may only bind loopback, a non-loopback bind needs --admin-tls-*.\n\
     \n\
     Customer portal (lab.5/lab.6 staging, docs/portal.md): --portal\n\
     (with --admin-bind/--admin-password-file and --db) enables\n\
     /portal on the dashboard listener: customer signup/login,\n\
     email verification + password reset, own scoped tokens,\n\
     quota, custom domains, abuse reports. Separate from admin\n\
     RBAC; off by default; no payment. Portal mail is MOCK-ONLY:\n\
     there is no SMTP client or credential in this build and\n\
     nothing is ever sent; --portal-mail-outbox <dir> additionally\n\
     mirrors each mock message to a mode-0600 .eml file in that\n\
     local directory for the staging operator to read by hand.\n\
     Portal TOTP MFA (lab.6): create the sealing key once with\n\
     `admin portal-mfa-keygen --portal-mfa-key-file <file>` (mode\n\
     600, never overwritten) and serve with --portal plus\n\
     --portal-mfa-key-file <file>; without the key, enrolment is\n\
     refused and MFA-enabled customers cannot sign in (fail-\n\
     closed). Losing the key locks enrolled customers out of MFA\n\
     login: back it up like the admin TOTP key.\n\
     Portal passkey (lab.7, staging): --portal-webauthn-rp-id and\n\
     --portal-webauthn-origin (both, with --portal) lock the\n\
     WebAuthn relying party; customers with TOTP MFA enabled can\n\
     then enrol a passkey as an alternative second factor for the\n\
     login challenge/step-up. Origin must be https (http only for\n\
     localhost) and the RP ID its host or a suffix of it; the\n\
     values are never derived from request headers. Without them\n\
     passkey routes refuse and TOTP remains the only factor.\n\
     \n\
     Dashboard SSO/MFA (basic core tier, docs/sso.md): --admin-oidc-*\n\
     enables one OpenID Provider (authorization-code + PKCE, maps to\n\
     the bootstrap owner); repeat --admin-oidc-allowed-subject for\n\
     each IdP subject allowed in (at least one is required). The\n\
     client secret is read from --admin-oidc-client-secret-file,\n\
     never argv. `admin totp-enroll` creates the encrypted TOTP\n\
     secret + key files (mode 600) and prints the otpauth:// URI\n\
     once; serve with --admin-totp-file then requires a TOTP code\n\
     after owner password or SSO login. SAML/SCIM/multi-IdP and\n\
     per-user MFA are not in this core.\n\
     \n\
     Accounts group tokens under one aggregate monthly/session cap;\n\
     suspending an account (or an abuse takedown) stops its tokens\n\
     authenticating and closes live sessions on the next store reload\n\
     (<=0.5s; dashboard actions close them at once). Reason/category\n\
     codes: abuse|phishing|spam|fraud|malware|impersonation|other.\n\
     Report detail is redacted and truncated; no reporter identity is\n\
     stored. --blocked-slug-file lists operator-private slug words\n\
     (one per line) that must never be issued, on top of the generic\n\
     impersonation blocklist built into the core. --allowed-slug-file\n\
     lists exact ordinary slugs (one per line) the generic heuristic\n\
     would otherwise refuse; it never unblocks a reserved or\n\
     blocked-slug-file name. Pass the same files to token create\n\
     and serve.\n\
     \n\
     HA pair (Wave 6): run two `serve` processes with the same --db\n\
     file on shared POSIX-locking storage (NOT NFS/SMB), distinct\n\
     --broker-id values and distinct binds; clients list both with\n\
     --server/--fallback-server. Slug leases + heartbeats in the\n\
     store stop both brokers serving one slug; a killed broker's\n\
     slugs fail over after --ha-stale-secs (default 12). `ha status`\n\
     shows broker heartbeats and live leases. Separate hosts without\n\
     shared storage: `store backup` on the primary, copy, `store\n\
     restore` on the standby (manual promotion, RPO = backup age).\n\
     \n\
     Custom domains route only after DNS ownership proof (TXT or CNAME\n\
     at _tunnello-verify.<domain>) and only to the owning token's HTTP\n\
     sessions. Pass the same --base-domain as serve. Verified domains\n\
     are re-verified automatically (DNSSEC-aware: authenticated/\n\
     insecure/bogus, bogus fails closed); proof loss starts a grace\n\
     period, then routing freezes. `domain reverify-due` runs one\n\
     sweep by hand; serve does it on a tick unless\n\
     --no-domain-reverify. ACME for custom domains is mock-only in\n\
     this build (--mock required, no real certificate).\n\
     \n\
     Public HTTPS visitors (lab.12): --https-bind with --https-tls-cert/\n\
     --https-tls-key (a pair covering the base domain and *.<base-domain>)\n\
     terminates TLS with SNI certificate selection. Repeat\n\
     --custom-domain-tls <domain>=<cert.pem>:<key.pem> for each custom\n\
     domain certificate (operator-supplied files; no ACME issuance for\n\
     custom domains yet). A custom certificate is presented only while\n\
     the domain is verified and routable; unknown, missing, unverified,\n\
     revoked or frozen SNI aborts the handshake (no fallback cert), and\n\
     the request Host must equal the SNI name. Certificates hot-\n\
     reload: replace the cert/key files and the broker swaps in a\n\
     validated renewal for new handshakes without a restart (a\n\
     broken, expired, mismatched or wrong-SAN candidate is rejected\n\
     and the previous certificate keeps serving). Expiry warnings\n\
     fire at 45/14/3 days in doctor, metrics, health and the log.\n\
     The ws/admin slots have no built-in SAN expectation; repeat\n\
     --tls-expected-name / --admin-tls-expected-name with the\n\
     concrete host clients/operators dial to make a renewal whose\n\
     SANs do not cover it (exact, or a single-label wildcard\n\
     covering it) rejected fail-closed, keeping the previous\n\
     certificate. Expected names without the matching TLS pair\n\
     refuse startup. The per-slot generation gauge\n\
     tunnello_cert_slot_generation{slot} acks one slot at a time\n\
     (custom slots numbered by --custom-domain-tls order, never by\n\
     domain); tunnello_cert_generation remains the sum over slots.\n\
     \n\
     Unknown or repeated flags refuse every command (fail-closed; a\n\
     typo must never silently keep a default or drop a restriction).\n\
     Only --tls-expected-name, --admin-tls-expected-name,\n\
     --custom-domain-tls and --admin-oidc-allowed-subject repeat.\n\
     \n\
     The raw token is printed once by `token create`/`token rotate`; only\n\
     its SHA-256 hash is stored. Plain WebSocket on a non-loopback bind\n\
     is refused without TLS unless --allow-plain-dev is given\n\
     (development only, not encrypted)."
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
            if matches!(
                flag,
                "allow-plain-dev"
                    | "help"
                    | "json"
                    | "include-revoked"
                    | "admin-secure-cookie"
                    | "admin-demo-label"
                    | "portal"
                    | "open"
                    | "force"
                    | "no-domain-reverify"
                    | "mock"
            ) {
                flags.push((flag.to_string(), None));
                i += 1;
            } else {
                let value = raw
                    .get(i + 1)
                    .ok_or_else(|| format!("flag --{flag} needs a value"))?;
                flags.push((flag.to_string(), Some(value.clone())));
                i += 2;
            }
        } else if arg.starts_with('-') && arg.len() > 1 {
            // Single-dash flags are not part of this CLI; treating
            // one as a positional would silently swallow a typo.
            return Err(format!("unknown flag {arg:?} (flags use --name)"));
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
    /// Every value of a repeatable flag, in argv order.
    fn get_all(&self, name: &str) -> Vec<String> {
        self.flags
            .iter()
            .filter(|(n, _)| n == name)
            .filter_map(|(_, v)| v.clone())
            .collect()
    }
    /// Exactly one of --db / --store, fail-closed on both or neither.
    fn backend(&self) -> Result<Backend, String> {
        match (self.get("db"), self.get("store")) {
            (Some(db), None) => {
                let store = TokenStore::open(&PathBuf::from(db)).map_err(|e| e.to_string())?;
                store.set_allowed_slugs(load_allowlist(self)?);
                Ok(Backend::Db(store))
            }
            (None, Some(store)) => Ok(Backend::Json(PathBuf::from(store))),
            (Some(_), Some(_)) => Err("give exactly one of --db and --store, not both".into()),
            (None, None) => Err("one of --db <sqlite> or --store <json> is required".into()),
        }
    }
    fn db(&self) -> Result<TokenStore, String> {
        match self.backend()? {
            Backend::Db(store) => Ok(store),
            Backend::Json(_) => Err("this command needs --db <sqlite>".into()),
        }
    }
}

/// Allowlist for one broker CLI command (lab.20 lane C): every flag
/// the command actually reads, split by kind, plus its exact
/// positional count. Anything else — an unknown flag, a flag from
/// another command, a repeat of a non-repeatable flag, or an extra
/// positional — refuses before the handler runs, so a typo can
/// never silently keep a default, drop a restriction, or create a
/// token / open a store the operator did not ask for. Validation
/// runs before `backend()`, so a refused command has no side
/// effects (no DB open/migration, no token created).
struct CommandSpec {
    value: &'static [&'static str],
    boolean: &'static [&'static str],
    repeatable: &'static [&'static str],
    positional: usize,
}

const fn spec(
    value: &'static [&'static str],
    boolean: &'static [&'static str],
    repeatable: &'static [&'static str],
    positional: usize,
) -> CommandSpec {
    CommandSpec {
        value,
        boolean,
        repeatable,
        positional,
    }
}

fn command_spec(command: &str, sub: Option<&str>) -> Option<CommandSpec> {
    Some(match (command, sub) {
        ("token", Some("create")) => spec(
            &[
                "db",
                "store",
                "slug",
                "scope",
                "tenant",
                "ttl",
                "bandwidth-bps",
                "monthly-bytes",
                "max-sessions",
                "max-streams",
                "max-tunnels",
                "account",
                "blocked-slug-file",
                "allowed-slug-file",
            ],
            &[],
            &[],
            0,
        ),
        ("token", Some("list")) => spec(&["db", "store"], &["include-revoked", "json"], &[], 0),
        // slug-freeze-days is read by freeze_revoked_slug.
        ("token", Some("revoke")) => spec(&["db", "store", "slug-freeze-days"], &[], &[], 1),
        ("token", Some("rotate")) => spec(&["db", "store"], &[], &[], 1),
        ("quota", Some("show")) => spec(&["db", "token"], &["json"], &[], 0),
        ("quota", Some("set")) => spec(
            &[
                "db",
                "store",
                "bandwidth-bps",
                "monthly-bytes",
                "max-sessions",
                "max-streams",
                "max-tunnels",
            ],
            &[],
            &[],
            1,
        ),
        ("audit", Some("list")) => spec(&["db", "limit"], &["json"], &[], 0),
        ("audit", Some("prune")) => spec(&["db", "retention-days"], &[], &[], 0),
        ("store", Some("import-legacy")) => spec(&["db", "from"], &[], &[], 0),
        ("store", Some("info")) => spec(&["db"], &[], &[], 0),
        ("store", Some("backup")) => spec(&["db", "to"], &[], &[], 0),
        ("store", Some("restore")) => spec(&["db", "from"], &["force"], &[], 0),
        ("ha", Some("status")) => spec(&["db"], &["json"], &[], 0),
        ("domain", Some("add")) => spec(&["db", "token", "method", "base-domain"], &[], &[], 1),
        ("domain", Some("list")) => spec(
            &["db", "token", "base-domain"],
            &["include-revoked", "json"],
            &[],
            0,
        ),
        ("domain", Some("verify")) => {
            spec(&["db", "token", "base-domain", "dns-server"], &[], &[], 1)
        }
        ("domain", Some("remove" | "revoke")) => spec(&["db", "token", "base-domain"], &[], &[], 1),
        ("domain", Some("reverify-due")) => spec(
            &["db", "base-domain", "dns-server", "limit"],
            &["json"],
            &[],
            0,
        ),
        ("domain", Some("acme-begin")) => spec(
            &["db", "token", "base-domain", "challenge"],
            &["mock"],
            &[],
            1,
        ),
        ("domain", Some("acme-complete")) => spec(
            &["db", "token", "base-domain", "dns-server"],
            &["mock"],
            &[],
            1,
        ),
        ("account", Some("create")) => {
            spec(&["db", "monthly-bytes", "max-sessions"], &["json"], &[], 1)
        }
        ("account", Some("list")) => spec(&["db"], &["json"], &[], 0),
        ("account", Some("suspend")) => spec(&["db", "reason"], &[], &[], 1),
        ("account", Some("reactivate")) => spec(&["db"], &[], &[], 1),
        ("account", Some("assign")) => spec(&["db", "token", "account"], &[], &[], 0),
        ("abuse", Some("report")) => spec(
            &["db", "kind", "target", "category", "detail"],
            &["json"],
            &[],
            0,
        ),
        ("abuse", Some("list")) => spec(&["db", "limit"], &["open", "json"], &[], 0),
        ("abuse", Some("takedown")) => spec(
            &["db", "kind", "target", "reason", "report"],
            &["json"],
            &[],
            0,
        ),
        ("abuse", Some("dismiss")) => spec(&["db"], &[], &[], 1),
        ("admin", Some("set-password")) => spec(&["admin-password-file"], &[], &[], 0),
        ("admin", Some("totp-enroll")) => spec(
            &["admin-totp-file", "admin-totp-key-file"],
            &["force"],
            &[],
            0,
        ),
        ("admin", Some("portal-mfa-keygen")) => spec(&["portal-mfa-key-file"], &[], &[], 0),
        ("admin", Some("user-add" | "user-role")) => spec(&["db", "role"], &[], &[], 1),
        ("admin", Some("user-list")) => spec(&["db"], &["json"], &[], 0),
        ("admin", Some("user-disable" | "user-enable" | "user-password")) => {
            spec(&["db"], &[], &[], 1)
        }
        ("serve", None) => spec(
            &[
                "db",
                "store",
                "ws-bind",
                "http-bind",
                "tcp-bind-ip",
                "udp-bind-ip",
                "udp-rate-source-packets",
                "udp-rate-source-bytes",
                "udp-rate-session-packets",
                "udp-rate-session-bytes",
                "udp-reply-factor",
                "udp-reply-allowance-bytes",
                "max-tunnels-per-session",
                "max-streams-per-session",
                "base-domain",
                "tls-cert",
                "tls-key",
                "https-bind",
                "https-tls-cert",
                "https-tls-key",
                "broker-id",
                "ha-heartbeat-secs",
                "ha-stale-secs",
                "ha-lease-ttl-secs",
                "blocked-slug-file",
                "allowed-slug-file",
                "max-sessions",
                "audit-retention-days",
                "domain-reverify-tick-secs",
                "slug-freeze-days",
                "admin-bind",
                "admin-password-file",
                "admin-max-connections",
                "ws-max-handshakes",
                "ws-max-admissions",
                "public-max-connections",
                "public-max-per-ip",
                "public-idle-timeout-secs",
                "portal-mfa-key-file",
                "portal-webauthn-rp-id",
                "portal-webauthn-origin",
                "portal-mail-outbox",
                "admin-totp-file",
                "admin-totp-key-file",
                "admin-oidc-issuer",
                "admin-oidc-client-id",
                "admin-oidc-redirect-uri",
                "admin-oidc-client-secret-file",
                "admin-oidc-ca-file",
                "admin-tls-cert",
                "admin-tls-key",
            ],
            &[
                "allow-plain-dev",
                "no-domain-reverify",
                "admin-secure-cookie",
                "admin-demo-label",
                "portal",
            ],
            &[
                "tls-expected-name",
                "custom-domain-tls",
                "admin-tls-expected-name",
                "admin-oidc-allowed-subject",
            ],
            0,
        ),
        _ => return None,
    })
}

fn validate_args(command: &str, sub: Option<&str>, args: &Args) -> Result<(), String> {
    let label = match sub {
        Some(sub) => format!("{command} {sub}"),
        None => command.to_string(),
    };
    let Some(spec) = command_spec(command, sub) else {
        // Unknown subcommand: the handler's own error names the
        // expected set; it refuses either way, with no side effects.
        return Ok(());
    };
    for (name, value) in &args.flags {
        if spec.repeatable.contains(&name.as_str()) {
            if value.is_none() {
                return Err(format!("flag --{name} needs a value"));
            }
            continue;
        }
        if spec.value.contains(&name.as_str()) {
            if value.is_none() {
                return Err(format!("flag --{name} needs a value"));
            }
        } else if spec.boolean.contains(&name.as_str()) {
            if value.is_some() {
                return Err(format!("flag --{name} takes no value"));
            }
        } else {
            return Err(format!(
                "unknown flag --{name} for {label} (see --help; unknown flags                  refuse instead of being ignored)"
            ));
        }
        if args.flags.iter().filter(|(n, _)| n == name).count() > 1 {
            return Err(format!("flag --{name} given more than once for {label}"));
        }
    }
    if args.positional.len() != spec.positional {
        return Err(format!(
            "{label} takes {} positional argument(s), got {}: {:?}",
            spec.positional,
            args.positional.len(),
            args.positional
        ));
    }
    Ok(())
}

/// Parse + allowlist-validate one command's arguments.
fn checked_args(command: &str, sub: Option<&str>, raw: &[String]) -> Result<Args, String> {
    let args = parse_args(raw)?;
    validate_args(command, sub, &args)?;
    Ok(args)
}

#[derive(Clone)]
enum Backend {
    Db(TokenStore),
    Json(PathBuf),
}

fn parse_scopes(raw: Option<&str>) -> Result<Vec<TunnelKind>, String> {
    let raw = raw.unwrap_or("http,tcp");
    let mut scopes = Vec::new();
    for part in raw.split(',') {
        let kind = match part.trim() {
            "http" => TunnelKind::Http,
            "tcp" => TunnelKind::Tcp,
            "udp" => TunnelKind::Udp,
            other => {
                return Err(format!(
                    "unknown scope {other:?} (expected http, tcp and/or udp)"
                ))
            }
        };
        if !scopes.contains(&kind) {
            scopes.push(kind);
        }
    }
    if scopes.is_empty() {
        return Err("scope must include at least one of http,tcp,udp".to_string());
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

/// Parse a cap flag where 0 explicitly means unlimited (stored `None`).
fn parse_cap(raw: Option<&str>, flag: &str) -> Result<Option<Option<u64>>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let n: u64 = v.parse().map_err(|_| {
                format!("invalid --{flag} {v:?} (expected a number, 0 = unlimited)")
            })?;
            Ok(Some(if n == 0 { None } else { Some(n) }))
        }
    }
}

fn parse_positive_u32(raw: Option<&str>, flag: &str) -> Result<Option<u32>, String> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let n: u32 = v
                .parse()
                .map_err(|_| format!("invalid --{flag} {v:?} (expected a positive number)"))?;
            if n == 0 {
                return Err(format!("--{flag} must be > 0"));
            }
            Ok(Some(n))
        }
    }
}

struct CreateParams {
    slug: Option<String>,
    extra_blocked: Vec<String>,
    allowed_slugs: Vec<String>,
    scopes: Vec<TunnelKind>,
    tenant: Option<String>,
    expires_at: Option<i64>,
    limits: Limits,
    max_sessions: Option<u32>,
    account: Option<String>,
}

// Slug-list files are size-capped while reading (lab.17 lane A,
// `load_slug_list_file`); errors carry no path or content.
fn load_blocklist(args: &Args) -> Result<Vec<String>, String> {
    match args.get("blocked-slug-file") {
        Some(path) => {
            load_slug_list_file(Path::new(path), "blocked-slug").map_err(|e| e.to_string())
        }
        None => Ok(Vec::new()),
    }
}

fn load_allowlist(args: &Args) -> Result<Vec<String>, String> {
    match args.get("allowed-slug-file") {
        Some(path) => {
            load_slug_list_file(Path::new(path), "allowed-slug").map_err(|e| e.to_string())
        }
        None => Ok(Vec::new()),
    }
}

fn create_params(args: &Args) -> Result<CreateParams, String> {
    let slug = args.get("slug").map(|s| s.to_string());
    if let Some(slug) = &slug {
        let extra = load_blocklist(args)?;
        let allowed = load_allowlist(args)?;
        validate_fixed_slug_policy(slug, &extra, &allowed).map_err(|e| e.to_string())?;
    }
    let expires_at = match args.get("ttl") {
        Some(raw) => {
            Some(expires_at_from_ttl(now_unix_secs(), parse_ttl(raw)?).map_err(|e| e.to_string())?)
        }
        None => None,
    };
    let mut limits = Limits {
        max_streams: 1024,
        ..Limits::default()
    };
    if let Some(v) = parse_cap(args.get("bandwidth-bps"), "bandwidth-bps")? {
        limits.bandwidth_bps = v;
    }
    if let Some(v) = parse_cap(args.get("monthly-bytes"), "monthly-bytes")? {
        limits.monthly_bytes = v;
    }
    if let Some(v) = parse_positive_u32(args.get("max-streams"), "max-streams")? {
        limits.max_streams = v;
    }
    if let Some(v) = parse_positive_u32(args.get("max-tunnels"), "max-tunnels")? {
        limits.max_tunnels = v;
    }
    limits.validate().map_err(|e| e.to_string())?;
    let max_sessions = match parse_cap(args.get("max-sessions"), "max-sessions")? {
        Some(v) => v
            .map(|n| u32::try_from(n).map_err(|_| "--max-sessions is too large".to_string()))
            .transpose()?,
        None => Some(8),
    };
    Ok(CreateParams {
        slug,
        extra_blocked: load_blocklist(args)?,
        allowed_slugs: load_allowlist(args)?,
        scopes: parse_scopes(args.get("scope"))?,
        tenant: args.get("tenant").map(|s| s.to_string()),
        expires_at,
        limits,
        max_sessions,
        account: args.get("account").map(|s| s.to_string()),
    })
}

fn check_slug_not_frozen(store_path: &Path, slug: &str) -> Result<(), String> {
    // A slug frozen after release (SEC-10) cannot be re-issued to a new
    // token until the freeze expires.
    let freeze_path = slug_freeze_path_for_store(store_path);
    let frozen = load_slug_freeze_file(&freeze_path).map_err(|e| e.to_string())?;
    let now = now_unix_secs();
    if let Some(entry) = frozen
        .iter()
        .find(|f| f.slug == slug && f.frozen_until_unix > now)
    {
        return Err(format!(
            "slug {slug:?} is frozen until unix {} after release (SEC-10); \
             wait for the freeze to expire or remove its entry from {}",
            entry.frozen_until_unix,
            freeze_path.display()
        ));
    }
    Ok(())
}

fn report_created(record: &TokenRecord) {
    eprintln!(
        "tunnello-broker: created token id {} slug {} scope {:?} tenant {} expires_at {} \
         bandwidth_bps {} monthly_bytes {} max_sessions {}",
        record.id,
        record.slug.as_deref().unwrap_or("(random per session)"),
        record.scopes,
        record.tenant.as_deref().unwrap_or("-"),
        record
            .expires_at
            .map(|e| e.to_string())
            .unwrap_or_else(|| "never".to_string()),
        record
            .limits
            .bandwidth_bps
            .map(|b| b.to_string())
            .unwrap_or_else(|| "unlimited".to_string()),
        record
            .limits
            .monthly_bytes
            .map(|b| b.to_string())
            .unwrap_or_else(|| "unlimited".to_string()),
        record
            .max_sessions
            .map(|b| b.to_string())
            .unwrap_or_else(|| "unlimited".to_string())
    );
}

fn token_create(args: &Args) -> Result<(), String> {
    let params = create_params(args)?;
    match args.backend()? {
        Backend::Db(store) => {
            if let Some(slug) = &params.slug {
                if let Some(db_path) = store.path() {
                    // Freeze file next to the DB, plus DB freeze table.
                    check_slug_not_frozen(db_path, slug)?;
                    let now = now_unix_secs();
                    if store
                        .list_frozen_slugs()
                        .map_err(|e| e.to_string())?
                        .iter()
                        .any(|f| &f.slug == slug && f.frozen_until_unix > now)
                    {
                        return Err(format!("slug {slug:?} is frozen after release (SEC-10)"));
                    }
                }
            }
            let account_id = match &params.account {
                Some(id_or_label) => Some(
                    store
                        .get_account(id_or_label)
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| format!("account {id_or_label:?} does not exist"))?
                        .id,
                ),
                None => None,
            };
            let (record, token) = store
                .create_token(NewToken {
                    tenant: params.tenant,
                    slug: params.slug,
                    scopes: params.scopes,
                    limits: params.limits,
                    max_sessions: params.max_sessions,
                    expires_at: params.expires_at,
                    account_id,
                    created_by: None,
                })
                .map_err(|e| e.to_string())?;
            report_created(&record);
            println!("{}", token.as_str());
            Ok(())
        }
        Backend::Json(store_path) => {
            if params.account.is_some() {
                return Err(
                    "--account needs --db <sqlite>; the legacy JSON store has no accounts"
                        .to_string(),
                );
            }
            let mut records = load_token_store_or_empty(&store_path).map_err(|e| e.to_string())?;
            if let Some(slug) = &params.slug {
                if records
                    .iter()
                    .any(|r| r.slug.as_deref() == Some(slug) && !r.is_revoked())
                {
                    return Err(format!("slug {slug:?} is already assigned to a token"));
                }
                check_slug_not_frozen(&store_path, slug)?;
            }
            let (mut record, token) = loop {
                let (record, token) = create_token_record_with_policy(
                    params.slug.clone(),
                    params.scopes.clone(),
                    params.expires_at,
                    &params.extra_blocked,
                    &params.allowed_slugs,
                )
                .map_err(|e| e.to_string())?;
                if records.iter().all(|r| r.id != record.id) {
                    break (record, token);
                }
            };
            record.tenant = params.tenant;
            record.limits = params.limits;
            record.max_sessions = params.max_sessions;
            report_created(&record);
            records.push(record);
            save_token_store(&store_path, &records).map_err(|e| e.to_string())?;
            println!("{}", token.as_str());
            Ok(())
        }
    }
}

fn scope_label(record: &TokenRecord) -> String {
    record
        .scopes
        .iter()
        .map(|k| match k {
            TunnelKind::Http => "http",
            TunnelKind::Tcp => "tcp",
            TunnelKind::Udp => "udp",
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn token_list(args: &Args) -> Result<(), String> {
    let include_revoked = args.has("include-revoked");
    let (records, store) = match args.backend()? {
        Backend::Db(store) => (
            store
                .list_tokens(include_revoked)
                .map_err(|e| e.to_string())?,
            Some(store),
        ),
        Backend::Json(path) => {
            let all = load_token_store(&path).map_err(|e| e.to_string())?;
            let records = if include_revoked {
                all
            } else {
                all.into_iter().filter(|r| !r.is_revoked()).collect()
            };
            (records, None)
        }
    };
    if args.has("json") {
        // Hashes are included for operator tooling; raw tokens never exist here.
        println!(
            "{}",
            serde_json::to_string_pretty(&records).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let period = utc_period(now_unix_secs());
    for record in &records {
        let hash_prefix: String = record.token_hash.chars().take(8).collect();
        let usage = match &store {
            Some(store) => store
                .usage(&record.id, &period)
                .map(|u| u.total().to_string())
                .unwrap_or_else(|_| "?".to_string()),
            None => "-".to_string(),
        };
        println!(
            "{}\tslug={}\tscope={}\ttenant={}\tstatus={}\texpires_at={}\tbandwidth_bps={}\tmonthly_bytes={}\tmonth_used={}\tmax_sessions={}\tmax_streams={}\thash={}…",
            record.id,
            record.slug.as_deref().unwrap_or("-"),
            scope_label(record),
            record.tenant.as_deref().unwrap_or("-"),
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
            record
                .limits
                .monthly_bytes
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unlimited".to_string()),
            usage,
            record
                .max_sessions
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unlimited".to_string()),
            record.limits.max_streams,
            hash_prefix
        );
    }
    eprintln!(
        "tunnello-broker: {} token(s), month {period} (UTC)",
        records.len()
    );
    Ok(())
}

/// Freeze revoked tokens' slugs in the sidecar file next to the store
/// and return the entries frozen, so the `--db` caller can also merge
/// them into the store's `slug_freezes` table. The table is what
/// `store backup` carries: a freeze that lives only in the sidecar
/// file is lost when state is deleted and only the backup is restored,
/// and the released slug could be re-issued inside its freeze period
/// (SEC-10; lab.12 restore drill).
fn freeze_revoked_slug(
    store_path: &Path,
    revoked: &[TokenRecord],
    args: &Args,
) -> Result<Vec<FrozenSlug>, String> {
    let now = now_unix_secs();
    let freeze_secs = match args.get("slug-freeze-days") {
        Some(v) => v
            .parse::<u64>()
            .map_err(|e| format!("invalid --slug-freeze-days {v:?}: {e}"))?
            .checked_mul(86_400)
            .ok_or_else(|| format!("--slug-freeze-days {v:?} is too large"))?,
        None => DEFAULT_SLUG_FREEZE.as_secs(),
    };
    let freeze_path = slug_freeze_path_for_store(store_path);
    let mut frozen = load_slug_freeze_file(&freeze_path).map_err(|e| e.to_string())?;
    let mut entries = Vec::new();
    for record in revoked {
        if let Some(slug) = &record.slug {
            let entry = FrozenSlug {
                slug: slug.clone(),
                token_hash: record.token_hash.clone(),
                frozen_until_unix: now.saturating_add(freeze_secs as i64),
            };
            upsert_frozen_slug(
                &mut frozen,
                &entry.slug,
                &entry.token_hash,
                entry.frozen_until_unix,
                now,
            );
            entries.push(entry);
        }
    }
    if !entries.is_empty() {
        save_slug_freeze_file(&freeze_path, &frozen).map_err(|e| e.to_string())?;
    }
    Ok(entries)
}

fn token_revoke(args: &Args) -> Result<(), String> {
    let target = args
        .positional
        .first()
        .ok_or_else(|| "token revoke needs an <id-or-hash>".to_string())?
        .clone();
    match args.backend()? {
        Backend::Db(store) => {
            let record = store
                .get_token(&target)
                .map_err(|e| e.to_string())?
                .filter(|r| !r.is_revoked())
                .ok_or_else(|| format!("no active token with id or hash {target:?}"))?;
            if let Some(db_path) = store.path() {
                let entries = freeze_revoked_slug(db_path, &[record], args)?;
                // Also persist into the DB freeze table (fail-closed,
                // before the revoke): `store backup` must carry the
                // freeze, or a restore onto fresh state would let the
                // released slug be re-issued (SEC-10).
                if !entries.is_empty() {
                    store
                        .merge_frozen_slugs(&entries)
                        .map_err(|e| e.to_string())?;
                }
            }
            store.revoke_token(&target).map_err(|e| e.to_string())?;
        }
        Backend::Json(store_path) => {
            let mut records = load_token_store(&store_path).map_err(|e| e.to_string())?;
            let revoked: Vec<TokenRecord> = records
                .iter()
                .filter(|r| r.id == target || r.token_hash == target)
                .cloned()
                .collect();
            if revoked.is_empty() {
                return Err(format!("no token with id or hash {target:?}"));
            }
            records.retain(|r| r.id != target && r.token_hash != target);
            save_token_store(&store_path, &records).map_err(|e| e.to_string())?;
            freeze_revoked_slug(&store_path, &revoked, args)?;
        }
    }
    eprintln!(
        "tunnello-broker: revoked token {target}; a running broker picks this up on its next \
         store reload (<=0.5s) and closes live sessions"
    );
    Ok(())
}

fn token_rotate(args: &Args) -> Result<(), String> {
    let target = args
        .positional
        .first()
        .ok_or_else(|| "token rotate needs an <id-or-hash>".to_string())?
        .clone();
    let token = match args.backend()? {
        Backend::Db(store) => store
            .rotate_token(&target)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no active token with id or hash {target:?}"))?,
        Backend::Json(store_path) => {
            let mut records = load_token_store(&store_path).map_err(|e| e.to_string())?;
            let record = records
                .iter_mut()
                .find(|r| (r.id == target || r.token_hash == target) && !r.is_revoked())
                .ok_or_else(|| format!("no active token with id or hash {target:?}"))?;
            let token = tunnello_proto::generate_token();
            record.token_hash = hash_token(&token);
            save_token_store(&store_path, &records).map_err(|e| e.to_string())?;
            token
        }
    };
    eprintln!(
        "tunnello-broker: rotated token {target}; the old secret is refused and live sessions \
         close on the broker's next store reload (<=0.5s)"
    );
    // The new raw token, exactly once, on stdout.
    println!("{}", token.as_str());
    Ok(())
}

fn quota_update_from_args(args: &Args) -> Result<QuotaUpdate, String> {
    Ok(QuotaUpdate {
        bandwidth_bps: parse_cap(args.get("bandwidth-bps"), "bandwidth-bps")?,
        monthly_bytes: parse_cap(args.get("monthly-bytes"), "monthly-bytes")?,
        max_sessions: parse_cap(args.get("max-sessions"), "max-sessions")?
            .map(|v| {
                v.map(|n| u32::try_from(n).map_err(|_| "--max-sessions is too large".to_string()))
                    .transpose()
            })
            .transpose()?,
        max_streams: parse_positive_u32(args.get("max-streams"), "max-streams")?,
        max_tunnels: parse_positive_u32(args.get("max-tunnels"), "max-tunnels")?,
    })
}

fn quota_set(args: &Args) -> Result<(), String> {
    let target = args
        .positional
        .first()
        .ok_or_else(|| "quota set needs an <id-or-hash>".to_string())?
        .clone();
    let update = quota_update_from_args(args)?;
    match args.backend()? {
        Backend::Db(store) => {
            if !store
                .update_quota(&target, &update)
                .map_err(|e| e.to_string())?
            {
                return Err(format!("no active token with id or hash {target:?}"));
            }
        }
        Backend::Json(store_path) => {
            let mut records = load_token_store(&store_path).map_err(|e| e.to_string())?;
            let record = records
                .iter_mut()
                .find(|r| (r.id == target || r.token_hash == target) && !r.is_revoked())
                .ok_or_else(|| format!("no active token with id or hash {target:?}"))?;
            if let Some(v) = update.bandwidth_bps {
                record.limits.bandwidth_bps = v;
            }
            if let Some(v) = update.monthly_bytes {
                record.limits.monthly_bytes = v;
            }
            if let Some(v) = update.max_sessions {
                record.max_sessions = v;
            }
            if let Some(v) = update.max_streams {
                record.limits.max_streams = v;
            }
            if let Some(v) = update.max_tunnels {
                record.limits.max_tunnels = v;
            }
            record.limits.validate().map_err(|e| e.to_string())?;
            save_token_store(&store_path, &records).map_err(|e| e.to_string())?;
        }
    }
    eprintln!(
        "tunnello-broker: quota updated for {target}; applies to new sessions after the \
         broker's next store reload (<=0.5s), live sessions keep their admitted limits \
         except monthly exhaustion, which closes them"
    );
    Ok(())
}

fn quota_show(args: &Args) -> Result<(), String> {
    let store = args.db()?;
    let period = utc_period(now_unix_secs());
    let records = store.list_tokens(false).map_err(|e| e.to_string())?;
    let only = args.get("token");
    let mut rows = Vec::new();
    for record in records
        .iter()
        .filter(|r| only.map(|t| t == r.id || t == r.token_hash).unwrap_or(true))
    {
        let usage = store
            .usage(&record.id, &period)
            .map_err(|e| e.to_string())?;
        rows.push(serde_json::json!({
            "token_id": record.id,
            "tenant": record.tenant,
            "slug": record.slug,
            "scope": scope_label(record),
            "status": record.status_at(now_unix_secs()),
            "bandwidth_bps": record.limits.bandwidth_bps,
            "monthly_bytes": record.limits.monthly_bytes,
            "max_sessions": record.max_sessions,
            "max_streams": record.limits.max_streams,
            "max_tunnels": record.limits.max_tunnels,
            "month_period": period,
            "month_bytes_in": usage.bytes_in,
            "month_bytes_out": usage.bytes_out,
            "month_bytes_total": usage.total(),
        }));
    }
    if args.has("json") {
        println!(
            "{}",
            serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
        );
    } else {
        for row in &rows {
            println!(
                "{}\ttenant={}\tmonth={}\tused={}/{}\tbandwidth_bps={}\tmax_sessions={}\tmax_streams={}",
                row["token_id"].as_str().unwrap_or("-"),
                row["tenant"].as_str().unwrap_or("-"),
                period,
                row["month_bytes_total"],
                row["monthly_bytes"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "unlimited".to_string()),
                row["bandwidth_bps"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "unlimited".to_string()),
                row["max_sessions"]
                    .as_u64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "unlimited".to_string()),
                row["max_streams"],
            );
        }
        eprintln!(
            "tunnello-broker: {} token(s), month {period} (UTC)",
            rows.len()
        );
    }
    Ok(())
}

fn audit_list(args: &Args) -> Result<(), String> {
    let store = args.db()?;
    let limit: usize = match args.get("limit") {
        Some(v) => v.parse().map_err(|_| format!("invalid --limit {v:?}"))?,
        None => 50,
    };
    let entries = store.list_audit(limit).map_err(|e| e.to_string())?;
    if args.has("json") {
        println!(
            "{}",
            serde_json::to_string_pretty(&entries).map_err(|e| e.to_string())?
        );
    } else {
        for entry in &entries {
            println!(
                "{}\t{}\t{}\t{}\t{}\t{}",
                entry.id,
                entry.ts,
                entry.event,
                entry.actor.as_deref().unwrap_or("-"),
                entry.token_id.as_deref().unwrap_or("-"),
                entry.detail
            );
        }
        eprintln!(
            "tunnello-broker: {} audit entr(ies), newest first",
            entries.len()
        );
    }
    Ok(())
}

fn audit_prune(args: &Args) -> Result<(), String> {
    let store = args.db()?;
    let retention_days: i64 = match args.get("retention-days") {
        Some(v) => v
            .parse()
            .map_err(|_| format!("invalid --retention-days {v:?}"))?,
        None => DEFAULT_AUDIT_RETENTION_DAYS,
    };
    let removed = store
        .prune_audit(retention_days, now_unix_secs())
        .map_err(|e| e.to_string())?;
    eprintln!(
        "tunnello-broker: pruned {removed} audit entr(ies) older than {retention_days} day(s)"
    );
    Ok(())
}

fn store_cmd(sub: &str, args: &Args) -> Result<(), String> {
    match sub {
        "import-legacy" => {
            let store = args.db()?;
            let from = args
                .get("from")
                .ok_or_else(|| "--from <legacy-json> is required".to_string())?;
            let report = store
                .import_legacy_json(&PathBuf::from(from))
                .map_err(|e| e.to_string())?;
            eprintln!(
                "tunnello-broker: imported {} token(s), skipped {} duplicate(s); \
                 existing tokens keep working, no reissue needed",
                report.imported, report.skipped_duplicates
            );
            Ok(())
        }
        "info" => {
            let store = args.db()?;
            let active = store.list_tokens(false).map_err(|e| e.to_string())?.len();
            let all = store.list_tokens(true).map_err(|e| e.to_string())?.len();
            println!(
                "schema_version={} tokens_active={} tokens_total={} month={}",
                store.schema_version().map_err(|e| e.to_string())?,
                active,
                all,
                utc_period(now_unix_secs())
            );
            Ok(())
        }
        "backup" => {
            let store = args.db()?;
            let to = args
                .get("to")
                .ok_or_else(|| "--to <file> is required".to_string())?;
            // Heal freezes that exist only in the sidecar file (CLI
            // revokes from before they were merged into the DB): the
            // backup must be a complete broker state, slug freezes
            // included, or a restore would unfreeze released slugs.
            if let Some(db_path) = store.path() {
                let freeze_path = slug_freeze_path_for_store(db_path);
                let entries = load_slug_freeze_file(&freeze_path).map_err(|e| e.to_string())?;
                if !entries.is_empty() {
                    store
                        .merge_frozen_slugs(&entries)
                        .map_err(|e| e.to_string())?;
                    eprintln!(
                        "tunnello-broker: imported {} slug freeze(s) from {} into the store before backup",
                        entries.len(),
                        freeze_path.display()
                    );
                }
            }
            store
                .backup_to(&PathBuf::from(to))
                .map_err(|e| e.to_string())?;
            eprintln!("tunnello-broker: backup written to {to} (mode 600)");
            Ok(())
        }
        "restore" => {
            // Standby promotion: --db is the *target* path here and
            // must not be opened as a live store first.
            let from = args
                .get("from")
                .ok_or_else(|| "--from <snapshot> is required".to_string())?;
            let to = args
                .get("db")
                .ok_or_else(|| "--db <sqlite> target is required".to_string())?;
            let report =
                restore_snapshot(&PathBuf::from(from), &PathBuf::from(to), args.has("force"))
                    .map_err(|e| e.to_string())?;
            eprintln!(
                "tunnello-broker: restored snapshot to {to} (schema v{}, {} token(s), mode 600)",
                report.schema_version, report.token_count
            );
            Ok(())
        }
        other => Err(format!(
            "unknown store subcommand {other:?} (expected import-legacy|info|backup|restore)"
        )),
    }
}

/// `ha status`: broker heartbeats + slug leases from the shared
/// store, with heartbeat ages so a dead peer is obvious. Slug and
/// broker id are operator metadata already in the store; token
/// hashes are truncated to a prefix.
fn ha_cmd(sub: &str, args: &Args) -> Result<(), String> {
    match sub {
        "status" => {
            let store = args.db()?;
            let now = now_unix_secs();
            let brokers = store.list_broker_heartbeats().map_err(|e| e.to_string())?;
            let leases = store.list_slug_leases().map_err(|e| e.to_string())?;
            if args.has("json") {
                let value = serde_json::json!({
                    "now_unix": now,
                    "brokers": brokers.iter().map(|b| serde_json::json!({
                        "broker_id": b.broker_id,
                        "started_at": b.started_at,
                        "heartbeat_at": b.heartbeat_at,
                        "heartbeat_age_secs": now - b.heartbeat_at,
                    })).collect::<Vec<_>>(),
                    "leases": leases.iter().map(|l| serde_json::json!({
                        "slug": l.slug,
                        "broker_id": l.broker_id,
                        "heartbeat_age_secs": now - l.heartbeat_at,
                        "expires_at": l.expires_at,
                    })).collect::<Vec<_>>(),
                });
                println!("{value}");
            } else {
                for b in &brokers {
                    println!(
                        "broker {} started_at={} heartbeat_age={}s",
                        b.broker_id,
                        b.started_at,
                        now - b.heartbeat_at
                    );
                }
                for l in &leases {
                    println!(
                        "lease slug={} broker={} heartbeat_age={}s expires_at={}",
                        l.slug,
                        l.broker_id,
                        now - l.heartbeat_at,
                        l.expires_at
                    );
                }
                if brokers.is_empty() && leases.is_empty() {
                    println!("no ha brokers or leases recorded");
                }
            }
            Ok(())
        }
        other => Err(format!("unknown ha subcommand {other:?} (expected status)")),
    }
}

// ---------------------------------------------------------------------------
// Custom domains CLI (Wave 4 Track B). Operator surface over the same
// store API the dashboard uses; every command is token-scoped.
// ---------------------------------------------------------------------------

fn domain_resolver(
    args: &Args,
) -> Result<std::sync::Arc<dyn tunnello_broker::DnsResolver>, String> {
    match args.get("dns-server") {
        Some(raw) => {
            let server: SocketAddr = raw
                .parse()
                .map_err(|e| format!("invalid --dns-server {raw:?}: {e}"))?;
            Ok(std::sync::Arc::new(
                tunnello_broker::SystemDnsResolver::new(server),
            ))
        }
        None => tunnello_broker::SystemDnsResolver::from_resolv_conf()
            .map(|r| std::sync::Arc::new(r) as std::sync::Arc<dyn tunnello_broker::DnsResolver>)
            .map_err(|e| e.to_string()),
    }
}

fn print_domain(row: &tunnello_broker::CustomDomain, base_domain: &str) {
    let (rec_name, rec_type, rec_value) = row.verification_record(base_domain);
    println!(
        "{}\ttoken={}\tstatus={}\tmethod={}\tcert={}\trevoked={}",
        row.domain,
        row.token_id,
        row.status.as_str(),
        row.method.as_str(),
        row.cert_status.as_str(),
        row.is_revoked()
    );
    if !row.is_revoked() {
        println!("  publish {rec_type} {rec_name} -> {rec_value}");
    }
    if let Some(err) = &row.last_error {
        println!("  last_error={err}");
    }
    println!(
        "  dnssec={} next_reverify_at={} reverify_failures={} grace_until={} routing_frozen_at={}",
        row.dnssec_status.as_str(),
        row.next_reverify_at
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".to_string()),
        row.reverify_failures,
        row.grace_until
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".to_string()),
        row.routing_frozen_at
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".to_string())
    );
}

fn domain_cmd(sub: &str, args: &Args) -> Result<(), String> {
    let base_domain = args.get("base-domain").unwrap_or("localhost").to_string();
    match sub {
        "add" => {
            let store = args.db()?;
            let token_id = args
                .get("token")
                .ok_or_else(|| "--token <token-id> is required".to_string())?;
            let domain = args
                .positional
                .first()
                .ok_or_else(|| "domain name is required".to_string())?;
            let method = tunnello_broker::VerificationMethod::parse(
                args.get("method").unwrap_or("txt"),
            )
            .ok_or_else(|| "unknown --method (expected txt|cname)".to_string())?;
            let row = store
                .register_domain(token_id, domain, method, &base_domain)
                .map_err(|e| e.to_string())?;
            print_domain(&row, &base_domain);
            eprintln!(
                "tunnello-broker: domain {} registered pending; publish the record above, \
                 then run `domain verify`",
                row.domain
            );
            Ok(())
        }
        "list" => {
            let store = args.db()?;
            let rows = store
                .list_domains(args.get("token"), args.has("include-revoked"))
                .map_err(|e| e.to_string())?;
            if args.has("json") {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
                );
            } else {
                for row in &rows {
                    print_domain(row, &base_domain);
                }
                eprintln!("tunnello-broker: {} domain(s)", rows.len());
            }
            Ok(())
        }
        "verify" => {
            let store = args.db()?;
            let token_id = args
                .get("token")
                .ok_or_else(|| "--token <token-id> is required".to_string())?;
            let domain = args
                .positional
                .first()
                .ok_or_else(|| "domain name is required".to_string())?;
            let resolver = domain_resolver(args)?;
            let row = store
                .verify_domain(token_id, domain, &base_domain, resolver.as_ref())
                .map_err(|e| e.to_string())?;
            print_domain(&row, &base_domain);
            if row.status == tunnello_broker::DomainStatus::Verified {
                eprintln!(
                    "tunnello-broker: domain {} verified; routing opens for the owning \
                     token's live HTTP sessions (running broker picks it up on its poll)",
                    row.domain
                );
                Ok(())
            } else {
                Err(format!(
                    "domain {} not verified ({}); check the DNS record and retry",
                    row.domain,
                    row.last_error.as_deref().unwrap_or("dns_mismatch")
                ))
            }
        }
        "remove" | "revoke" => {
            let store = args.db()?;
            let token_id = args
                .get("token")
                .ok_or_else(|| "--token <token-id> is required".to_string())?;
            let domain = args
                .positional
                .first()
                .ok_or_else(|| "domain name is required".to_string())?;
            let done = store
                .revoke_domain(token_id, domain)
                .map_err(|e| e.to_string())?;
            if done {
                eprintln!(
                    "tunnello-broker: domain {domain} revoked; routing closes on the \
                     running broker's next poll (dashboard revoke is immediate)"
                );
                Ok(())
            } else {
                Err(format!(
                    "no active domain {domain:?} for token {token_id}"
                ))
            }
        }
        "reverify-due" => {
            // One automatic-schedule sweep by hand (cron/operator).
            // Counts only on stdout; alerts also warn on stderr.
            // The worker id is unique to this process so a running
            // broker sweeping at the same moment skips claimed
            // domains instead of double-checking them.
            let store = args.db()?;
            let resolver = domain_resolver(args)?;
            let limit = match args.get("limit") {
                Some(v) => v
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --limit {v:?}: {e}"))?,
                None => tunnello_broker::REVERIFY_BATCH,
            };
            let worker = format!(
                "cli-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            let report = store
                .reverify_due_domains_at(
                    tunnello_broker::now_unix_secs(),
                    &base_domain,
                    resolver.as_ref(),
                    &worker,
                    limit,
                )
                .map_err(|e| e.to_string())?;
            if args.has("json") {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "checked={} ok={} recovered={} grace_started={} frozen={} bogus={} transient={} skipped_race={}",
                    report.checked,
                    report.ok,
                    report.recovered,
                    report.grace_started,
                    report.frozen,
                    report.bogus,
                    report.transient,
                    report.skipped_race
                );
            }
            if report.alerts() > 0 {
                eprintln!(
                    "tunnello-broker: WARNING custom-domain re-verification alerts: \
                     {} grace started, {} routing frozen, {} bogus",
                    report.grace_started, report.frozen, report.bogus
                );
            }
            Ok(())
        }
        "acme-begin" | "acme-complete" => {
            // Mock issuer only in this build. The explicit --mock flag
            // is the operator acknowledging no real certificate and
            // no CA contact happens here.
            if !args.has("mock") {
                return Err(
                    "ACME for custom domains is mock-only in this build; \
                     pass --mock to run the simulated challenge (no real \
                     certificate is issued)"
                        .to_string(),
                );
            }
            let store = args.db()?;
            let token_id = args
                .get("token")
                .ok_or_else(|| "--token <token-id> is required".to_string())?;
            let domain = args
                .positional
                .first()
                .ok_or_else(|| "domain name is required".to_string())?;
            if sub == "acme-begin" {
                let challenge_type = tunnello_broker::AcmeChallengeType::parse(
                    args.get("challenge").unwrap_or("dns-01"),
                )
                .ok_or_else(|| "unknown --challenge (expected http-01|dns-01)".to_string())?;
                let challenge = store
                    .begin_acme_mock(token_id, domain, challenge_type)
                    .map_err(|e| e.to_string())?;
                match challenge_type {
                    tunnello_broker::AcmeChallengeType::Dns01 => {
                        println!(
                            "publish TXT {} -> {}",
                            challenge.txt_name, challenge.txt_value
                        );
                    }
                    tunnello_broker::AcmeChallengeType::Http01 => {
                        println!(
                            "broker serves /.well-known/acme-challenge/{} for host {} \
                             (running broker picks the challenge up on its poll)",
                            challenge.token, challenge.domain
                        );
                    }
                }
                eprintln!(
                    "tunnello-broker: mock ACME {} challenge started for {} (mock only)",
                    challenge_type.as_str(),
                    challenge.domain
                );
                Ok(())
            } else {
                let resolver = domain_resolver(args)?;
                // No HTTP fetcher in the CLI: mock HTTP-01 completion
                // fails honestly here; DNS-01 completes via DNS.
                let row = store
                    .complete_acme_mock(token_id, domain, resolver.as_ref(), None)
                    .map_err(|e| e.to_string())?;
                print_domain(&row, &base_domain);
                eprintln!(
                    "tunnello-broker: mock ACME complete for {} (issued_mock, \
                     no real certificate)",
                    row.domain
                );
                Ok(())
            }
        }
        other => Err(format!(
            "unknown domain subcommand {other:?} (expected add|list|verify|remove|reverify-due|acme-begin|acme-complete)"
        )),
    }
}

/// Read the admin password from stdin and write only its Argon2id
fn account_cmd(sub: &str, args: &Args) -> Result<(), String> {
    let store = args.db()?;
    match sub {
        "create" => {
            let label = args
                .positional
                .first()
                .ok_or("account create needs a <label>")?;
            let monthly = parse_cap(args.get("monthly-bytes"), "monthly-bytes")?.unwrap_or(None);
            let max_sessions = parse_cap(args.get("max-sessions"), "max-sessions")?
                .unwrap_or(None)
                .map(|n| u32::try_from(n).map_err(|_| "--max-sessions is too large".to_string()))
                .transpose()?;
            let account = store
                .create_account(label, monthly, max_sessions)
                .map_err(|e| e.to_string())?;
            if args.has("json") {
                println!(
                    "{}",
                    serde_json::to_string(&account).map_err(|e| e.to_string())?
                );
            } else {
                println!("{} {}", account.id, account.label);
            }
            Ok(())
        }
        "list" => {
            let accounts = store.list_accounts().map_err(|e| e.to_string())?;
            if args.has("json") {
                println!(
                    "{}",
                    serde_json::to_string(&accounts).map_err(|e| e.to_string())?
                );
            } else {
                for a in &accounts {
                    println!(
                        "{} {} status={} monthly_bytes={} max_sessions={}",
                        a.id,
                        a.label,
                        a.status.as_str(),
                        a.monthly_bytes
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "unlimited".into()),
                        a.max_sessions
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "unlimited".into())
                    );
                }
            }
            Ok(())
        }
        "suspend" | "reactivate" => {
            let id = args
                .positional
                .first()
                .ok_or("account suspend/reactivate needs <id-or-label>")?;
            let (status, reason) = if sub == "suspend" {
                (
                    AccountStatus::Suspended,
                    Some(args.get("reason").unwrap_or("abuse")),
                )
            } else {
                (AccountStatus::Active, None)
            };
            match store
                .set_account_status(id, status, reason)
                .map_err(|e| e.to_string())?
            {
                Some(account) => {
                    eprintln!(
                        "tunnello-broker: account {} now {} (live sessions close on next broker reload)",
                        account.id,
                        account.status.as_str()
                    );
                    Ok(())
                }
                None => Err(format!("account {id:?} not found")),
            }
        }
        "assign" => {
            let token = args.get("token").ok_or("--token <id> is required")?;
            let account_id = match args.get("account") {
                Some(id_or_label) => Some(
                    store
                        .get_account(id_or_label)
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| format!("account {id_or_label:?} does not exist"))?
                        .id,
                ),
                None => None,
            };
            if store
                .assign_token_account(token, account_id.as_deref())
                .map_err(|e| e.to_string())?
            {
                eprintln!("tunnello-broker: token account assignment updated");
                Ok(())
            } else {
                Err(format!("token {token:?} not found"))
            }
        }
        other => Err(format!(
            "unknown account subcommand {other:?} (create|list|suspend|reactivate|assign)"
        )),
    }
}

fn parse_target_kind(args: &Args) -> Result<ReportTargetKind, String> {
    let raw = args
        .get("kind")
        .ok_or("--kind slug|token|domain|account is required")?;
    ReportTargetKind::parse(raw)
        .ok_or_else(|| format!("unknown --kind {raw:?} (slug|token|domain|account)"))
}

fn abuse_cmd(sub: &str, args: &Args) -> Result<(), String> {
    let store = args.db()?;
    match sub {
        "report" => {
            let kind = parse_target_kind(args)?;
            let target = args.get("target").ok_or("--target <ref> is required")?;
            let category = args.get("category").unwrap_or("abuse");
            let detail = args.get("detail").unwrap_or("");
            let report = store
                .create_abuse_report(kind, target, category, detail)
                .map_err(|e| e.to_string())?;
            if args.has("json") {
                println!(
                    "{}",
                    serde_json::to_string(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!("{} open {}:{}", report.id, kind.as_str(), report.target_ref);
            }
            Ok(())
        }
        "list" => {
            let limit: usize = match args.get("limit") {
                Some(v) => v.parse().map_err(|_| format!("invalid --limit {v:?}"))?,
                None => 50,
            };
            let status = if args.has("open") {
                Some(ReportStatus::Open)
            } else {
                None
            };
            let reports = store
                .list_abuse_reports(status, limit)
                .map_err(|e| e.to_string())?;
            if args.has("json") {
                println!(
                    "{}",
                    serde_json::to_string(&reports).map_err(|e| e.to_string())?
                );
            } else {
                for r in &reports {
                    println!(
                        "{} {} {}:{} category={} status={}",
                        r.id,
                        r.created_at,
                        r.target_kind.as_str(),
                        r.target_ref,
                        r.category,
                        r.status.as_str()
                    );
                }
            }
            Ok(())
        }
        "takedown" => {
            let kind = parse_target_kind(args)?;
            let target = args.get("target").ok_or("--target <ref> is required")?;
            let reason = args.get("reason").unwrap_or("abuse");
            let outcome = store
                .takedown(kind, target, reason, args.get("report"))
                .map_err(|e| e.to_string())?;
            if args.has("json") {
                println!(
                    "{}",
                    serde_json::to_string(&outcome).map_err(|e| e.to_string())?
                );
            } else {
                eprintln!(
                    "tunnello-broker: takedown revoked {} token(s){}; live sessions close on next broker reload",
                    outcome.revoked_token_ids.len(),
                    if outcome.suspended_account_id.is_some() {
                        ", suspended 1 account"
                    } else {
                        ""
                    }
                );
            }
            Ok(())
        }
        "dismiss" => {
            let id = args
                .positional
                .first()
                .ok_or("abuse dismiss needs <report-id>")?;
            if store.dismiss_abuse_report(id).map_err(|e| e.to_string())? {
                eprintln!("tunnello-broker: report {id} dismissed");
                Ok(())
            } else {
                Err(format!("open report {id:?} not found"))
            }
        }
        other => Err(format!(
            "unknown abuse subcommand {other:?} (report|list|takedown|dismiss)"
        )),
    }
}

/// hash (mode 600). The password itself never touches argv, disk or
/// logs. One line of stdin is the password.
fn admin_set_password(args: &Args) -> Result<(), String> {
    let path = args
        .get("admin-password-file")
        .ok_or_else(|| "--admin-password-file <file> is required".to_string())?;
    let raw = read_password_stdin()?;
    let password = raw.trim_end_matches(['\n', '\r']);
    let hash = hash_admin_password(password).map_err(|e| e.to_string())?;
    let path = PathBuf::from(path);
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, format!("{hash}\n"))
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &path).map_err(|e| format!("cannot replace {}: {e}", path.display()))?;
    eprintln!(
        "tunnello-broker: admin password hash written to {} (mode 600)",
        path.display()
    );
    Ok(())
}

/// Password from stdin, bounded like a secret file (lab.17
/// lane A): at most `MAX_SECRET_FILE_BYTES + 1` bytes are ever
/// read, in chunks via `take`; oversize is a clean refusal.
fn read_password_stdin() -> Result<String, String> {
    use std::io::Read as _;
    let mut raw = String::new();
    std::io::stdin()
        .take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("cannot read password from stdin ({:?})", e.kind()))?;
    if raw.len() as u64 > MAX_SECRET_FILE_BYTES {
        return Err(format!(
            "password from stdin exceeds size limit ({MAX_SECRET_FILE_BYTES} bytes)"
        ));
    }
    Ok(raw.trim_end_matches(['\n', '\r']).to_string())
}

/// Dashboard RBAC user management from the host shell. The shell is
/// already the highest trust boundary (it can rewrite the owner
/// password file), so these commands are not role-bounded; every
/// change is audited with actor `cli`. Passwords come from stdin,
/// never argv. The bootstrap owner is not a database user.
fn admin_user_cmd(sub: &str, args: &Args) -> Result<(), String> {
    let store = args.db()?;
    let username = || {
        args.positional
            .first()
            .map(|s| s.as_str())
            .ok_or_else(|| format!("admin {sub} needs a <username>"))
    };
    let role = || {
        args.get("role")
            .and_then(Role::parse)
            .ok_or_else(|| "--role viewer|operator|admin|owner is required".to_string())
    };
    match sub {
        "user-add" => {
            let password = read_password_stdin()?;
            let hash = hash_admin_password(&password).map_err(|e| e.to_string())?;
            let user = store
                .create_dashboard_user(username()?, &hash, role()?, Some("cli"))
                .map_err(|e| e.to_string())?;
            println!("{} role={}", user.username, user.role.as_str());
        }
        "user-list" => {
            let users = store.list_dashboard_users().map_err(|e| e.to_string())?;
            if args.has("json") {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&users).map_err(|e| e.to_string())?
                );
            } else {
                for user in &users {
                    println!(
                        "{} role={} status={}",
                        user.username,
                        user.role.as_str(),
                        if user.disabled_at.is_some() {
                            "disabled"
                        } else {
                            "active"
                        }
                    );
                }
            }
        }
        "user-role" => {
            if !store
                .set_dashboard_user_role(username()?, role()?, Some(("cli", "owner")))
                .map_err(|e| e.to_string())?
            {
                return Err(format!("dashboard user {:?} does not exist", username()?));
            }
            println!("{} role={}", username()?, role()?.as_str());
        }
        "user-disable" | "user-enable" => {
            let disabled = sub == "user-disable";
            if !store
                .set_dashboard_user_disabled(username()?, disabled, Some(("cli", "owner")))
                .map_err(|e| e.to_string())?
            {
                return Err(format!("dashboard user {:?} does not exist", username()?));
            }
            println!(
                "{} status={}",
                username()?,
                if disabled { "disabled" } else { "active" }
            );
        }
        "user-password" => {
            let password = read_password_stdin()?;
            let hash = hash_admin_password(&password).map_err(|e| e.to_string())?;
            if !store
                .set_dashboard_user_password(username()?, &hash, Some(("cli", "owner")))
                .map_err(|e| e.to_string())?
            {
                return Err(format!("dashboard user {:?} does not exist", username()?));
            }
            println!("{} password updated", username()?);
        }
        other => return Err(format!("unknown admin subcommand {other:?}")),
    }
    Ok(())
}

/// Default TOTP key path: `<totp-file>.key` next to the secret file.
fn totp_config_from_args(args: &Args) -> Option<TotpConfig> {
    let secret_file = PathBuf::from(args.get("admin-totp-file")?);
    let key_file = match args.get("admin-totp-key-file") {
        Some(path) => PathBuf::from(path),
        None => {
            let mut name = secret_file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "admin-totp".to_string());
            name.push_str(".key");
            secret_file.with_file_name(name)
        }
    };
    Some(TotpConfig {
        secret_file,
        key_file,
    })
}

/// Assemble the optional OIDC config from serve flags. All of
/// issuer/client-id/redirect-uri/allowed-subject are required
/// together; a partial set is a startup error, never a silent
/// half-enabled SSO. The client secret comes from a file.
fn oidc_config_from_args(args: &Args) -> Result<Option<OidcConfig>, String> {
    let issuer = args.get("admin-oidc-issuer");
    let client_id = args.get("admin-oidc-client-id");
    let redirect_uri = args.get("admin-oidc-redirect-uri");
    let allowed_subjects = args.get_all("admin-oidc-allowed-subject");
    let secret_file = args.get("admin-oidc-client-secret-file");
    let ca_file = args.get("admin-oidc-ca-file");
    if issuer.is_none()
        && client_id.is_none()
        && redirect_uri.is_none()
        && allowed_subjects.is_empty()
        && secret_file.is_none()
        && ca_file.is_none()
    {
        return Ok(None);
    }
    let (Some(issuer), Some(client_id), Some(redirect_uri)) = (issuer, client_id, redirect_uri)
    else {
        return Err("--admin-oidc-issuer, --admin-oidc-client-id and \
             --admin-oidc-redirect-uri must be given together"
            .to_string());
    };
    if allowed_subjects.is_empty() {
        return Err(
            "at least one --admin-oidc-allowed-subject <sub> is required \
             (SSO must never admit any account at the IdP)"
                .to_string(),
        );
    }
    let client_secret = match secret_file {
        Some(path) => Some(
            read_secret_file(Path::new(path), "OIDC client secret")
                .map_err(|e| e.to_string())?
                .trim()
                .to_string(),
        ),
        None => None,
    };
    if client_secret.as_deref() == Some("") {
        return Err("OIDC client secret file is empty".to_string());
    }
    Ok(Some(OidcConfig {
        issuer: issuer.to_string(),
        client_id: client_id.to_string(),
        client_secret,
        redirect_uri: redirect_uri.to_string(),
        allowed_subjects,
        ca_pem: ca_file.map(PathBuf::from),
        // Plain-http loopback issuers are a test/dev facility of
        // the library; the CLI never enables them.
        allow_insecure_loopback: false,
    }))
}

/// Enrol TOTP MFA: writes the encrypted secret + key files (mode
/// 600) and prints the otpauth:// URI exactly once for the
/// operator's authenticator app. The URI contains the secret —
/// treat the terminal scrollback accordingly.
fn admin_portal_mfa_keygen(args: &Args) -> Result<(), String> {
    let path = args
        .get("portal-mfa-key-file")
        .ok_or_else(|| "--portal-mfa-key-file <file> is required".to_string())?;
    generate_portal_mfa_key_file(Path::new(path)).map_err(|e| e.to_string())?;
    println!(
        "portal MFA key written to {path} (mode 600). Back it up offline; \
         serve with --portal --portal-mfa-key-file {path}."
    );
    Ok(())
}

fn admin_totp_enroll(args: &Args) -> Result<(), String> {
    let config = totp_config_from_args(args)
        .ok_or_else(|| "--admin-totp-file <file> is required".to_string())?;
    let uri =
        enroll_totp(&config, "Tunnello", "admin", args.has("force")).map_err(|e| e.to_string())?;
    println!("{uri}");
    eprintln!(
        "tunnello-broker: TOTP secret written to {} and key to {} (mode 600). \
         Add the URI above to your authenticator app now; it is shown once. \
         Then serve with --admin-totp-file {} to require MFA.",
        config.secret_file.display(),
        config.key_file.display(),
        config.secret_file.display()
    );
    Ok(())
}

/// Apply the lab.19 operator UDP cap flags to `limits`.
/// Fail-closed throughout: an unknown `--udp-*` flag (a typo must
/// never silently keep the default), a repeated flag, or a
/// non-numeric/negative/overflowing value all refuse startup.
/// Range/coherence validation itself lives in
/// [`UdpLimits::validate`], run by `start_broker`.
fn apply_udp_limit_flags(args: &Args, limits: &mut UdpLimits) -> Result<(), String> {
    const KNOWN: [&str; 7] = [
        "udp-bind-ip",
        "udp-rate-source-packets",
        "udp-rate-source-bytes",
        "udp-rate-session-packets",
        "udp-rate-session-bytes",
        "udp-reply-factor",
        "udp-reply-allowance-bytes",
    ];
    for (name, _) in &args.flags {
        if name.starts_with("udp-") && !KNOWN.contains(&name.as_str()) {
            return Err(format!(
                "unknown flag --{name} (expected one of {})",
                KNOWN
                    .iter()
                    .map(|k| format!("--{k}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    fn one(args: &Args, name: &str) -> Result<Option<u64>, String> {
        let values = args.get_all(name);
        match values.len() {
            0 => Ok(None),
            1 => values[0]
                .parse::<u64>()
                .map(Some)
                .map_err(|e| format!("invalid --{name} {:?}: {e}", values[0])),
            _ => Err(format!("--{name} given more than once")),
        }
    }
    fn packets(args: &Args, name: &str) -> Result<Option<u32>, String> {
        one(args, name)?
            .map(|v| u32::try_from(v).map_err(|_| format!("--{name} is too large")))
            .transpose()
    }
    if let Some(v) = packets(args, "udp-rate-source-packets")? {
        limits.rate_source_packets = v;
    }
    if let Some(v) = one(args, "udp-rate-source-bytes")? {
        limits.rate_source_bytes = v;
    }
    if let Some(v) = packets(args, "udp-rate-session-packets")? {
        limits.rate_session_packets = v;
    }
    if let Some(v) = one(args, "udp-rate-session-bytes")? {
        limits.rate_session_bytes = v;
    }
    if let Some(v) = one(args, "udp-reply-factor")? {
        limits.reply_factor = v;
    }
    if let Some(v) = one(args, "udp-reply-allowance-bytes")? {
        limits.reply_allowance_bytes = v;
    }
    limits.validate()
}

/// Apply the operator tunnel-ceiling flag to `limits` (lab.20
/// lane A). The broker ceiling defaults to 2 and the effective
/// per-session cap is `min(ceiling, token)`, so without this flag
/// a token raised to `--max-tunnels 5` still could not open an
/// HTTP+TCP+UDP session (3 tunnels). Fail-closed throughout,
/// mirroring the UDP flags: a repeated flag, a mistyped
/// `--max-tunnel*` flag (including `--max-tunnels`, the token
/// flag `serve` does not take — copying it here must never
/// silently keep the default), or a non-numeric/negative/
/// overflowing value all refuse startup. The range itself
/// (`1..=MAX_TUNNELS`, 0 never unlimited) is enforced by
/// [`Limits::validate`], which `start_broker` also runs, so a
/// library caller cannot exceed the hard cap either.
fn apply_max_tunnels_flag(args: &Args, limits: &mut Limits) -> Result<(), String> {
    for (name, _) in &args.flags {
        if name.starts_with("max-tunnel") && name != "max-tunnels-per-session" {
            return Err(format!(
                "unknown flag --{name} for serve (expected --max-tunnels-per-session; \
                 --max-tunnels sets a token cap on token create / quota set)"
            ));
        }
    }
    let values = args.get_all("max-tunnels-per-session");
    match values.len() {
        0 => Ok(()),
        1 => {
            let raw = &values[0];
            let n: u64 = raw
                .parse()
                .map_err(|e| format!("invalid --max-tunnels-per-session {raw:?}: {e}"))?;
            limits.max_tunnels = u32::try_from(n)
                .map_err(|_| "--max-tunnels-per-session is too large".to_string())?;
            limits.validate().map_err(|e| {
                format!("--max-tunnels-per-session must be within 1..={MAX_TUNNELS}: {e}")
            })
        }
        _ => Err("--max-tunnels-per-session given more than once".to_string()),
    }
}

/// Apply the operator stream-ceiling flag to `limits` (lab.21),
/// mirroring [`apply_max_tunnels_flag`]: the broker ceiling
/// defaults to the protocol hard cap [`MAX_STREAMS`] and the
/// effective per-session cap is `min(ceiling, token)`, so this
/// flag only lowers what a token raised with `--max-streams`
/// could open — the operator previously had no broker-wide way
/// to do that. Fail-closed: repeated, mistyped `--max-stream*`
/// (including `--max-streams`, the token flag `serve` does not
/// take), non-numeric/negative/overflowing values refuse
/// startup; the range (`1..=MAX_STREAMS`, 0 never unlimited) is
/// enforced by [`Limits::validate`], which `start_broker` also
/// runs.
fn apply_max_streams_flag(args: &Args, limits: &mut Limits) -> Result<(), String> {
    for (name, _) in &args.flags {
        if name.starts_with("max-stream") && name != "max-streams-per-session" {
            return Err(format!(
                "unknown flag --{name} for serve (expected --max-streams-per-session; \
                 --max-streams sets a token cap on token create / quota set)"
            ));
        }
    }
    let values = args.get_all("max-streams-per-session");
    match values.len() {
        0 => Ok(()),
        1 => {
            let raw = &values[0];
            let n: u64 = raw
                .parse()
                .map_err(|e| format!("invalid --max-streams-per-session {raw:?}: {e}"))?;
            limits.max_streams = u32::try_from(n)
                .map_err(|_| "--max-streams-per-session is too large".to_string())?;
            limits.validate().map_err(|e| {
                format!("--max-streams-per-session must be within 1..={MAX_STREAMS}: {e}")
            })
        }
        _ => Err("--max-streams-per-session given more than once".to_string()),
    }
}

/// Parse the operator admin/portal connection-ceiling flag
/// (lab.22 lane B), mirroring the lab.20/21 ceiling flags:
/// non-numeric/negative/overflowing values and anything outside
/// `1..=MAX_ADMIN_CONNECTIONS` refuse startup (0 is never
/// unlimited); a repeated flag is refused by the serve allowlist
/// before this runs, and `DashboardConfig::validate` re-checks
/// the range in `start_broker` for library callers. Parsed
/// before the token store is opened so a bad value is refused
/// with its own error, never masked by a store problem. `None`
/// (no flag) keeps the dashboard default.
/// Parse the operator WS handshake-pool flag (lab.23 lane B),
/// mirroring [`parse_admin_max_connections_flag`]: non-numeric/
/// negative/overflowing values and anything outside
/// `1..=MAX_CONCURRENT_HANDSHAKES` refuse startup (0 is never
/// unlimited); a repeated flag is refused by the serve allowlist
/// before this runs, and `validate_config` re-checks the range in
/// `start_broker` for library callers. Parsed before the token
/// store is opened so a bad value is refused with its own error,
/// never masked by a store problem. `None` (no flag) keeps the
/// broker default.
fn parse_ws_max_handshakes_flag(args: &Args) -> Result<Option<usize>, String> {
    match args.get("ws-max-handshakes") {
        None => Ok(None),
        Some(v) => {
            let n: u64 = v
                .parse()
                .map_err(|e| format!("invalid --ws-max-handshakes {v:?}: {e}"))?;
            let n =
                usize::try_from(n).map_err(|_| "--ws-max-handshakes is too large".to_string())?;
            if n == 0 || n > MAX_CONCURRENT_HANDSHAKES {
                return Err(format!(
                    "--ws-max-handshakes must be within \
                     1..={MAX_CONCURRENT_HANDSHAKES} \
                     (fail-closed, 0 is not unlimited)"
                ));
            }
            Ok(Some(n))
        }
    }
}

/// Parse the operator blocking-store gate flag (lab.25),
/// mirroring [`parse_ws_max_handshakes_flag`]: non-numeric/
/// negative/overflowing values and anything outside
/// `1..=MAX_CONCURRENT_ADMISSIONS` refuse startup (0 is never
/// unlimited); a repeated flag is refused by the serve allowlist
/// before this runs, and `validate_config` re-checks the range
/// in `start_broker` for library callers. Parsed before the
/// token store is opened so a bad value is refused with its own
/// error, never masked by a store problem. `None` (no flag)
/// keeps the broker default.
fn parse_ws_max_admissions_flag(args: &Args) -> Result<Option<usize>, String> {
    match args.get("ws-max-admissions") {
        None => Ok(None),
        Some(v) => {
            let n: u64 = v
                .parse()
                .map_err(|e| format!("invalid --ws-max-admissions {v:?}: {e}"))?;
            let n =
                usize::try_from(n).map_err(|_| "--ws-max-admissions is too large".to_string())?;
            if n == 0 || n > MAX_CONCURRENT_ADMISSIONS {
                return Err(format!(
                    "--ws-max-admissions must be within \
                     1..={MAX_CONCURRENT_ADMISSIONS} \
                     (fail-closed, 0 is not unlimited)"
                ));
            }
            Ok(Some(n))
        }
    }
}

/// Parse one bounded public-relay flag (lab.27 lane B),
/// mirroring [`parse_ws_max_handshakes_flag`]: non-numeric/
/// negative/overflowing values and anything outside `1..=max`
/// refuse startup (0 is never unlimited/disabled); a repeated
/// flag is refused by the serve allowlist before this runs, and
/// `validate_config` re-checks the range in `start_broker` for
/// library callers. Parsed before the token store is opened.
/// `None` (no flag) keeps the broker default.
fn parse_public_bound_flag(args: &Args, name: &str, max: usize) -> Result<Option<usize>, String> {
    match args.get(name) {
        None => Ok(None),
        Some(v) => {
            let n: u64 = v
                .parse()
                .map_err(|e| format!("invalid --{name} {v:?}: {e}"))?;
            let n = usize::try_from(n).map_err(|_| format!("--{name} is too large"))?;
            if n == 0 || n > max {
                return Err(format!(
                    "--{name} must be within 1..={max} \
                     (fail-closed, 0 is not unlimited)"
                ));
            }
            Ok(Some(n))
        }
    }
}

fn parse_admin_max_connections_flag(args: &Args) -> Result<Option<usize>, String> {
    match args.get("admin-max-connections") {
        None => Ok(None),
        Some(v) => {
            let n: u64 = v
                .parse()
                .map_err(|e| format!("invalid --admin-max-connections {v:?}: {e}"))?;
            let n = usize::try_from(n)
                .map_err(|_| "--admin-max-connections is too large".to_string())?;
            if n == 0 || n > MAX_ADMIN_CONNECTIONS {
                return Err(format!(
                    "--admin-max-connections must be within 1..={MAX_ADMIN_CONNECTIONS} \
                     (fail-closed, 0 is not unlimited)"
                ));
            }
            Ok(Some(n))
        }
    }
}

/// Serve store-poll cadence (lab.28 lane A): CLI token/quota/domain
/// changes take effect within one interval.
const SERVE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

/// Deadline for one serve-poll reload (lab.28 lane A). The reload
/// itself (store list / JSON load + fingerprint + `replace_tokens`
/// plus custom-domain refresh) is synchronous file/SQLite work; it
/// used to run inline on the async serve task every 500 ms, so a
/// hanging store (stalled filesystem, snapshot-mutex queue) pinned
/// a runtime worker and starved health/ctrl-c/SIGHUP sharing it —
/// measured red: a 1.9 s FIFO token-store load advanced a 50 ms
/// health ticker 0 ticks on a 1-worker runtime. The reload now
/// runs on a blocking thread under a single-flight gate with this
/// deadline: on timeout/panic the previous token/domain set keeps
/// serving (fail-closed, same as a failed reload), and later ticks
/// skip — never queue a second reload — until the blocking work
/// truly finishes and releases the gate permit it owns. A reload
/// that completes after the deadline may still apply its set;
/// the next tick then re-reads and re-applies idempotently.
const SERVE_POLL_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Debug, PartialEq, Eq)]
enum ServePollOutcome<T> {
    Completed(T),
    /// A previous reload is still running; this tick was skipped
    /// without queueing another blocking reload.
    SkippedBusy,
    /// Deadline hit; the blocking reload keeps the gate permit
    /// until it finishes, so following ticks skip.
    TimedOut,
    /// Blocking task panicked or was cancelled.
    Failed,
}

/// Run one synchronous serve-poll reload bounded: single-flight
/// gate (permit moves into the blocking task, so a deadline or a
/// dropped future never releases it early), `spawn_blocking`, and a
/// deadline. It never blocks the async worker.
async fn run_serve_poll_bounded<T, F>(
    gate: &std::sync::Arc<tokio::sync::Semaphore>,
    deadline: std::time::Duration,
    work: F,
) -> ServePollOutcome<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = match gate.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => return ServePollOutcome::SkippedBusy,
    };
    let join = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    });
    match tokio::time::timeout(deadline, join).await {
        Ok(Ok(value)) => ServePollOutcome::Completed(value),
        Ok(Err(_)) => ServePollOutcome::Failed,
        Err(_) => ServePollOutcome::TimedOut,
    }
}

/// State the serve poll carries between ticks.
#[derive(Clone, Default)]
struct ServePollState {
    fingerprint: String,
    domain_count: usize,
}

fn token_fingerprint(records: &[TokenRecord]) -> String {
    serde_json::to_string(records).unwrap_or_default()
}

/// Baseline poll state at serve startup (blocking; call only via
/// [`run_serve_poll_bounded`]).
fn serve_poll_initial(backend: &Backend, broker: &BrokerHandle) -> ServePollState {
    ServePollState {
        domain_count: broker.refresh_custom_domains().unwrap_or(0),
        fingerprint: match backend {
            Backend::Db(store) => store
                .list_tokens(false)
                .map(|r| token_fingerprint(&r))
                .unwrap_or_default(),
            Backend::Json(path) => token_store_fingerprint(path),
        },
    }
}

/// One serve-poll reload (blocking; call only via
/// [`run_serve_poll_bounded`]). A failed reload keeps the previous
/// set and the previous state, so the next tick retries.
fn serve_poll_work(
    backend: &Backend,
    broker: &BrokerHandle,
    mut state: ServePollState,
) -> ServePollState {
    let loaded = match backend {
        Backend::Db(store) => store.list_tokens(false).map_err(|e| e.to_string()),
        Backend::Json(path) => load_token_store(path).map_err(|e| e.to_string()),
    };
    match loaded {
        Ok(records) => {
            let current = match backend {
                Backend::Db(_) => token_fingerprint(&records),
                Backend::Json(path) => token_store_fingerprint(path),
            };
            if current != state.fingerprint {
                state.fingerprint = current;
                eprintln!(
                    "tunnello-broker: token store reloaded ({} token(s))",
                    records.len()
                );
                broker.replace_tokens(records);
            }
        }
        Err(e) => {
            eprintln!("tunnello-broker: token store reload failed, keeping previous set: {e}")
        }
    }
    // Custom-domain routing follows the store on the same poll:
    // CLI add/verify/remove takes effect here, dashboard actions
    // refresh immediately.
    match broker.refresh_custom_domains() {
        Ok(count) if count != state.domain_count => {
            state.domain_count = count;
            eprintln!("tunnello-broker: custom domains reloaded ({count} verified)");
        }
        Ok(_) => {}
        Err(e) => {
            eprintln!("tunnello-broker: custom domain reload failed, keeping previous set: {e}")
        }
    }
    state
}

async fn serve(args: &Args) -> Result<(), String> {
    // SIGHUP = reload TLS certificates now (lab.14): the export hook
    // signals after both renames instead of waiting for the 30 s file
    // poll. The ack is one log line per signal (per-slot outcome +
    // serving generation) plus the cert generation/reload metrics;
    // a rejected candidate keeps the previous certificate serving.
    // Registered first so a signal during startup queues for the
    // serve loop instead of hitting the default terminate
    // disposition.
    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|e| format!("cannot register SIGHUP handler: {e}"))?;
    // Termination handlers registered first for the same
    // reason (lab.29 lane F): a SIGTERM/SIGINT during startup
    // queues for the drain instead of hitting the default
    // terminate disposition.
    #[cfg(unix)]
    let sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("cannot register SIGTERM handler: {e}"))?;
    #[cfg(unix)]
    let sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|e| format!("cannot register SIGINT handler: {e}"))?;
    // Validate the admin connection ceiling (and that it has a
    // dashboard to apply to) before opening the token store.
    let admin_max_connections = parse_admin_max_connections_flag(args)?;
    // Same early validation for the WS handshake pool (lab.23).
    let ws_max_handshakes = parse_ws_max_handshakes_flag(args)?;
    // Same early validation for the blocking-store gate (lab.25).
    let ws_max_admissions = parse_ws_max_admissions_flag(args)?;
    // Same early validation for the public relay bounds (lab.27).
    let public_max_connections =
        parse_public_bound_flag(args, "public-max-connections", MAX_PUBLIC_CONNECTIONS)?;
    let public_max_per_ip =
        parse_public_bound_flag(args, "public-max-per-ip", MAX_PUBLIC_MAX_CONCURRENT_PER_IP)?;
    let public_idle_timeout_secs = parse_public_bound_flag(
        args,
        "public-idle-timeout-secs",
        MAX_PUBLIC_IDLE_TIMEOUT.as_secs() as usize,
    )?;
    if admin_max_connections.is_some()
        && !(args.get("admin-bind").is_some() && args.get("admin-password-file").is_some())
    {
        return Err("--admin-max-connections needs the dashboard \
             (--admin-bind + --admin-password-file)"
            .to_string());
    }
    let backend = args.backend()?;
    let (tokens, store, freeze_base) = match &backend {
        Backend::Db(store) => (
            store.list_tokens(false).map_err(|e| e.to_string())?,
            Some(store.clone()),
            store.path().map(|p| p.to_path_buf()),
        ),
        Backend::Json(path) => (
            load_token_store(path).map_err(|e| e.to_string())?,
            None,
            Some(path.clone()),
        ),
    };
    if tokens.is_empty() {
        return Err(
            "token store is empty; create a token first (broker refuses anonymous tunnels)"
                .to_string(),
        );
    }
    let mut config = BrokerConfig {
        tokens,
        store,
        // JSON backend: reload-on-auth-miss reads this file, so a
        // token just created by the CLI authenticates immediately
        // instead of 401 until the 0.5s poll (lab.20 lane C).
        token_store_file: match &backend {
            Backend::Json(path) => Some(path.clone()),
            Backend::Db(_) => None,
        },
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
    if let Some(v) = args.get("udp-bind-ip") {
        config.udp_bind_ip = v
            .parse::<IpAddr>()
            .map_err(|e| format!("invalid --udp-bind-ip {v:?}: {e}"))?;
    }
    apply_udp_limit_flags(args, &mut config.udp_limits)?;
    apply_max_tunnels_flag(args, &mut config.limits)?;
    apply_max_streams_flag(args, &mut config.limits)?;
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
    // Expected SAN names for the ws slot (lab.17 lane B): repeatable,
    // and refused without the TLS pair instead of silently inert.
    config.ws_tls_expected_names = args.get_all("tls-expected-name");
    if !config.ws_tls_expected_names.is_empty() && config.tls.is_none() {
        return Err("--tls-expected-name needs --tls-cert + --tls-key".to_string());
    }
    config.allow_plain_dev = args.has("allow-plain-dev");
    // Public HTTPS SNI listener (lab.12): bind + default pair are
    // all-or-nothing, custom-domain pairs repeat. Partial flags are
    // refused instead of silently serving plain HTTP only.
    match (
        args.get("https-bind"),
        args.get("https-tls-cert"),
        args.get("https-tls-key"),
    ) {
        (Some(bind), Some(cert), Some(key)) => {
            config.https_bind = Some(
                bind.parse::<SocketAddr>()
                    .map_err(|e| format!("invalid --https-bind {bind:?}: {e}"))?,
            );
            let mut custom_certs = Vec::new();
            for raw in args.get_all("custom-domain-tls") {
                let (domain, pair) = raw.split_once('=').ok_or_else(|| {
                    format!("invalid --custom-domain-tls {raw:?} (expected <domain>=<cert.pem>:<key.pem>)")
                })?;
                let (cert, key) = pair.rsplit_once(':').ok_or_else(|| {
                    format!("invalid --custom-domain-tls {raw:?} (expected <domain>=<cert.pem>:<key.pem>)")
                })?;
                if domain.is_empty() || cert.is_empty() || key.is_empty() {
                    return Err(format!(
                        "invalid --custom-domain-tls {raw:?} (expected <domain>=<cert.pem>:<key.pem>)"
                    ));
                }
                custom_certs.push(CustomDomainTlsConfig {
                    domain: domain.to_string(),
                    tls: TlsConfig {
                        cert_pem: PathBuf::from(cert),
                        key_pem: PathBuf::from(key),
                    },
                });
            }
            config.https_tls = Some(PublicTlsConfig {
                default_cert: TlsConfig {
                    cert_pem: PathBuf::from(cert),
                    key_pem: PathBuf::from(key),
                },
                custom_certs,
            });
        }
        (None, None, None) => {
            if !args.get_all("custom-domain-tls").is_empty() {
                return Err(
                    "--custom-domain-tls needs --https-bind + --https-tls-cert/--https-tls-key"
                        .to_string(),
                );
            }
        }
        _ => {
            return Err(
                "--https-bind, --https-tls-cert and --https-tls-key must be given together"
                    .to_string(),
            )
        }
    }
    if let Some(v) = args.get("broker-id") {
        config.broker_id = Some(v.to_string());
    }
    {
        let mut ha = HaConfig::default();
        let secs = |name: &str| -> Result<Option<std::time::Duration>, String> {
            match args.get(name) {
                Some(v) => v
                    .parse::<u64>()
                    .map(|n| Some(std::time::Duration::from_secs(n)))
                    .map_err(|_| format!("invalid --{name} {v:?} (expected seconds)")),
                None => Ok(None),
            }
        };
        if let Some(d) = secs("ha-heartbeat-secs")? {
            ha.heartbeat = d;
        }
        if let Some(d) = secs("ha-stale-secs")? {
            ha.stale_after = d;
        }
        if let Some(d) = secs("ha-lease-ttl-secs")? {
            ha.lease_ttl = d;
        }
        ha.validate().map_err(|e| e.to_string())?;
        config.ha = ha;
    }
    config.extra_blocked_slugs = load_blocklist(args)?;
    if !config.extra_blocked_slugs.is_empty() {
        eprintln!(
            "tunnello-broker: {} operator blocked-slug entr(ies) loaded",
            config.extra_blocked_slugs.len()
        );
    }
    config.allowed_slugs = load_allowlist(args)?;
    if !config.allowed_slugs.is_empty() {
        eprintln!(
            "tunnello-broker: {} operator allowed-slug entr(ies) loaded",
            config.allowed_slugs.len()
        );
    }
    if let Some(n) = ws_max_handshakes {
        config.max_concurrent_handshakes = n;
    }
    if let Some(n) = ws_max_admissions {
        config.max_concurrent_admissions = n;
    }
    if let Some(n) = public_max_connections {
        config.max_public_connections = n;
    }
    if let Some(n) = public_max_per_ip {
        config.public_max_concurrent_per_ip = n;
    }
    if let Some(n) = public_idle_timeout_secs {
        config.public_idle_timeout = std::time::Duration::from_secs(n as u64);
    }
    if let Some(v) = args.get("max-sessions") {
        config.max_sessions = v
            .parse::<usize>()
            .map_err(|e| format!("invalid --max-sessions {v:?}: {e}"))?;
        if config.max_sessions == 0 || config.max_sessions > MAX_BROKER_SESSIONS {
            return Err(format!(
                "--max-sessions must be within 1..={MAX_BROKER_SESSIONS} \
                 (fail-closed, 0 is not unlimited)"
            ));
        }
    }
    if let Some(v) = args.get("audit-retention-days") {
        config.audit_retention_days = v
            .parse::<i64>()
            .map_err(|e| format!("invalid --audit-retention-days {v:?}: {e}"))?;
    }
    if args.has("no-domain-reverify") {
        config.domain_reverify_enabled = false;
        eprintln!(
            "tunnello-broker: WARNING automatic custom-domain re-verification \
             disabled (--no-domain-reverify); a transferred domain keeps \
             routing until an operator re-checks it"
        );
    }
    if let Some(v) = args.get("domain-reverify-tick-secs") {
        let secs: u64 = v
            .parse()
            .map_err(|e| format!("invalid --domain-reverify-tick-secs {v:?}: {e}"))?;
        config.domain_reverify_tick = std::time::Duration::from_secs(secs);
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
    // Persist slug freezes next to the token store (and in the DB when
    // --db is used) so they survive restarts.
    if let Some(base) = &freeze_base {
        config.slug_freeze_file = Some(slug_freeze_path_for_store(base));
    }

    match (args.get("admin-bind"), args.get("admin-password-file")) {
        (Some(bind), Some(password_file)) => {
            let bind = bind
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid --admin-bind {bind:?}: {e}"))?;
            let password_hash = read_secret_file(Path::new(password_file), "admin password")
                .map_err(|e| e.to_string())?
                .trim()
                .to_string();
            let mut dashboard = DashboardConfig::new(bind, password_hash);
            if let Some(n) = admin_max_connections {
                dashboard.max_connections = n;
            }
            dashboard.password_file = Some(PathBuf::from(password_file));
            dashboard.secure_cookie = args.has("admin-secure-cookie");
            dashboard.demo_label = args.has("admin-demo-label");
            dashboard.portal_enabled = args.has("portal");
            dashboard.portal_mfa_key_file = args.get("portal-mfa-key-file").map(PathBuf::from);
            dashboard.portal_webauthn = match (
                args.get("portal-webauthn-rp-id"),
                args.get("portal-webauthn-origin"),
            ) {
                (Some(rp_id), Some(origin)) => Some(PortalWebauthnConfig {
                    rp_id: rp_id.to_string(),
                    origin: origin.to_string(),
                }),
                (None, None) => None,
                _ => {
                    return Err("--portal-webauthn-rp-id and --portal-webauthn-origin \
                         must be given together"
                        .to_string())
                }
            };
            if dashboard.portal_webauthn.is_some() && !dashboard.portal_enabled {
                return Err("--portal-webauthn-* needs --portal".to_string());
            }
            dashboard.portal_mail_outbox = args.get("portal-mail-outbox").map(PathBuf::from);
            if dashboard.portal_mail_outbox.is_some() && !dashboard.portal_enabled {
                return Err("--portal-mail-outbox needs --portal".to_string());
            }
            if dashboard.portal_mfa_key_file.is_some() && !dashboard.portal_enabled {
                return Err("--portal-mfa-key-file needs --portal".to_string());
            }
            dashboard.totp = totp_config_from_args(args);
            if args.get("admin-totp-key-file").is_some() && dashboard.totp.is_none() {
                return Err("--admin-totp-key-file needs --admin-totp-file".to_string());
            }
            dashboard.oidc = oidc_config_from_args(args)?;
            match (args.get("admin-tls-cert"), args.get("admin-tls-key")) {
                (Some(cert), Some(key)) => {
                    dashboard.tls = Some(TlsConfig {
                        cert_pem: PathBuf::from(cert),
                        key_pem: PathBuf::from(key),
                    });
                }
                (None, None) => {}
                _ => {
                    return Err(
                        "--admin-tls-cert and --admin-tls-key must be given together".to_string(),
                    )
                }
            }
            dashboard.tls_expected_names = args.get_all("admin-tls-expected-name");
            if !dashboard.tls_expected_names.is_empty() && dashboard.tls.is_none() {
                return Err(
                    "--admin-tls-expected-name needs --admin-tls-cert + --admin-tls-key"
                        .to_string(),
                );
            }
            config.dashboard = Some(dashboard);
        }
        (None, None) => {
            // SSO/MFA flags without a dashboard would be silently
            // inert; refuse instead of pretending they protect
            // something.
            if args.get("portal-mfa-key-file").is_some() && !args.has("portal") {
                return Err("--portal-mfa-key-file needs --portal".to_string());
            }
            if (args.get("portal-webauthn-rp-id").is_some()
                || args.get("portal-webauthn-origin").is_some())
                && !args.has("portal")
            {
                return Err("--portal-webauthn-* needs --portal".to_string());
            }
            if args.has("portal") || args.get("portal-mail-outbox").is_some() {
                return Err("--portal needs the dashboard \
                     (--admin-bind + --admin-password-file) and --db"
                    .to_string());
            }
            if !args.get_all("admin-tls-expected-name").is_empty() {
                return Err("--admin-tls-expected-name needs the dashboard \
                     (--admin-bind + --admin-password-file + --admin-tls-cert/--admin-tls-key)"
                    .to_string());
            }
            if args.get("admin-totp-file").is_some() || args.get("admin-oidc-issuer").is_some() {
                return Err("--admin-totp-file/--admin-oidc-* need the dashboard \
                     (--admin-bind + --admin-password-file)"
                    .to_string());
            }
        }
        _ => {
            return Err("--admin-bind and --admin-password-file must be given together".to_string())
        }
    }

    let broker = std::sync::Arc::new(start_broker(config).await.map_err(|e| e.to_string())?);
    eprintln!(
        "tunnello-broker: ws={} http={} https={} admin={} (Ctrl-C to stop)",
        broker.ws_addr(),
        broker.http_addr(),
        broker
            .https_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|| "off".to_string()),
        broker
            .admin_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|| "off".to_string())
    );
    // Poll the store so `token create/revoke/rotate` and `quota set`
    // against a running broker take effect promptly (revoke/rotate close
    // live sessions, SEC-04). A failed reload keeps the previous set.
    // Lab.28 lane A: the reload is synchronous store/file work, so it
    // runs bounded on a blocking thread (single-flight gate +
    // deadline, fail-closed) in its own task — a hanging store can
    // no longer pin an async worker or delay ctrl-c/SIGHUP/health.
    let poll_gate = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let poll_state = {
        let backend = backend.clone();
        let broker = broker.clone();
        match run_serve_poll_bounded(&poll_gate, SERVE_POLL_DEADLINE, move || {
            serve_poll_initial(&backend, &broker)
        })
        .await
        {
            ServePollOutcome::Completed(state) => state,
            // Baseline unknown: the first tick reloads and applies
            // the current set idempotently.
            _ => ServePollState::default(),
        }
    };
    let poll_task = {
        let backend = backend.clone();
        let broker = broker.clone();
        tokio::spawn(async move {
            let mut state = poll_state;
            loop {
                tokio::time::sleep(SERVE_POLL_INTERVAL).await;
                let backend = backend.clone();
                let broker = broker.clone();
                let tick_state = state.clone();
                match run_serve_poll_bounded(&poll_gate, SERVE_POLL_DEADLINE, move || {
                    serve_poll_work(&backend, &broker, tick_state)
                })
                .await
                {
                    ServePollOutcome::Completed(next) => state = next,
                    // Previous reload still running past its
                    // deadline: skip without queueing another.
                    ServePollOutcome::SkippedBusy => {}
                    ServePollOutcome::TimedOut => eprintln!(
                        "tunnello-broker: WARNING token store reload exceeded {}s deadline, \
                         keeping previous set; further polls skip until it finishes",
                        SERVE_POLL_DEADLINE.as_secs()
                    ),
                    ServePollOutcome::Failed => eprintln!(
                        "tunnello-broker: WARNING token store reload task failed, \
                         keeping previous set"
                    ),
                }
            }
        })
    };
    // Termination signals (lab.29 lane F): first SIGINT or
    // SIGTERM starts the bounded drain; a second one during
    // drain forces the current phase to cut immediately
    // (counted in the log line and the drain-cut metric),
    // while final cleanup still runs exactly once inside
    // `broker.shutdown()`.
    let term_notify = Arc::new(tokio::sync::Notify::new());
    {
        let term_notify = term_notify.clone();
        let broker = broker.clone();
        let term_count = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            #[cfg(unix)]
            let mut sigterm = sigterm;
            #[cfg(unix)]
            let mut sigint = sigint;
            loop {
                #[cfg(unix)]
                {
                    tokio::select! {
                        _ = sigint.recv() => {}
                        _ = sigterm.recv() => {}
                    }
                }
                #[cfg(not(unix))]
                {
                    if tokio::signal::ctrl_c().await.is_err() {
                        break;
                    }
                }
                let n = term_count.fetch_add(1, AtomicOrdering::SeqCst) + 1;
                if n == 1 {
                    eprintln!(
                        "tunnello-broker: termination signal count=1, draining (second signal forces cut)"
                    );
                    term_notify.notify_one();
                } else {
                    eprintln!(
                        "tunnello-broker: WARNING termination signal count={n}, forcing drain cut"
                    );
                    broker.force_shutdown();
                }
            }
        });
    }
    loop {
        tokio::select! {
            _ = term_notify.notified() => {
                break;
            }
            _ = async {
                #[cfg(unix)]
                {
                    sighup.recv().await;
                }
                #[cfg(not(unix))]
                {
                    std::future::pending::<()>().await;
                }
            } => {
                let broker_reload = broker.clone();
                let report = tokio::task::spawn_blocking(move || {
                    broker_reload.reload_certs_now()
                })
                .await;
                match report {
                    Ok(report) if report.slots.is_empty() => eprintln!(
                        "tunnello-broker: SIGHUP cert reload ack: no TLS certificates configured"
                    ),
                    Ok(report) => {
                        let slots: Vec<String> = report
                            .slots
                            .iter()
                            .map(|slot| {
                                format!(
                                    "{}={} generation={}",
                                    slot.label,
                                    slot.outcome.as_str(),
                                    slot.generation
                                )
                            })
                            .collect();
                        eprintln!(
                            "tunnello-broker: SIGHUP cert reload ack: {}",
                            slots.join(" ")
                        );
                    }
                    Err(e) => eprintln!(
                        "tunnello-broker: WARNING SIGHUP cert reload task failed, \
                         previous certificates still serving: {e}"
                    ),
                }
            }
        }
    }
    poll_task.abort();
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
                Err("token subcommand required: create|list|revoke|rotate".to_string())
            } else {
                match checked_args("token", Some(&raw[1]), &raw[2..]) {
                    Ok(args) => match raw[1].as_str() {
                        "create" => token_create(&args),
                        "list" => token_list(&args),
                        "revoke" => token_revoke(&args),
                        "rotate" => token_rotate(&args),
                        other => Err(format!("unknown token subcommand {other:?}")),
                    },
                    Err(e) => Err(e),
                }
            }
        }
        "quota" => {
            if raw.len() < 2 {
                Err("quota subcommand required: show|set".to_string())
            } else {
                match checked_args("quota", Some(&raw[1]), &raw[2..]) {
                    Ok(args) => match raw[1].as_str() {
                        "show" => quota_show(&args),
                        "set" => quota_set(&args),
                        other => Err(format!("unknown quota subcommand {other:?}")),
                    },
                    Err(e) => Err(e),
                }
            }
        }
        "audit" => {
            if raw.len() < 2 {
                Err("audit subcommand required: list|prune".to_string())
            } else {
                match checked_args("audit", Some(&raw[1]), &raw[2..]) {
                    Ok(args) => match raw[1].as_str() {
                        "list" => audit_list(&args),
                        "prune" => audit_prune(&args),
                        other => Err(format!("unknown audit subcommand {other:?}")),
                    },
                    Err(e) => Err(e),
                }
            }
        }
        "store" => {
            if raw.len() < 2 {
                Err("store subcommand required: import-legacy|info|backup|restore".to_string())
            } else {
                match checked_args("store", Some(&raw[1]), &raw[2..]) {
                    Ok(args) => store_cmd(&raw[1], &args),
                    Err(e) => Err(e),
                }
            }
        }
        "ha" => {
            if raw.len() < 2 {
                Err("ha subcommand required: status".to_string())
            } else {
                match checked_args("ha", Some(&raw[1]), &raw[2..]) {
                    Ok(args) => ha_cmd(&raw[1], &args),
                    Err(e) => Err(e),
                }
            }
        }
        "domain" => {
            if raw.len() < 2 {
                Err(
                    "domain subcommand required: add|list|verify|remove|reverify-due|acme-begin|acme-complete"
                        .to_string(),
                )
            } else {
                match checked_args("domain", Some(&raw[1]), &raw[2..]) {
                    Ok(args) => domain_cmd(&raw[1], &args),
                    Err(e) => Err(e),
                }
            }
        }
        "account" => {
            if raw.len() < 2 {
                Err(
                    "account subcommand required: create|list|suspend|reactivate|assign"
                        .to_string(),
                )
            } else {
                match checked_args("account", Some(&raw[1]), &raw[2..]) {
                    Ok(args) => account_cmd(&raw[1], &args),
                    Err(e) => Err(e),
                }
            }
        }
        "abuse" => {
            if raw.len() < 2 {
                Err("abuse subcommand required: report|list|takedown|dismiss".to_string())
            } else {
                match checked_args("abuse", Some(&raw[1]), &raw[2..]) {
                    Ok(args) => abuse_cmd(&raw[1], &args),
                    Err(e) => Err(e),
                }
            }
        }
        "admin" => {
            if raw.len() < 2 {
                Err("admin subcommand required: set-password|totp-enroll|portal-mfa-keygen|user-add|user-list|user-role|user-disable|user-enable|user-password".to_string())
            } else {
                match checked_args("admin", Some(&raw[1]), &raw[2..]) {
                    Ok(args) => match raw[1].as_str() {
                        "set-password" => admin_set_password(&args),
                        "totp-enroll" => admin_totp_enroll(&args),
                        "portal-mfa-keygen" => admin_portal_mfa_keygen(&args),
                        sub @ ("user-add" | "user-list" | "user-role" | "user-disable"
                        | "user-enable" | "user-password") => admin_user_cmd(sub, &args),
                        other => Err(format!("unknown admin subcommand {other:?}")),
                    },
                    Err(e) => Err(e),
                }
            }
        }
        "serve" => match checked_args("serve", None, &raw[1..]) {
            Ok(args) => {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build();
                match runtime {
                    Ok(rt) => {
                        let result = rt.block_on(serve(&args));
                        // Bounded exit (lab.29 lane F): a blocking
                        // task stuck on a hung store is detached
                        // after 500 ms instead of holding process
                        // exit past the shutdown drain budget.
                        rt.shutdown_timeout(std::time::Duration::from_millis(500));
                        result
                    }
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

#[cfg(test)]
mod udp_limit_flag_tests {
    use super::*;

    fn args(raw: &[&str]) -> Args {
        parse_args(&raw.iter().map(|s| s.to_string()).collect::<Vec<_>>()).expect("parse args")
    }

    #[test]
    fn udp_flags_default_and_apply() {
        let mut limits = UdpLimits::default();
        apply_udp_limit_flags(&args(&[]), &mut limits).unwrap();
        assert_eq!(limits, UdpLimits::default());
        apply_udp_limit_flags(
            &args(&[
                "--udp-rate-source-packets",
                "2000",
                "--udp-rate-session-packets",
                "8000",
                "--udp-reply-factor",
                "8",
                "--udp-reply-allowance-bytes",
                "0",
            ]),
            &mut limits,
        )
        .unwrap();
        assert_eq!(limits.rate_source_packets, 2000);
        assert_eq!(limits.rate_session_packets, 8000);
        assert_eq!(limits.reply_factor, 8);
        assert_eq!(limits.reply_allowance_bytes, 0);
        // Untouched fields keep the lab.18 defaults.
        assert_eq!(limits.rate_source_bytes, 4 * 1024 * 1024);
        assert_eq!(limits.rate_session_bytes, 32 * 1024 * 1024);
    }

    #[test]
    fn udp_flags_fail_closed() {
        let cases: &[&[&str]] = &[
            &["--udp-rate-source-packet", "2000"], // typo: unknown
            &["--udp-reply-factor", "8", "--udp-reply-factor", "4"],
            &["--udp-reply-factor", "0"],
            &["--udp-reply-factor", "17"],
            &["--udp-reply-factor", "-1"],
            &["--udp-reply-factor", "eight"],
            &["--udp-rate-source-packets", "4294967296"],
            &["--udp-rate-source-packets", "5000"], // session default 4000 < source
            &["--udp-rate-source-bytes", "99999999999999999999"],
        ];
        assert_eq!(cases.len(), 9);
        for (i, raw) in cases.iter().enumerate() {
            let mut limits = UdpLimits::default();
            assert!(
                apply_udp_limit_flags(&args(raw), &mut limits).is_err(),
                "case {i} must refuse: {raw:?}"
            );
        }
    }
}

#[cfg(test)]
mod max_tunnels_flag_tests {
    use super::*;

    fn args(raw: &[&str]) -> Args {
        parse_args(&raw.iter().map(|s| s.to_string()).collect::<Vec<_>>()).expect("parse args")
    }

    #[test]
    fn max_tunnels_flag_default_and_apply() {
        // No flag: the safe default ceiling (2) is untouched, so
        // an operator who sets nothing sees no behaviour change.
        let mut limits = Limits::default();
        apply_max_tunnels_flag(&args(&[]), &mut limits).unwrap();
        assert_eq!(limits.max_tunnels, 2);
        // The demo fix: raise the ceiling so one session may
        // open HTTP+TCP+UDP under a token cap of 5.
        apply_max_tunnels_flag(&args(&["--max-tunnels-per-session", "5"]), &mut limits).unwrap();
        assert_eq!(limits.max_tunnels, 5);
        // Boundaries of the accepted range.
        for ok in ["1", "3", "16"] {
            let mut limits = Limits::default();
            apply_max_tunnels_flag(&args(&["--max-tunnels-per-session", ok]), &mut limits).unwrap();
            assert_eq!(limits.max_tunnels, ok.parse::<u32>().unwrap());
        }
        // Unrelated serve flags do not trip the typo guard.
        let mut limits = Limits::default();
        apply_max_tunnels_flag(
            &args(&["--max-sessions", "64", "--max-tunnels-per-session", "3"]),
            &mut limits,
        )
        .unwrap();
        assert_eq!(limits.max_tunnels, 3);
    }

    #[test]
    fn max_tunnels_flag_fail_closed() {
        let cases: &[&[&str]] = &[
            &["--max-tunnels-per-session", "0"],  // never unlimited
            &["--max-tunnels-per-session", "17"], // past hard cap
            &["--max-tunnels-per-session", "-1"],
            &["--max-tunnels-per-session", "five"],
            &["--max-tunnels-per-session", "4294967296"], // > u32
            &["--max-tunnels-per-session", "99999999999999999999"], // > u64
            &[
                "--max-tunnels-per-session",
                "5",
                "--max-tunnels-per-session",
                "3",
            ], // repeated
            &["--max-tunnels", "5"],                      // token flag: serve must not ignore it
            &["--max-tunnels-per-sesion", "5"],           // typo: unknown
            &["--max-tunnel", "5"],                       // typo: unknown
        ];
        assert_eq!(cases.len(), 10);
        for (i, raw) in cases.iter().enumerate() {
            let mut limits = Limits::default();
            assert!(
                apply_max_tunnels_flag(&args(raw), &mut limits).is_err(),
                "case {i} must refuse: {raw:?}"
            );
        }
    }
}

#[cfg(test)]
mod max_streams_flag_tests {
    use super::*;

    fn args(raw: &[&str]) -> Args {
        parse_args(&raw.iter().map(|s| s.to_string()).collect::<Vec<_>>()).expect("parse args")
    }

    #[test]
    fn max_streams_flag_default_and_apply() {
        // No flag: ceiling stays at the protocol hard cap, so
        // the effective cap remains the token value (default
        // 128) exactly as before lab.21.
        let mut limits = Limits::default();
        apply_max_streams_flag(&args(&[]), &mut limits).unwrap();
        assert_eq!(limits.max_streams, MAX_STREAMS);
        // Lowering the broker ceiling caps every session even
        // under a token raised far above it.
        apply_max_streams_flag(&args(&["--max-streams-per-session", "64"]), &mut limits).unwrap();
        assert_eq!(limits.max_streams, 64);
        for ok in ["1", "128", "2048"] {
            let mut limits = Limits::default();
            apply_max_streams_flag(&args(&["--max-streams-per-session", ok]), &mut limits).unwrap();
            assert_eq!(limits.max_streams, ok.parse::<u32>().unwrap());
        }
        // Unrelated serve flags do not trip the typo guard.
        let mut limits = Limits::default();
        apply_max_streams_flag(
            &args(&["--max-sessions", "64", "--max-streams-per-session", "32"]),
            &mut limits,
        )
        .unwrap();
        assert_eq!(limits.max_streams, 32);
    }

    #[test]
    fn max_streams_flag_fail_closed() {
        let cases: &[&[&str]] = &[
            &["--max-streams-per-session", "0"],    // never unlimited
            &["--max-streams-per-session", "2049"], // past hard cap
            &["--max-streams-per-session", "-1"],
            &["--max-streams-per-session", "many"],
            &["--max-streams-per-session", "4294967296"], // > u32
            &["--max-streams-per-session", "99999999999999999999"], // > u64
            &[
                "--max-streams-per-session",
                "64",
                "--max-streams-per-session",
                "32",
            ], // repeated
            &["--max-streams", "64"],                     // token flag: serve must not ignore it
            &["--max-streams-per-sesion", "64"],          // typo: unknown
            &["--max-stream", "64"],                      // typo: unknown
        ];
        assert_eq!(cases.len(), 10);
        for (i, raw) in cases.iter().enumerate() {
            let mut limits = Limits::default();
            assert!(
                apply_max_streams_flag(&args(raw), &mut limits).is_err(),
                "case {i} must refuse: {raw:?}"
            );
        }
    }
}

#[cfg(test)]
mod cli_allowlist_tests {
    use super::*;

    fn checked(command: &str, sub: Option<&str>, raw: &[&str]) -> Result<Args, String> {
        checked_args(
            command,
            sub,
            &raw.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
    }

    /// Every command in the CLI: an unknown flag and a duplicated
    /// flag both refuse. Positional placeholders keep the count
    /// valid so only the flag under test can refuse.
    #[test]
    fn every_command_refuses_unknown_and_duplicate_flags() {
        let commands: &[(&str, Option<&str>, &[&str])] = &[
            ("token", Some("create"), &[]),
            ("token", Some("list"), &[]),
            ("token", Some("revoke"), &["id1"]),
            ("token", Some("rotate"), &["id1"]),
            ("quota", Some("show"), &[]),
            ("quota", Some("set"), &["id1"]),
            ("audit", Some("list"), &[]),
            ("audit", Some("prune"), &[]),
            ("store", Some("import-legacy"), &[]),
            ("store", Some("info"), &[]),
            ("store", Some("backup"), &[]),
            ("store", Some("restore"), &[]),
            ("ha", Some("status"), &[]),
            ("domain", Some("add"), &["example.com"]),
            ("domain", Some("list"), &[]),
            ("domain", Some("verify"), &["example.com"]),
            ("domain", Some("remove"), &["example.com"]),
            ("domain", Some("reverify-due"), &[]),
            ("domain", Some("acme-begin"), &["example.com"]),
            ("domain", Some("acme-complete"), &["example.com"]),
            ("account", Some("create"), &["label"]),
            ("account", Some("list"), &[]),
            ("account", Some("suspend"), &["id1"]),
            ("account", Some("reactivate"), &["id1"]),
            ("account", Some("assign"), &[]),
            ("abuse", Some("report"), &[]),
            ("abuse", Some("list"), &[]),
            ("abuse", Some("takedown"), &[]),
            ("abuse", Some("dismiss"), &["id1"]),
            ("admin", Some("set-password"), &[]),
            ("admin", Some("totp-enroll"), &[]),
            ("admin", Some("portal-mfa-keygen"), &[]),
            ("admin", Some("user-add"), &["user1"]),
            ("admin", Some("user-list"), &[]),
            ("admin", Some("user-role"), &["user1"]),
            ("admin", Some("user-disable"), &["user1"]),
            ("admin", Some("user-enable"), &["user1"]),
            ("admin", Some("user-password"), &["user1"]),
            ("serve", None, &[]),
        ];
        assert_eq!(commands.len(), 39);
        for (command, sub, positional) in commands {
            let mut unknown: Vec<&str> = positional.to_vec();
            unknown.extend(["--bogus-flag", "1"]);
            assert!(
                checked(command, *sub, &unknown).is_err(),
                "{command} {sub:?} must refuse an unknown flag"
            );
            // --db is a value flag on most commands; where it is not
            // allowed at all the unknown-flag refusal also satisfies
            // fail-closed, so assert refusal either way.
            let mut dup: Vec<&str> = positional.to_vec();
            dup.extend(["--db", "a.db", "--db", "b.db"]);
            assert!(
                checked(command, *sub, &dup).is_err(),
                "{command} {sub:?} must refuse a duplicated flag"
            );
            // The bare positional shape itself validates.
            assert!(
                checked(command, *sub, positional).is_ok(),
                "{command} {sub:?} bare shape must validate"
            );
        }
    }

    #[test]
    fn serve_allowlist_shape() {
        // Documented serve flags validate, repeatables repeat.
        checked(
            "serve",
            None,
            &[
                "--db",
                "a.db",
                "--ws-bind",
                "127.0.0.1:8443",
                "--portal",
                "--tls-expected-name",
                "a.example",
                "--tls-expected-name",
                "b.example",
                "--custom-domain-tls",
                "x.example=c.pem:k.pem",
                "--custom-domain-tls",
                "y.example=c.pem:k.pem",
                "--admin-oidc-allowed-subject",
                "sub1",
                "--admin-oidc-allowed-subject",
                "sub2",
                "--max-tunnels-per-session",
                "3",
            ],
        )
        .unwrap();
        for raw in [
            &[
                "--db",
                "a.db",
                "--ws-bind",
                "127.0.0.1:1",
                "--ws-bind",
                "127.0.0.1:2",
            ][..],
            &["--db", "a.db", "--allow-plain-dev", "--allow-plain-dev"][..],
            &["--db", "a.db", "extra-positional"][..],
            &["--db", "a.db", "--max-tunnels", "5"][..],
            &["--db", "a.db", "--json"][..],
            &["--db=a.db"][..],
            &["-x"][..],
        ] {
            assert!(checked("serve", None, raw).is_err(), "must refuse: {raw:?}");
        }
    }
}

#[cfg(test)]
mod admin_max_connections_flag_tests {
    use super::*;
    use tunnello_broker::DEFAULT_ADMIN_CONNECTIONS;

    fn args(raw: &[&str]) -> Args {
        parse_args(&raw.iter().map(|s| s.to_string()).collect::<Vec<_>>()).expect("parse args")
    }

    #[test]
    fn admin_max_connections_flag_default_and_apply() {
        // No flag: None, so the dashboard keeps its default.
        assert_eq!(parse_admin_max_connections_flag(&args(&[])).unwrap(), None);
        let dash = DashboardConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            hash_admin_password("correct horse battery staple").unwrap(),
        );
        assert_eq!(dash.max_connections, DEFAULT_ADMIN_CONNECTIONS);
        for ok in ["1", "64", "4096"] {
            assert_eq!(
                parse_admin_max_connections_flag(&args(&["--admin-max-connections", ok])).unwrap(),
                Some(ok.parse::<usize>().unwrap())
            );
        }
        assert_eq!(MAX_ADMIN_CONNECTIONS, 4096);
    }

    #[test]
    fn admin_max_connections_flag_refuses_out_of_range() {
        for raw in [
            &["--admin-max-connections", "0"][..],    // never unlimited
            &["--admin-max-connections", "4097"][..], // past hard cap
            &["--admin-max-connections", "-1"][..],
            &["--admin-max-connections", "many"][..],
            &["--admin-max-connections", "99999999999999999999"][..], // > u64
        ] {
            assert!(
                parse_admin_max_connections_flag(&args(raw)).is_err(),
                "must refuse: {raw:?}"
            );
        }
        // The serve allowlist takes the documented flag and refuses
        // a mistyped variant instead of ignoring it.
        let ok = parse_args(
            &["--db", "a.db", "--admin-max-connections", "64"]
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        validate_args("serve", None, &ok).unwrap();
        let typo = parse_args(
            &["--db", "a.db", "--admin-max-connection", "64"]
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(validate_args("serve", None, &typo).is_err());
    }
}

#[cfg(test)]
mod ws_max_handshakes_flag_tests {
    use super::*;
    use tunnello_broker::DEFAULT_MAX_CONCURRENT_HANDSHAKES;

    fn args(raw: &[&str]) -> Args {
        parse_args(&raw.iter().map(|s| s.to_string()).collect::<Vec<_>>()).expect("parse args")
    }

    #[test]
    fn ws_max_handshakes_flag_default_and_apply() {
        // No flag: None, so the broker keeps its default pool.
        assert_eq!(parse_ws_max_handshakes_flag(&args(&[])).unwrap(), None);
        assert_eq!(
            BrokerConfig::default().max_concurrent_handshakes,
            DEFAULT_MAX_CONCURRENT_HANDSHAKES
        );
        assert_eq!(DEFAULT_MAX_CONCURRENT_HANDSHAKES, 256);
        for ok in ["1", "64", "4096"] {
            assert_eq!(
                parse_ws_max_handshakes_flag(&args(&["--ws-max-handshakes", ok])).unwrap(),
                Some(ok.parse::<usize>().unwrap())
            );
        }
        assert_eq!(MAX_CONCURRENT_HANDSHAKES, 4096);
    }

    #[test]
    fn ws_max_handshakes_flag_refuses_out_of_range() {
        for raw in [
            &["--ws-max-handshakes", "0"][..],    // never unlimited
            &["--ws-max-handshakes", "4097"][..], // past hard cap
            &["--ws-max-handshakes", "-1"][..],
            &["--ws-max-handshakes", "many"][..],
            &["--ws-max-handshakes", "99999999999999999999"][..], // > u64
        ] {
            assert!(
                parse_ws_max_handshakes_flag(&args(raw)).is_err(),
                "must refuse: {raw:?}"
            );
        }
        // The serve allowlist takes the documented flag and refuses
        // a mistyped variant and a repeated flag instead of
        // ignoring either.
        let ok = parse_args(
            &["--db", "a.db", "--ws-max-handshakes", "64"]
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        validate_args("serve", None, &ok).unwrap();
        for raw in [
            &["--db", "a.db", "--ws-max-handshake", "64"][..],
            &[
                "--db",
                "a.db",
                "--ws-max-handshakes",
                "64",
                "--ws-max-handshakes",
                "32",
            ][..],
        ] {
            let bad = parse_args(&raw.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
            assert!(validate_args("serve", None, &bad).is_err(), "{raw:?}");
        }
    }
}

#[cfg(test)]
mod ws_max_admissions_flag_tests {
    use super::*;
    use tunnello_broker::DEFAULT_MAX_CONCURRENT_ADMISSIONS;

    fn args(raw: &[&str]) -> Args {
        parse_args(&raw.iter().map(|s| s.to_string()).collect::<Vec<_>>()).expect("parse args")
    }

    #[test]
    fn ws_max_admissions_flag_default_and_apply() {
        assert_eq!(parse_ws_max_admissions_flag(&args(&[])).unwrap(), None);
        assert_eq!(
            BrokerConfig::default().max_concurrent_admissions,
            DEFAULT_MAX_CONCURRENT_ADMISSIONS
        );
        assert_eq!(DEFAULT_MAX_CONCURRENT_ADMISSIONS, 32);
        for ok in ["1", "32", "128"] {
            assert_eq!(
                parse_ws_max_admissions_flag(&args(&["--ws-max-admissions", ok])).unwrap(),
                Some(ok.parse::<usize>().unwrap())
            );
        }
        assert_eq!(MAX_CONCURRENT_ADMISSIONS, 128);
    }

    #[test]
    fn ws_max_admissions_flag_refuses_out_of_range() {
        for raw in [
            &["--ws-max-admissions", "0"][..],   // never unlimited
            &["--ws-max-admissions", "129"][..], // past hard cap
            &["--ws-max-admissions", "-1"][..],
            &["--ws-max-admissions", "many"][..],
            &["--ws-max-admissions", "99999999999999999999"][..], // > u64
        ] {
            assert!(
                parse_ws_max_admissions_flag(&args(raw)).is_err(),
                "must refuse: {raw:?}"
            );
        }
        let ok = parse_args(
            &["--db", "a.db", "--ws-max-admissions", "16"]
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        validate_args("serve", None, &ok).unwrap();
        for raw in [
            &["--db", "a.db", "--ws-max-admission", "16"][..],
            &[
                "--db",
                "a.db",
                "--ws-max-admissions",
                "16",
                "--ws-max-admissions",
                "8",
            ][..],
        ] {
            let bad = parse_args(&raw.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
            assert!(validate_args("serve", None, &bad).is_err(), "{raw:?}");
        }
    }
}

#[cfg(test)]
mod public_bound_flag_tests {
    use super::*;
    use tunnello_broker::{
        DEFAULT_MAX_PUBLIC_CONNECTIONS, DEFAULT_PUBLIC_IDLE_TIMEOUT,
        DEFAULT_PUBLIC_MAX_CONCURRENT_PER_IP,
    };

    fn args(raw: &[&str]) -> Args {
        parse_args(&raw.iter().map(|s| s.to_string()).collect::<Vec<_>>()).expect("parse args")
    }

    #[test]
    fn public_bound_flags_default_and_apply() {
        let config = BrokerConfig::default();
        assert_eq!(
            config.max_public_connections,
            DEFAULT_MAX_PUBLIC_CONNECTIONS
        );
        assert_eq!(DEFAULT_MAX_PUBLIC_CONNECTIONS, 4096);
        assert_eq!(
            config.public_max_concurrent_per_ip,
            DEFAULT_PUBLIC_MAX_CONCURRENT_PER_IP
        );
        assert_eq!(DEFAULT_PUBLIC_MAX_CONCURRENT_PER_IP, 256);
        assert_eq!(config.public_idle_timeout, DEFAULT_PUBLIC_IDLE_TIMEOUT);
        assert_eq!(DEFAULT_PUBLIC_IDLE_TIMEOUT.as_secs(), 900);
        for (name, max, ok) in [
            ("public-max-connections", MAX_PUBLIC_CONNECTIONS, "16384"),
            (
                "public-max-per-ip",
                MAX_PUBLIC_MAX_CONCURRENT_PER_IP,
                "4096",
            ),
            (
                "public-idle-timeout-secs",
                MAX_PUBLIC_IDLE_TIMEOUT.as_secs() as usize,
                "86400",
            ),
        ] {
            assert_eq!(
                parse_public_bound_flag(&args(&[]), name, max).unwrap(),
                None
            );
            let flag = format!("--{name}");
            assert_eq!(
                parse_public_bound_flag(&args(&[&flag, "1"]), name, max).unwrap(),
                Some(1)
            );
            assert_eq!(
                parse_public_bound_flag(&args(&[&flag, ok]), name, max).unwrap(),
                Some(ok.parse::<usize>().unwrap())
            );
        }
    }

    #[test]
    fn public_bound_flags_refuse_out_of_range() {
        for (name, max, over) in [
            ("public-max-connections", MAX_PUBLIC_CONNECTIONS, "16385"),
            (
                "public-max-per-ip",
                MAX_PUBLIC_MAX_CONCURRENT_PER_IP,
                "4097",
            ),
            (
                "public-idle-timeout-secs",
                MAX_PUBLIC_IDLE_TIMEOUT.as_secs() as usize,
                "86401",
            ),
        ] {
            let flag = format!("--{name}");
            for bad in ["0", over, "-1", "many", "99999999999999999999"] {
                assert!(
                    parse_public_bound_flag(&args(&[&flag, bad]), name, max).is_err(),
                    "must refuse --{name} {bad}"
                );
            }
        }
        // The serve allowlist takes the documented flags and
        // refuses a mistyped variant and a repeated flag.
        let ok = args(&[
            "--db",
            "a.db",
            "--public-max-connections",
            "512",
            "--public-max-per-ip",
            "64",
            "--public-idle-timeout-secs",
            "300",
        ]);
        validate_args("serve", None, &ok).unwrap();
        for raw in [
            &["--db", "a.db", "--public-max-per-ips", "64"][..],
            &[
                "--db",
                "a.db",
                "--public-max-per-ip",
                "64",
                "--public-max-per-ip",
                "32",
            ][..],
        ] {
            let bad = args(raw);
            assert!(validate_args("serve", None, &bad).is_err(), "{raw:?}");
        }
    }
}

#[cfg(test)]
mod serve_poll_bounded_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    fn one_worker_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap()
    }

    /// Lab.28 lane A regression (red first: the same FIFO load run
    /// synchronously on the async task advanced the ticker 0 ticks
    /// in 1,878 ms): a hanging token-store load through the bounded
    /// poll must leave the single async worker free for health.
    #[test]
    fn hanging_store_load_does_not_starve_async_health() {
        let dir = std::env::temp_dir().join(format!("lab28-poll-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("tokens.json");
        let _ = std::fs::remove_file(&fifo);
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let writer_path = fifo.clone();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1500));
            std::fs::write(&writer_path, "[]").unwrap();
        });
        let rt = one_worker_runtime();
        let ticks = Arc::new(AtomicU64::new(0));
        let ticks2 = ticks.clone();
        let (outcome_ok, ticks_during) = rt.block_on(async move {
            let ticker = tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    ticks2.fetch_add(1, Ordering::SeqCst);
                }
            });
            tokio::time::sleep(Duration::from_millis(120)).await;
            let before = ticks.load(Ordering::SeqCst);
            let gate = Arc::new(tokio::sync::Semaphore::new(1));
            let outcome = run_serve_poll_bounded(&gate, Duration::from_secs(10), move || {
                load_token_store(&fifo).map(|records| records.len())
            })
            .await;
            let during = ticks.load(Ordering::SeqCst) - before;
            ticker.abort();
            (
                matches!(outcome, ServePollOutcome::Completed(Ok(0))),
                during,
            )
        });
        writer.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(outcome_ok, "bounded FIFO load should complete");
        assert!(
            ticks_during >= 10,
            "async health starved during bounded poll: {ticks_during} ticks"
        );
    }

    /// Deadline is fail-closed and the gate permit stays with the
    /// blocking work past the deadline: the next tick skips instead
    /// of queueing a second reload, and ticks resume only after
    /// the work truly finishes.
    #[test]
    fn deadline_fails_closed_and_gate_held_until_work_ends() {
        let rt = one_worker_runtime();
        rt.block_on(async {
            let gate = Arc::new(tokio::sync::Semaphore::new(1));
            let runs = Arc::new(AtomicU64::new(0));
            let runs2 = runs.clone();
            let start = std::time::Instant::now();
            let outcome = run_serve_poll_bounded(&gate, Duration::from_millis(200), move || {
                runs2.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(1200));
                7
            })
            .await;
            assert_eq!(outcome, ServePollOutcome::TimedOut);
            assert!(
                start.elapsed() < Duration::from_millis(800),
                "deadline must return promptly, took {:?}",
                start.elapsed()
            );
            // Still running past the deadline: skip, do not queue.
            let runs3 = runs.clone();
            let skipped = run_serve_poll_bounded(&gate, Duration::from_millis(200), move || {
                runs3.fetch_add(1, Ordering::SeqCst);
                8
            })
            .await;
            assert_eq!(skipped, ServePollOutcome::SkippedBusy);
            assert_eq!(runs.load(Ordering::SeqCst), 1, "no second reload queued");
            // After the blocking work finishes the gate frees.
            tokio::time::sleep(Duration::from_millis(1300)).await;
            let after = run_serve_poll_bounded(&gate, Duration::from_secs(5), || 9).await;
            assert_eq!(after, ServePollOutcome::Completed(9));
        });
    }

    /// A panicking reload fails closed and releases the gate.
    #[test]
    fn panicking_reload_fails_closed_and_releases_gate() {
        let rt = one_worker_runtime();
        rt.block_on(async {
            let gate = Arc::new(tokio::sync::Semaphore::new(1));
            let outcome = run_serve_poll_bounded(&gate, Duration::from_secs(5), || -> i32 {
                panic!("simulated reload panic")
            })
            .await;
            assert_eq!(outcome, ServePollOutcome::Failed);
            let after = run_serve_poll_bounded(&gate, Duration::from_secs(5), || 3).await;
            assert_eq!(after, ServePollOutcome::Completed(3));
        });
    }
}
