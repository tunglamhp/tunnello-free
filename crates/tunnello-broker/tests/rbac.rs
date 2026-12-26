//! Wave 6 Track B integration tests: dashboard RBAC
//! (viewer/operator/admin/owner), server-side enforcement on every
//! route, privilege-escalation and IDOR probes, per-user audit,
//! schema v4→v5 migration with backup/rollback, CLI user admin.
//! Real broker + real dashboard listener on loopback, DEMO data only.

use std::collections::HashMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use tunnello_broker::{
    hash_admin_password, required_role, start_broker, BrokerConfig, BrokerHandle, DashboardConfig,
    NewToken, Role, TokenStore, ROUTE_POLICY,
};

const OWNER_PASSWORD: &str = "DEMO-owner-password-1";
const USER_PASSWORD: &str = "DEMO-user-password-1";

struct Fixture {
    broker: BrokerHandle,
    admin: SocketAddr,
    store: TokenStore,
}

fn add_user(store: &TokenStore, username: &str, role: Role) {
    store
        .create_dashboard_user(
            username,
            &hash_admin_password(USER_PASSWORD).unwrap(),
            role,
            Some("test"),
        )
        .unwrap();
}

async fn start() -> Fixture {
    let store = TokenStore::open_in_memory().expect("store");
    add_user(&store, "viewer1", Role::Viewer);
    add_user(&store, "operator1", Role::Operator);
    add_user(&store, "admin1", Role::Admin);
    // Legacy/CLI token: created_by NULL, only admin/owner may modify.
    let (legacy, _t) = store
        .create_token(NewToken {
            slug: Some("demo-legacy".into()),
            ..NewToken::default()
        })
        .unwrap();
    let dashboard = DashboardConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        hash_admin_password(OWNER_PASSWORD).unwrap(),
    );
    let config = BrokerConfig {
        tokens: vec![legacy],
        store: Some(store.clone()),
        dashboard: Some(dashboard),
        ..BrokerConfig::default()
    };
    let broker = start_broker(config).await.expect("broker starts");
    let admin = broker.admin_addr().expect("admin listener");
    Fixture {
        broker,
        admin,
        store,
    }
}

struct HttpResponse {
    status: u16,
    headers: HashMap<String, Vec<String>>,
    body: String,
}

impl HttpResponse {
    fn cookie(&self, name: &str) -> Option<String> {
        self.headers.get("set-cookie")?.iter().find_map(|c| {
            let (k, v) = c.split(';').next()?.split_once('=')?;
            (k.trim() == name).then(|| v.trim().to_string())
        })
    }
}

async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    form: Option<&str>,
) -> HttpResponse {
    http_h(addr, method, path, cookie, form, &[]).await
}

async fn http_h(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    form: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect admin");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(cookie) = cookie {
        req.push_str(&format!("Cookie: {cookie}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(form) = form {
        req.push_str(&format!(
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            form.len()
        ));
    }
    req.push_str("\r\n");
    if let Some(form) = form {
        req.push_str(form);
    }
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
        .await
        .expect("response in time")
        .expect("read response");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("http response shape");
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status code");
    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers
                .entry(k.trim().to_ascii_lowercase())
                .or_default()
                .push(v.trim().to_string());
        }
    }
    HttpResponse {
        status,
        headers,
        body: body.to_string(),
    }
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| {
            let mut enc = String::new();
            for b in v.bytes() {
                match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                        enc.push(b as char)
                    }
                    _ => enc.push_str(&format!("%{b:02X}")),
                }
            }
            format!("{k}={enc}")
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn csrf_from(body: &str) -> String {
    let marker = "name=\"csrf\" value=\"";
    let start = body.find(marker).expect("csrf field") + marker.len();
    let end = body[start..].find('"').expect("csrf end") + start;
    body[start..end].to_string()
}

/// Login as `username` (empty = bootstrap owner). Returns
/// (cookie, csrf) or the failing response status.
async fn login_as(fx: &Fixture, username: &str, password: &str) -> Result<(String, String), u16> {
    let page = http(fx.admin, "GET", "/login", None, None).await;
    let anon = page.cookie("tunnello_login_csrf").expect("anon csrf");
    let csrf = csrf_from(&page.body);
    let resp = http(
        fx.admin,
        "POST",
        "/login",
        Some(&format!("tunnello_login_csrf={anon}")),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("username", username),
            ("password", password),
        ])),
    )
    .await;
    if resp.status != 303 {
        return Err(resp.status);
    }
    let session = resp.cookie("tunnello_admin").expect("session cookie");
    let cookie = format!("tunnello_admin={session}");
    let overview = http(fx.admin, "GET", "/overview", Some(&cookie), None).await;
    assert_eq!(overview.status, 200, "overview after login as {username}");
    Ok((cookie, csrf_from(&overview.body)))
}

async fn post(
    fx: &Fixture,
    cookie: &str,
    csrf: &str,
    path: &str,
    fields: &[(&str, &str)],
) -> HttpResponse {
    let mut pairs = vec![("csrf", csrf)];
    pairs.extend_from_slice(fields);
    http(
        fx.admin,
        "POST",
        path,
        Some(cookie),
        Some(&form_encode(&pairs)),
    )
    .await
}

fn legacy_token_id(fx: &Fixture) -> String {
    fx.store
        .list_tokens(true)
        .unwrap()
        .into_iter()
        .find(|r| r.slug.as_deref() == Some("demo-legacy"))
        .unwrap()
        .id
}

#[tokio::test]
async fn route_matrix_enforced_for_every_role() {
    let fx = start().await;
    // Unauthenticated: pages and POSTs bounce to login; probes open.
    for policy in ROUTE_POLICY {
        let resp = http(fx.admin, policy.method, policy.path, None, Some("")).await;
        match policy.required {
            None => assert!(
                resp.status != 303 || policy.path.starts_with("/login/"),
                "public {} {} got {}",
                policy.method,
                policy.path,
                resp.status
            ),
            Some(_) if policy.path == "/metrics" => {
                assert_eq!(resp.status, 200, "loopback metrics scrape")
            }
            Some(_) => assert_eq!(resp.status, 303, "unauth {} {}", policy.method, policy.path),
        }
    }

    for (username, password, role) in [
        ("viewer1", USER_PASSWORD, Role::Viewer),
        ("operator1", USER_PASSWORD, Role::Operator),
        ("admin1", USER_PASSWORD, Role::Admin),
        ("", OWNER_PASSWORD, Role::Owner),
    ] {
        // Sacrificial token owned by this actor for token-owned routes.
        let owner_name = if username.is_empty() {
            "owner"
        } else {
            username
        };
        let (own, _t) = fx
            .store
            .create_token(NewToken {
                created_by: Some(owner_name.into()),
                ..NewToken::default()
            })
            .unwrap();
        let (cookie, csrf) = login_as(&fx, username, password).await.unwrap();
        for policy in ROUTE_POLICY {
            // Login/logout/own-password have dedicated tests below;
            // exercising them here would destroy the session.
            if matches!(
                policy.path,
                "/login" | "/logout" | "/logout-all" | "/password/change"
            ) || policy.required.is_none()
            {
                continue;
            }
            let resp = if policy.method == "GET" {
                http(fx.admin, "GET", policy.path, Some(&cookie), None).await
            } else {
                // Harmless parameters: allowed roles get a validation
                // error (400/404) or a no-op success, never a 403.
                post(
                    &fx,
                    &cookie,
                    &csrf,
                    policy.path,
                    &[
                        ("token_id", &own.id),
                        ("username", "nobody1"),
                        ("role", "viewer"),
                        ("disabled", "1"),
                        ("password", "DEMO-new-password-1"),
                    ],
                )
                .await
            };
            let required = policy.required.expect("non-public route");
            if role >= required {
                assert_ne!(
                    resp.status, 403,
                    "{role:?} must pass {} {} (got {})",
                    policy.method, policy.path, resp.status
                );
            } else {
                assert_eq!(
                    resp.status, 403,
                    "{role:?} must be denied {} {} (got {})",
                    policy.method, policy.path, resp.status
                );
            }
        }
        // Logout works for every role (fresh session so the matrix
        // session above stays usable until here).
        let (cookie2, csrf2) = login_as(&fx, username, password).await.unwrap();
        let resp = post(&fx, &cookie2, &csrf2, "/logout", &[]).await;
        assert_eq!(resp.status, 303, "{role:?} logout");
        let _ = fx.broker.admin_addr();
    }
    // Matrix is the dispatcher's source of truth, not a copy.
    assert_eq!(
        required_role("POST", "/tokens/create"),
        Some(Some(Role::Operator))
    );
    assert_eq!(
        required_role("POST", "/users/create"),
        Some(Some(Role::Admin))
    );
    assert!(ROUTE_POLICY.len() >= 34, "matrix covers the RBAC routes");
}

#[tokio::test]
async fn viewer_post_and_role_param_escalation_are_denied_and_audited() {
    let fx = start().await;
    let (cookie, csrf) = login_as(&fx, "viewer1", USER_PASSWORD).await.unwrap();
    let tokens_before = fx.store.list_tokens(true).unwrap().len();

    // Plain viewer POST.
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/tokens/create",
        &[("scope_http", "1"), ("slug", "demo-escalate")],
    )
    .await;
    assert_eq!(resp.status, 403);
    // Role smuggled via form field, query string and header.
    let resp = http_h(
        fx.admin,
        "POST",
        "/tokens/create?role=owner",
        Some(&cookie),
        Some(&form_encode(&[
            ("csrf", &csrf),
            ("scope_http", "1"),
            ("role", "owner"),
            ("actor_role", "owner"),
        ])),
        &[("X-Role", "owner"), ("X-Actor-Role", "owner")],
    )
    .await;
    assert_eq!(resp.status, 403);
    // Self-promotion attempt.
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/users/role",
        &[("username", "viewer1"), ("role", "owner")],
    )
    .await;
    assert_eq!(resp.status, 403);
    assert_eq!(fx.store.list_tokens(true).unwrap().len(), tokens_before);
    assert_eq!(
        fx.store
            .get_dashboard_user("viewer1")
            .unwrap()
            .unwrap()
            .role,
        Role::Viewer
    );
    // Denials are audited with the actor and role.
    let audit = fx.store.list_audit(50).unwrap();
    let denied: Vec<_> = audit.iter().filter(|e| e.event == "rbac_denied").collect();
    assert!(denied.len() >= 3, "rbac_denied rows: {}", denied.len());
    assert!(denied.iter().all(
        |e| e.actor.as_deref() == Some("viewer1") && e.actor_role.as_deref() == Some("viewer")
    ));
}

#[tokio::test]
async fn operator_cannot_modify_owner_or_legacy_token_idor() {
    let fx = start().await;
    let legacy = legacy_token_id(&fx);
    // Token created by the owner through the dashboard.
    let (owner_cookie, owner_csrf) = login_as(&fx, "", OWNER_PASSWORD).await.unwrap();
    let resp = post(
        &fx,
        &owner_cookie,
        &owner_csrf,
        "/tokens/create",
        &[("scope_http", "1"), ("slug", "demo-owner-tok")],
    )
    .await;
    assert_eq!(resp.status, 200);
    let owner_token = fx
        .store
        .list_tokens(true)
        .unwrap()
        .into_iter()
        .find(|r| r.slug.as_deref() == Some("demo-owner-tok"))
        .unwrap()
        .id;
    assert_eq!(
        fx.store.token_created_by(&owner_token).unwrap(),
        Some(Some("owner".into()))
    );

    let (cookie, csrf) = login_as(&fx, "operator1", USER_PASSWORD).await.unwrap();
    for target in [&legacy, &owner_token, &"tok-doesnotexist".to_string()] {
        for path in [
            "/tokens/revoke",
            "/tokens/rotate",
            "/quota/set",
            "/domains/create",
        ] {
            let resp = post(
                &fx,
                &cookie,
                &csrf,
                path,
                &[("token_id", target), ("domain", "demo.example.com")],
            )
            .await;
            assert_eq!(resp.status, 403, "operator {path} on {target}");
        }
    }
    // Neither token was touched.
    for id in [&legacy, &owner_token] {
        assert!(!fx.store.get_token(id).unwrap().unwrap().is_revoked());
    }

    // Operator's own token: quota + revoke allowed.
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/tokens/create",
        &[("scope_http", "1"), ("slug", "demo-operator-tok")],
    )
    .await;
    assert_eq!(resp.status, 200);
    let own = fx
        .store
        .list_tokens(true)
        .unwrap()
        .into_iter()
        .find(|r| r.slug.as_deref() == Some("demo-operator-tok"))
        .unwrap()
        .id;
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/quota/set",
        &[("token_id", &own), ("monthly_mb", "10")],
    )
    .await;
    assert_eq!(resp.status, 200);
    let resp = post(&fx, &cookie, &csrf, "/tokens/revoke", &[("token_id", &own)]).await;
    assert_eq!(resp.status, 200);
    assert!(fx.store.get_token(&own).unwrap().unwrap().is_revoked());

    // Admin may modify the legacy token.
    let (cookie, csrf) = login_as(&fx, "admin1", USER_PASSWORD).await.unwrap();
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/tokens/revoke",
        &[("token_id", &legacy)],
    )
    .await;
    assert_eq!(resp.status, 200);
    assert!(fx.store.get_token(&legacy).unwrap().unwrap().is_revoked());
}

#[tokio::test]
async fn admin_user_management_is_bounded_owner_is_not() {
    let fx = start().await;
    add_user(&fx.store, "admin2", Role::Admin);
    add_user(&fx.store, "boss1", Role::Owner);
    let (cookie, csrf) = login_as(&fx, "admin1", USER_PASSWORD).await.unwrap();

    // Admin creates operator: ok. Admin/owner: denied.
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/users/create",
        &[
            ("username", "operator2"),
            ("role", "operator"),
            ("password", "DEMO-new-password-1"),
        ],
    )
    .await;
    assert_eq!(resp.status, 200);
    for role in ["admin", "owner"] {
        let resp = post(
            &fx,
            &cookie,
            &csrf,
            "/users/create",
            &[
                ("username", "sneaky1"),
                ("role", role),
                ("password", "DEMO-new-password-1"),
            ],
        )
        .await;
        assert_eq!(resp.status, 403, "admin creating {role}");
    }
    assert!(fx.store.get_dashboard_user("sneaky1").unwrap().is_none());
    // Admin promotes operator to admin, demotes another admin,
    // disables an owner-role user, resets an admin password: denied.
    for (path, fields) in [
        (
            "/users/role",
            vec![("username", "operator2"), ("role", "admin")],
        ),
        (
            "/users/role",
            vec![("username", "admin2"), ("role", "viewer")],
        ),
        (
            "/users/disable",
            vec![("username", "boss1"), ("disabled", "1")],
        ),
        (
            "/users/password",
            vec![("username", "admin2"), ("password", "DEMO-new-password-1")],
        ),
        // Self-management through user routes is denied too.
        (
            "/users/role",
            vec![("username", "admin1"), ("role", "owner")],
        ),
    ] {
        let resp = post(&fx, &cookie, &csrf, path, &fields).await;
        assert_eq!(resp.status, 403, "admin {path} {fields:?}");
    }
    assert_eq!(
        fx.store
            .get_dashboard_user("operator2")
            .unwrap()
            .unwrap()
            .role,
        Role::Operator
    );
    // Admin resets an operator password: ok, old password dies.
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/users/password",
        &[
            ("username", "operator2"),
            ("password", "DEMO-reset-password-1"),
        ],
    )
    .await;
    assert_eq!(resp.status, 200);
    assert!(login_as(&fx, "operator2", "DEMO-reset-password-1")
        .await
        .is_ok());

    // Owner creates an admin and promotes an operator: ok.
    let (cookie, csrf) = login_as(&fx, "", OWNER_PASSWORD).await.unwrap();
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/users/create",
        &[
            ("username", "admin3"),
            ("role", "admin"),
            ("password", "DEMO-new-password-1"),
        ],
    )
    .await;
    assert_eq!(resp.status, 200);
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/users/role",
        &[("username", "operator2"), ("role", "admin")],
    )
    .await;
    assert_eq!(resp.status, 200);
    assert_eq!(
        fx.store
            .get_dashboard_user("operator2")
            .unwrap()
            .unwrap()
            .role,
        Role::Admin
    );
}

#[tokio::test]
async fn demotion_and_disable_take_effect_without_relogin() {
    let fx = start().await;
    let (cookie, csrf) = login_as(&fx, "operator1", USER_PASSWORD).await.unwrap();
    // Owner demotes the operator mid-session.
    let (owner_cookie, owner_csrf) = login_as(&fx, "", OWNER_PASSWORD).await.unwrap();
    let resp = post(
        &fx,
        &owner_cookie,
        &owner_csrf,
        "/users/role",
        &[("username", "operator1"), ("role", "viewer")],
    )
    .await;
    assert_eq!(resp.status, 200);
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/tokens/create",
        &[("scope_http", "1")],
    )
    .await;
    assert!(
        matches!(resp.status, 403 | 303),
        "demoted operator keeps no write access (got {})",
        resp.status
    );
    let (cookie, csrf) = login_as(&fx, "operator1", USER_PASSWORD).await.unwrap();
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/tokens/create",
        &[("scope_http", "1")],
    )
    .await;
    assert_eq!(resp.status, 403, "re-login carries the demoted role");
    // Disable: the live session dies on the next request.
    let resp = post(
        &fx,
        &owner_cookie,
        &owner_csrf,
        "/users/disable",
        &[("username", "operator1"), ("disabled", "1")],
    )
    .await;
    assert_eq!(resp.status, 200);
    let resp = http(fx.admin, "GET", "/overview", Some(&cookie), None).await;
    assert_eq!(resp.status, 303, "disabled user session dropped");
    assert_eq!(
        login_as(&fx, "operator1", USER_PASSWORD).await.unwrap_err(),
        401,
        "disabled user cannot log in"
    );
}

#[tokio::test]
async fn login_and_own_password_change_are_scoped_to_the_actor() {
    let fx = start().await;
    // Bootstrap owner: empty username and explicit "owner" both work;
    // a database user cannot shadow the reserved name.
    assert!(login_as(&fx, "", OWNER_PASSWORD).await.is_ok());
    assert!(login_as(&fx, "owner", OWNER_PASSWORD).await.is_ok());
    assert_eq!(
        login_as(&fx, "owner", USER_PASSWORD).await.unwrap_err(),
        401
    );
    assert_eq!(
        login_as(&fx, "ghost1", USER_PASSWORD).await.unwrap_err(),
        401
    );
    assert_eq!(
        login_as(&fx, "viewer1", OWNER_PASSWORD).await.unwrap_err(),
        401
    );

    // Viewer changes own password with a smuggled username=owner:
    // only the viewer's password changes.
    let (cookie, csrf) = login_as(&fx, "viewer1", USER_PASSWORD).await.unwrap();
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/password/change",
        &[
            ("username", "owner"),
            ("current_password", USER_PASSWORD),
            ("new_password", "DEMO-viewer-new-1"),
            ("confirm_password", "DEMO-viewer-new-1"),
        ],
    )
    .await;
    assert_eq!(resp.status, 303);
    assert!(
        login_as(&fx, "", OWNER_PASSWORD).await.is_ok(),
        "owner untouched"
    );
    assert!(login_as(&fx, "viewer1", "DEMO-viewer-new-1").await.is_ok());
    assert_eq!(
        login_as(&fx, "viewer1", USER_PASSWORD).await.unwrap_err(),
        401
    );
}

#[tokio::test]
async fn audit_log_attributes_actions_to_users() {
    let fx = start().await;
    let (cookie, csrf) = login_as(&fx, "operator1", USER_PASSWORD).await.unwrap();
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/tokens/create",
        &[("scope_http", "1"), ("slug", "demo-audit-tok")],
    )
    .await;
    assert_eq!(resp.status, 200);
    let (cookie, csrf) = login_as(&fx, "", OWNER_PASSWORD).await.unwrap();
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/users/create",
        &[
            ("username", "viewer2"),
            ("role", "viewer"),
            ("password", "DEMO-new-password-1"),
        ],
    )
    .await;
    assert_eq!(resp.status, 200);

    let audit = fx.store.list_audit(100).unwrap();
    let find = |event: &str, actor: &str| {
        audit
            .iter()
            .find(|e| e.event == event && e.actor.as_deref() == Some(actor))
    };
    let login = find("admin_login", "operator1").expect("operator login audited");
    assert_eq!(login.actor_role.as_deref(), Some("operator"));
    let action = find("dashboard_action", "operator1").expect("operator action audited");
    assert!(
        action.detail.contains("/tokens/create"),
        "{}",
        action.detail
    );
    assert!(find("dashboard_user_create", "owner").is_some());
    // Logs page shows the actor.
    let logs = http(fx.admin, "GET", "/logs", Some(&cookie), None).await;
    assert_eq!(logs.status, 200);
    assert!(
        logs.body.contains("operator1 (operator)"),
        "logs show actor"
    );
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tunnello-rbac-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Minimal schema-v4 database (Wave 5 shape) with one token + audit row.
fn write_v4_db(db: &std::path::Path, extra: &str) {
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.execute_batch(&format!(
        "CREATE TABLE tokens (
            id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, slug TEXT,
            scopes TEXT NOT NULL, max_streams INTEGER NOT NULL,
            max_tunnels INTEGER NOT NULL, bandwidth_bps INTEGER,
            monthly_bytes INTEGER, initial_window INTEGER NOT NULL,
            expires_at INTEGER, created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL, tenant TEXT, max_sessions INTEGER,
            revoked_at INTEGER, account_id TEXT);
         CREATE TABLE usage_monthly (
            token_id TEXT NOT NULL, period TEXT NOT NULL,
            bytes_in INTEGER NOT NULL DEFAULT 0,
            bytes_out INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (token_id, period));
         CREATE TABLE audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
            event TEXT NOT NULL, token_id TEXT, detail TEXT NOT NULL DEFAULT '');
         CREATE TABLE slug_freezes (
            slug TEXT PRIMARY KEY, token_hash TEXT NOT NULL,
            frozen_until_unix INTEGER NOT NULL);
         CREATE TABLE custom_domains (
            domain TEXT PRIMARY KEY, token_id TEXT NOT NULL, status TEXT NOT NULL,
            method TEXT NOT NULL, challenge TEXT NOT NULL, verified_at INTEGER,
            last_checked_at INTEGER, last_error TEXT,
            cert_status TEXT NOT NULL DEFAULT 'none', cert_challenge_type TEXT,
            cert_not_after INTEGER, acme_token TEXT,
            acme_key_authorization TEXT, acme_txt_value TEXT,
            acme_expires_at INTEGER,
            created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
            revoked_at INTEGER);
         CREATE TABLE accounts (
            id TEXT PRIMARY KEY, label TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active', monthly_bytes INTEGER,
            max_sessions INTEGER, created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL, suspended_at INTEGER,
            suspend_reason TEXT);
         CREATE TABLE abuse_reports (
            id TEXT PRIMARY KEY, created_at INTEGER NOT NULL,
            target_kind TEXT NOT NULL, target_ref TEXT NOT NULL,
            category TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'open', resolved_at INTEGER,
            action TEXT);
         INSERT INTO tokens(id, token_hash, slug, scopes, max_streams, max_tunnels,
            initial_window, created_at, updated_at)
         VALUES('tok-legacy', printf('%064d', 7), 'legacy-app', 'http',
            128, 2, 65536, 0, 0);
         INSERT INTO audit_log(ts, event, token_id, detail)
         VALUES(1, 'token_create', 'tok-legacy', '');
         {extra}
         PRAGMA user_version = 4;"
    ))
    .unwrap();
}

#[test]
fn v4_database_migrates_to_v5_with_backup() {
    let dir = temp_dir("migrate-v5");
    let db = dir.join("broker.db");
    write_v4_db(&db, "");
    let store = TokenStore::open(&db).unwrap();
    assert_eq!(
        store.schema_version().unwrap(),
        tunnello_broker::SCHEMA_VERSION
    );
    assert_eq!(
        store.list_tokens(false).unwrap().len(),
        1,
        "token preserved"
    );
    assert_eq!(store.token_created_by("tok-legacy").unwrap(), Some(None));
    let audit = store.list_audit(10).unwrap();
    assert_eq!(audit[0].actor, None, "pre-v5 audit row has no actor");
    let backups: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".bak-v4-"))
        .collect();
    assert_eq!(backups.len(), 1, "pre-migration backup written");
    // RBAC users work on the migrated DB.
    add_user(&store, "operator1", Role::Operator);
    assert_eq!(
        store.get_dashboard_user("operator1").unwrap().unwrap().role,
        Role::Operator
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn failed_v5_migration_rolls_back_to_v4_backup() {
    let dir = temp_dir("rollback-v5");
    let db = dir.join("broker.db");
    // A conflicting pre-existing table makes the v5 step fail.
    write_v4_db(&db, "CREATE TABLE dashboard_users (x TEXT);");
    let result = TokenStore::open(&db);
    assert!(result.is_err(), "migration must fail closed");
    // Database restored byte-for-byte from the backup: still v4,
    // token and audit row intact, no half-migrated columns.
    let conn = rusqlite::Connection::open(&db).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 4);
    let tokens: i64 = conn
        .query_row("SELECT COUNT(*) FROM tokens", [], |r| r.get(0))
        .unwrap();
    assert_eq!(tokens, 1);
    let backups: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".bak-v4-"))
        .collect();
    assert_eq!(backups.len(), 1, "backup kept for the operator");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dashboard_user_validation_is_fail_closed() {
    let store = TokenStore::open_in_memory().unwrap();
    let hash = hash_admin_password(USER_PASSWORD).unwrap();
    for bad in ["owner", "Ops", "a b", "ab", "-abc"] {
        assert!(
            store
                .create_dashboard_user(bad, &hash, Role::Viewer, None)
                .is_err(),
            "{bad:?} refused"
        );
    }
    assert!(store
        .create_dashboard_user("viewer1", "plaintext", Role::Viewer, None)
        .is_err());
    add_user(&store, "viewer1", Role::Viewer);
    assert!(store
        .create_dashboard_user("viewer1", &hash, Role::Admin, None)
        .is_err());
    // JSON listing never carries the password hash.
    let json = serde_json::to_string(&store.list_dashboard_users().unwrap()).unwrap();
    assert!(!json.contains("argon2"), "{json}");
}

#[test]
fn cli_admin_user_flow() {
    let dir = temp_dir("cli");
    let db = dir.join("broker.db");
    let db_arg = db.to_string_lossy().into_owned();
    let bin = env!("CARGO_BIN_EXE_tunnello-broker");
    let run = |args: &[&str], stdin: &str| {
        let mut child = std::process::Command::new(bin)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let out = run(
        &[
            "admin",
            "user-add",
            "--db",
            &db_arg,
            "operator1",
            "--role",
            "operator",
        ],
        "DEMO-cli-password-1\n",
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["admin", "user-list", "--db", &db_arg], "");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("operator1 role=operator status=active"),
        "{text}"
    );
    assert!(!text.contains("argon2"), "no hash in listing");
    let out = run(
        &[
            "admin",
            "user-role",
            "--db",
            &db_arg,
            "operator1",
            "--role",
            "viewer",
        ],
        "",
    );
    assert!(out.status.success());
    let out = run(&["admin", "user-disable", "--db", &db_arg, "operator1"], "");
    assert!(out.status.success());
    let out = run(&["audit", "list", "--db", &db_arg], "");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("dashboard_user_create\tcli"), "{text}");
    // Reserved name and unknown user fail.
    let out = run(
        &[
            "admin", "user-add", "--db", &db_arg, "owner", "--role", "owner",
        ],
        "DEMO-cli-password-1\n",
    );
    assert!(!out.status.success());
    let out = run(&["admin", "user-disable", "--db", &db_arg, "ghost1"], "");
    assert!(!out.status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Wave 6 QC F-CLI-DEMOTE: a role change written straight to the
/// store (what `admin user-role` does from a separate process) must
/// kill the live session, not merely demote it in place.
#[tokio::test]
async fn cli_role_change_revokes_live_session() {
    let fx = start().await;
    let (cookie, _csrf) = login_as(&fx, "operator1", USER_PASSWORD).await.unwrap();
    let resp = http(fx.admin, "GET", "/overview", Some(&cookie), None).await;
    assert_eq!(resp.status, 200);
    fx.store
        .set_dashboard_user_role("operator1", Role::Viewer, Some(("cli", "owner")))
        .unwrap();
    let resp = http(fx.admin, "GET", "/overview", Some(&cookie), None).await;
    assert_eq!(resp.status, 303, "session revoked by CLI demotion");
    // Re-login works and carries the new role.
    let (cookie, csrf) = login_as(&fx, "operator1", USER_PASSWORD).await.unwrap();
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/tokens/create",
        &[("scope_http", "1")],
    )
    .await;
    assert_eq!(resp.status, 403, "re-login carries the demoted role");
}

/// Wave 6 QC F-REVOKE-404: revoking a token that exists only in the
/// store (just created via CLI, not yet polled into broker memory)
/// reports success, because the revoke did happen.
#[tokio::test]
async fn revoke_store_only_token_reports_success() {
    let fx = start().await;
    let (record, _raw) = fx
        .store
        .create_token(NewToken {
            slug: Some("demo-cli-fresh".into()),
            ..NewToken::default()
        })
        .unwrap();
    let (cookie, csrf) = login_as(&fx, "", OWNER_PASSWORD).await.unwrap();
    let resp = post(
        &fx,
        &cookie,
        &csrf,
        "/tokens/revoke",
        &[("token_id", record.id.as_str())],
    )
    .await;
    assert_eq!(
        resp.status, 200,
        "store-only revoke is not a 404: {}",
        resp.body
    );
    let stored = fx.store.get_token(&record.id).unwrap().unwrap();
    assert!(stored.is_revoked());
}
