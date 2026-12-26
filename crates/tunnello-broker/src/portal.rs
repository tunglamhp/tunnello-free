//! Customer self-service portal (lab.5, staging).
//!
//! A second, strictly separate surface on the dashboard listener:
//! customers register, sign in, create/revoke their own scoped
//! tokens, see their quota, register custom domains and file abuse
//! reports — without any admin right. Separation is structural, not
//! cosmetic:
//!
//! - Portal accounts live in `portal_customers` (schema v6), never
//!   in `dashboard_users`; a portal customer has no RBAC role and
//!   the admin dispatcher never reads the portal cookie, so a
//!   portal session cannot reach any admin route (and an admin
//!   session cannot reach portal pages).
//! - Each customer owns exactly one hosted account (the tenant
//!   boundary). The account id is taken only from the server-side
//!   session, re-validated against the store on every request
//!   (disabled/generation/account), and every list/action is scoped
//!   by it. Naming another tenant's token id yields the same 404 as
//!   a nonexistent id (no IDOR, no existence oracle).
//! - Login lockout is keyed by source address AND username, live
//!   sessions are capped per customer (oldest evicted), manual
//!   domain verification is rate-limited per customer, and the
//!   active-token cap is checked under a lock (lab.5 pentest).
//! - Registration is anti-enumeration: fresh and duplicate usernames
//!   get the identical response after the identical Argon2 work;
//!   login verifies unknown/disabled users against a dummy hash and
//!   returns one generic error. Registration and login are
//!   rate-limited per source address, abuse intake per customer.
//! - Every Argon2 operation goes through the dashboard's shared
//!   bounded gate (lab.4 memory budget): portal load can never
//!   allocate past the same cap, and a busy gate fails closed 429.
//! - The portal is OFF unless the operator enables it
//!   (`DashboardConfig::portal_enabled`, CLI `--portal`): staging
//!   opt-in, never a surprise public signup on an existing install.
//!   It also needs the SQLite store; without `--db` every portal
//!   route answers 503 instead of pretending to work.
//!
//! Staging caps are constants, not billing: a fixed account monthly
//! cap, session cap and active-token cap. No payment, no plan
//! selection, no email verification exists here — those are
//! commercial-tier decisions, deliberately absent.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tunnello_proto::{Limits, TunnelKind};

use crate::abuse::{AccountStatus, ReportTargetKind, REASON_CODES};
use crate::dashboard::{
    ct_eq, esc, fmt_bytes, fmt_opt_bytes, fmt_time, hash_admin_password, page_head, page_shell,
    random_hex, verify_admin_password, Argon2Busy, DashboardState, LoginPolicy, Request, Response,
};
use crate::quota::utc_period;
use crate::rbac::valid_username;
use crate::store::{NewToken, PortalCustomer};
use crate::{now_unix_secs, BrokerState, TokenRecord};

/// Staging account caps minted at registration. Constants so the
/// resource budget stays computable from the code (lab.4 rule).
pub const PORTAL_ACCOUNT_MONTHLY_BYTES: u64 = 10 * 1024 * 1024 * 1024;
pub const PORTAL_ACCOUNT_MAX_SESSIONS: u32 = 8;
pub const PORTAL_TOKEN_MAX_SESSIONS: u32 = 4;
pub const PORTAL_MAX_ACTIVE_TOKENS: i64 = 10;
/// Signups per source address per hour (sliding window).
pub const PORTAL_REGISTER_MAX_PER_HOUR: usize = 5;
/// Abuse reports per customer per day (sliding window).
pub const PORTAL_ABUSE_MAX_PER_DAY: usize = 5;
/// Minimum portal password length (same floor as the admin one).
pub const PORTAL_MIN_PASSWORD_CHARS: usize = 12;
/// Live portal sessions per customer; minting past the cap evicts
/// the oldest, so one account cannot grow broker memory unbounded
/// by logging in in a loop (lab.5 pentest finding).
pub const PORTAL_MAX_SESSIONS_PER_CUSTOMER: usize = 10;
/// Manual domain verifications per customer per hour (sliding
/// window): verify triggers a DNS lookup, so it must not double
/// as a query amplifier (lab.5 pentest finding).
pub const PORTAL_DOMAIN_VERIFY_MAX_PER_HOUR: usize = 20;

/// The full portal surface. The dispatcher refuses anything not
/// listed (404/405) without running a handler; a unit test pins the
/// table so a new route cannot skip the session/CSRF checks below.
pub const PORTAL_ROUTES: &[(&str, &str)] = &[
    ("GET", "/portal"),
    ("GET", "/portal/register"),
    ("POST", "/portal/register"),
    ("GET", "/portal/login"),
    ("POST", "/portal/login"),
    ("POST", "/portal/logout"),
    ("GET", "/portal/overview"),
    ("GET", "/portal/tokens"),
    ("POST", "/portal/tokens/create"),
    ("POST", "/portal/tokens/revoke"),
    ("GET", "/portal/domains"),
    ("POST", "/portal/domains/create"),
    ("POST", "/portal/domains/verify"),
    ("POST", "/portal/domains/revoke"),
    ("GET", "/portal/quota"),
    ("GET", "/portal/abuse"),
    ("POST", "/portal/abuse/report"),
];

/// Public portal routes (no session): signup + login only. Every
/// other route needs a live portal session; every POST needs CSRF
/// (double-submit cookie for the public forms, session-bound token
/// afterwards).
fn is_public(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("GET", "/portal/register")
            | ("POST", "/portal/register")
            | ("GET", "/portal/login")
            | ("POST", "/portal/login")
    )
}

struct PortalSession {
    /// Mint order, for oldest-first eviction at the session cap.
    seq: u64,
    csrf: String,
    expires_at: i64,
    username: String,
    account_id: String,
    generation: i64,
}

#[derive(Default)]
struct GuardEntry {
    failures: Vec<Instant>,
    locked_until: Option<Instant>,
    lock_level: u32,
}

/// Portal runtime state, owned by `DashboardState` so the shared
/// Argon2 gate and cookie policy stay single-sourced.
pub(crate) struct PortalState {
    sessions: Mutex<HashMap<String, PortalSession>>,
    login_guard: Mutex<HashMap<IpAddr, GuardEntry>>,
    /// Same lockout policy keyed by username, so credential
    /// stuffing spread across source addresses still locks the
    /// targeted account (trade-off: an attacker can lock a victim
    /// out for the lock window — bounded, progressive, and the
    /// per-IP guard already has that shape behind shared NAT).
    login_guard_user: Mutex<HashMap<String, GuardEntry>>,
    register_guard: Mutex<HashMap<IpAddr, Vec<Instant>>>,
    abuse_guard: Mutex<HashMap<String, Vec<Instant>>>,
    verify_guard: Mutex<HashMap<String, Vec<Instant>>>,
    /// Serializes the active-token count + create so concurrent
    /// creates cannot race past `PORTAL_MAX_ACTIVE_TOKENS`.
    token_create_lock: Mutex<()>,
    next_seq: std::sync::atomic::AtomicU64,
    /// Argon2 PHC of a random throwaway password: unknown/disabled
    /// logins verify against it so timing matches a real account.
    dummy_hash: String,
    login_policy: LoginPolicy,
}

impl PortalState {
    pub(crate) fn new(login_policy: LoginPolicy) -> Self {
        let dummy = hash_admin_password(&random_hex(24))
            .unwrap_or_else(|_| "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string());
        Self {
            sessions: Mutex::new(HashMap::new()),
            login_guard: Mutex::new(HashMap::new()),
            login_guard_user: Mutex::new(HashMap::new()),
            register_guard: Mutex::new(HashMap::new()),
            abuse_guard: Mutex::new(HashMap::new()),
            verify_guard: Mutex::new(HashMap::new()),
            token_create_lock: Mutex::new(()),
            next_seq: std::sync::atomic::AtomicU64::new(1),
            dummy_hash: dummy,
            login_policy,
        }
    }

    fn mint_session(&self, customer: &PortalCustomer, ttl_secs: i64) -> String {
        let session_id = random_hex(32);
        let now = now_unix_secs();
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, s| s.expires_at > now);
        // Session cap per customer: evict oldest first.
        loop {
            let mine: Vec<(u64, String)> = sessions
                .iter()
                .filter(|(_, s)| s.username == customer.username)
                .map(|(k, s)| (s.seq, k.clone()))
                .collect();
            if mine.len() < PORTAL_MAX_SESSIONS_PER_CUSTOMER {
                break;
            }
            let oldest = mine.iter().min().expect("non-empty at cap").1.clone();
            sessions.remove(&oldest);
        }
        sessions.insert(
            crate::dashboard::sha256_hex(&session_id),
            PortalSession {
                seq: self
                    .next_seq
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                csrf: random_hex(32),
                expires_at: now + ttl_secs,
                username: customer.username.clone(),
                account_id: customer.account_id.clone(),
                generation: customer.session_generation,
            },
        );
        session_id
    }

    fn session(&self, session_id: &str) -> Option<(String, String, String, i64)> {
        let key = crate::dashboard::sha256_hex(session_id);
        let mut sessions = self.sessions.lock().unwrap();
        match sessions.get(&key) {
            Some(s) if s.expires_at > now_unix_secs() => Some((
                s.csrf.clone(),
                s.username.clone(),
                s.account_id.clone(),
                s.generation,
            )),
            Some(_) => {
                sessions.remove(&key);
                None
            }
            None => None,
        }
    }

    fn drop_session(&self, session_id: &str) {
        self.sessions
            .lock()
            .unwrap()
            .remove(&crate::dashboard::sha256_hex(session_id));
    }

    fn guard_locked<K: std::hash::Hash + Eq>(
        guard: &Mutex<HashMap<K, GuardEntry>>,
        key: &K,
    ) -> bool {
        guard
            .lock()
            .unwrap()
            .get(key)
            .and_then(|e| e.locked_until)
            .map(|until| until > Instant::now())
            .unwrap_or(false)
    }

    fn login_locked(&self, ip: IpAddr, username: &str) -> bool {
        Self::guard_locked(&self.login_guard, &ip)
            || Self::guard_locked(&self.login_guard_user, &username.to_string())
    }

    fn record_login_failure(&self, ip: IpAddr, username: &str) {
        Self::record_guard_failure(&self.login_guard, ip, self.login_policy);
        Self::record_guard_failure(
            &self.login_guard_user,
            username.to_string(),
            self.login_policy,
        );
    }

    fn record_guard_failure<K: std::hash::Hash + Eq>(
        guard: &Mutex<HashMap<K, GuardEntry>>,
        key: K,
        policy: LoginPolicy,
    ) {
        let mut guard = guard.lock().unwrap();
        if guard.len() > 10_000 {
            let now = Instant::now();
            guard.retain(|_, e| e.locked_until.map(|u| u > now).unwrap_or(false));
        }
        let entry = guard.entry(key).or_default();
        let now = Instant::now();
        entry
            .failures
            .retain(|t| now.duration_since(*t) < policy.window);
        entry.failures.push(now);
        if entry.failures.len() as u32 >= policy.max_failures {
            let shift = entry.lock_level.min(10);
            let lock = policy
                .lock_base
                .checked_mul(1u32 << shift)
                .unwrap_or(policy.lock_max)
                .min(policy.lock_max);
            entry.locked_until = Some(now + lock);
            entry.lock_level = entry.lock_level.saturating_add(1);
            entry.failures.clear();
        }
    }

    fn record_login_success(&self, ip: IpAddr, username: &str) {
        self.login_guard.lock().unwrap().remove(&ip);
        self.login_guard_user.lock().unwrap().remove(username);
    }

    /// Sliding-window admission: true when this attempt is within
    /// `max` events in `window` (and records it).
    fn admit<K: std::hash::Hash + Eq>(
        guard: &Mutex<HashMap<K, Vec<Instant>>>,
        key: K,
        max: usize,
        window: Duration,
    ) -> bool {
        let mut guard = guard.lock().unwrap();
        if guard.len() > 10_000 {
            let now = Instant::now();
            guard.retain(|_, v| v.iter().any(|t| now.duration_since(*t) < window));
        }
        let now = Instant::now();
        let entry = guard.entry(key).or_default();
        entry.retain(|t| now.duration_since(*t) < window);
        if entry.len() >= max {
            return false;
        }
        entry.push(now);
        true
    }
}

/// Who is acting, after store re-validation. `account_id` here is
/// the ONLY tenant key portal handlers may use.
struct Customer {
    username: String,
    account_id: String,
    csrf: String,
    suspended: bool,
}

fn portal_cookie(dash: &DashboardState, session_id: &str) -> String {
    let mut cookie = format!(
        "tunnello_portal={session_id}; HttpOnly; SameSite=Strict; Path=/portal; Max-Age={}",
        dash.session_ttl_secs()
    );
    if dash.cookie_secure() {
        cookie.push_str("; Secure");
    }
    cookie
}

fn cleared_portal_cookie(dash: &DashboardState) -> String {
    let mut cookie =
        "tunnello_portal=; HttpOnly; SameSite=Strict; Path=/portal; Max-Age=0".to_string();
    if dash.cookie_secure() {
        cookie.push_str("; Secure");
    }
    cookie
}

fn anon_csrf_cookie(dash: &DashboardState, value: &str) -> String {
    let mut cookie = format!(
        "tunnello_portal_csrf={value}; HttpOnly; SameSite=Strict; Path=/portal; Max-Age=600"
    );
    if dash.cookie_secure() {
        cookie.push_str("; Secure");
    }
    cookie
}

const PORTAL_NAV: [(&str, &str, &str, &str); 5] = [
    ("overview", "/portal/overview", "Tổng quan", "Chính"),
    ("tokens", "/portal/tokens", "Token", "Token"),
    ("domains", "/portal/domains", "Tên miền", "Miền"),
    ("quota", "/portal/quota", "Quota", "Quota"),
    ("abuse", "/portal/abuse", "Báo cáo lạm dụng", "Lạm"),
];

fn layout(
    dash: &DashboardState,
    title: &str,
    active: &str,
    theme: &str,
    customer: &Customer,
    content: &str,
) -> String {
    let demo = if dash.demo_label() {
        " <span class=\"badge demo\">DEMO</span>"
    } else {
        ""
    };
    let mut nav = String::new();
    for (key, href, label, short) in PORTAL_NAV {
        let class = if key == active {
            " class=\"active\""
        } else {
            ""
        };
        nav.push_str(&format!(
            "<a{class} href=\"{href}\" aria-label=\"{label}\">\
             <span class=\"nav-full\">{label}</span>\
             <span class=\"nav-short\" aria-hidden=\"true\">{short}</span></a>"
        ));
    }
    let suspended = if customer.suspended {
        "<p class=\"alert danger\" role=\"alert\">Tài khoản của bạn đang bị khoá \
         bởi nhà vận hành: token đã ngừng hoạt động. Bạn vẫn xem được quota và \
         gửi báo cáo; hãy liên hệ nhà vận hành để được mở lại.</p>"
    } else {
        ""
    };
    let body = format!(
        "<div class=\"shell\">\
         <aside class=\"sidebar\">\
         <p class=\"brand\">Tunnello{demo}</p>\
         <p class=\"muted small\" style=\"padding:0 8px\">Cổng khách hàng<br>\
         <strong>{}</strong></p>\
         <nav class=\"nav\" aria-label=\"Điều hướng cổng khách hàng\">{nav}</nav>\
         <div class=\"spacer\"></div>\
         <div class=\"theme-row\" aria-label=\"Giao diện\">\
         <a href=\"?theme=light\">Sáng</a><a href=\"?theme=dark\">Tối</a></div>\
         <div class=\"logout-row\"><form method=\"post\" action=\"/portal/logout\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <button class=\"btn\" type=\"submit\">Đăng xuất</button></form></div>\
         </aside>\
         <main class=\"main\">{suspended}{content}</main></div>",
        esc(&customer.username),
        customer.csrf
    );
    page_shell(title, theme, &body)
}

fn notice_html(notice: &Option<(u16, String)>) -> String {
    match notice {
        Some((status, msg)) if *status >= 400 => {
            format!("<p class=\"alert danger\" role=\"alert\">{}</p>", esc(msg))
        }
        Some((_, msg)) => format!("<p class=\"alert ok\" role=\"status\">{}</p>", esc(msg)),
        None => String::new(),
    }
}

fn notice_status(notice: &Option<(u16, String)>) -> u16 {
    notice.as_ref().map(|(s, _)| *s).unwrap_or(200)
}

#[derive(Clone, Copy)]
enum AuthKind {
    Register,
    Login,
}

fn auth_page(
    dash: &DashboardState,
    theme: &str,
    kind: AuthKind,
    notice: Option<(u16, String)>,
) -> Response {
    let (title, heading, intro, action, submit, autocomplete, footer) = match kind {
        AuthKind::Register => (
            "Đăng ký cổng khách hàng",
            "Tạo tài khoản khách hàng",
            "Tài khoản riêng cho token, tên miền và quota của bạn. \
             Đây là cổng staging: chưa thu tiền, chưa xác minh email.",
            "/portal/register",
            "Đăng ký",
            "new-password",
            "<p class=\"muted small\">Đã có tài khoản? \
             <a href=\"/portal/login\">Đăng nhập</a></p>",
        ),
        AuthKind::Login => (
            "Đăng nhập cổng khách hàng",
            "Đăng nhập khách hàng",
            "Quản lý token, tên miền riêng và quota của riêng bạn.",
            "/portal/login",
            "Đăng nhập",
            "current-password",
            "<p class=\"muted small\">Chưa có tài khoản? \
             <a href=\"/portal/register\">Đăng ký</a>. \
             Quên mật khẩu: liên hệ nhà vận hành (staging chưa có đặt lại tự động).</p>",
        ),
    };
    let anon_csrf = random_hex(32);
    let demo = if dash.demo_label() {
        " <span class=\"badge demo\">DEMO</span>"
    } else {
        ""
    };
    let body = format!(
        "<main class=\"login-wrap\"><section class=\"card login-card\">\
         <p class=\"brand\">Tunnello{demo}</p>\
         <h1>{heading}</h1><p class=\"muted\">{intro}</p>{}\
         <form method=\"post\" action=\"{action}\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{anon_csrf}\">\
         <label for=\"username\">Tên đăng nhập</label>\
         <input id=\"username\" name=\"username\" type=\"text\" \
         autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" \
         maxlength=\"32\" required autofocus>\
         <p class=\"help\">3–32 ký tự: chữ thường, số, dấu chấm, gạch dưới, gạch nối.</p>\
         <label for=\"password\">Mật khẩu</label>\
         <input id=\"password\" name=\"password\" type=\"password\" \
         autocomplete=\"{autocomplete}\" required>\
         <p class=\"help\">Ít nhất {PORTAL_MIN_PASSWORD_CHARS} ký tự.</p>\
         <button class=\"btn primary block\" type=\"submit\">{submit}</button>\
         </form>{footer}</section></main>",
        notice_html(&notice)
    );
    Response::html(notice_status(&notice), page_shell(title, theme, &body))
        .with_header("Set-Cookie", anon_csrf_cookie(dash, &anon_csrf))
}

fn register_page(dash: &DashboardState, theme: &str, notice: Option<(u16, String)>) -> Response {
    auth_page(dash, theme, AuthKind::Register, notice)
}

fn login_page(dash: &DashboardState, theme: &str, notice: Option<(u16, String)>) -> Response {
    auth_page(dash, theme, AuthKind::Login, notice)
}

fn unavailable_page(dash: &DashboardState, theme: &str) -> Response {
    let _ = dash;
    Response::html(
        503,
        page_shell(
            "Cổng khách hàng chưa sẵn sàng",
            theme,
            "<main class=\"login-wrap\"><section class=\"card login-card\">\
             <p class=\"brand\">Tunnello</p>\
             <h1>Cổng khách hàng chưa sẵn sàng</h1>\
             <p class=\"muted\">Broker này chưa cấu hình kho dữ liệu cho cổng \
             khách hàng. Hãy thử lại sau hoặc liên hệ nhà vận hành.</p>\
             </section></main>",
        ),
    )
}

fn check_anon_csrf(req: &Request) -> bool {
    let cookie = req.cookie("tunnello_portal_csrf").unwrap_or_default();
    let form = req.form.get("csrf").map(|s| s.as_str()).unwrap_or("");
    !cookie.is_empty() && ct_eq(&cookie, form)
}

/// Resolve + re-validate the portal session against the store.
/// Any mismatch (disabled, generation moved, account gone) kills
/// the session and reads as signed-out.
fn current_customer(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
) -> Option<Customer> {
    let session_id = req.cookie("tunnello_portal")?;
    let (csrf, username, _account_id, generation) = dash.portal.session(&session_id)?;
    let store = state.store()?;
    let customer = store.get_portal_customer(&username).ok().flatten()?;
    if customer.disabled_at.is_some() || customer.session_generation != generation {
        dash.portal.drop_session(&session_id);
        return None;
    }
    let account = store.get_account(&customer.account_id).ok().flatten()?;
    Some(Customer {
        username: customer.username,
        account_id: customer.account_id,
        csrf,
        suspended: account.status == AccountStatus::Suspended,
    })
}

/// Entry point from the dashboard dispatcher for every `/portal*`
/// path. Only called when the portal is enabled.
pub(crate) async fn handle_portal(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: Request,
) -> Response {
    let theme = req.theme();
    if state.store().is_none() {
        return unavailable_page(dash, theme);
    }
    if !PORTAL_ROUTES.contains(&(req.method.as_str(), req.path.as_str())) {
        return Response::html(
            404,
            page_shell(
                "Không tìm thấy trang",
                theme,
                "<main class=\"login-wrap\"><section class=\"card login-card\">\
                 <p class=\"brand\">Tunnello</p><h1>Trang này không tồn tại</h1>\
                 <p class=\"muted\">Đường dẫn có thể đã cũ.</p>\
                 <p><a class=\"btn primary\" href=\"/portal\">Về cổng khách hàng</a></p>\
                 </section></main>",
            ),
        );
    }
    // Public set is exactly signup/login (see is_public); the
    // root redirect and everything else resolve a session first.
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/portal") => {
            if current_customer(state, dash, &req).is_some() {
                Response::redirect("/portal/overview")
            } else {
                Response::redirect("/portal/login")
            }
        }
        ("GET", "/portal/register") if is_public(&req.method, &req.path) => {
            register_page(dash, theme, None)
        }
        ("POST", "/portal/register") => register_post(state, dash, &req, theme).await,
        ("GET", "/portal/login") => {
            if current_customer(state, dash, &req).is_some() {
                Response::redirect("/portal/overview")
            } else {
                login_page(dash, theme, None)
            }
        }
        ("POST", "/portal/login") => login_post(state, dash, &req, theme).await,
        _ => {
            let Some(customer) = current_customer(state, dash, &req) else {
                return Response::redirect("/portal/login");
            };
            if req.method == "POST" {
                let presented = req.form.get("csrf").map(|s| s.as_str()).unwrap_or("");
                if !ct_eq(presented, &customer.csrf) {
                    return Response::html(
                        403,
                        layout(
                            dash,
                            "Không thực hiện được",
                            "",
                            theme,
                            &customer,
                            "<section class=\"card narrow\"><h2>Phiên làm việc đã thay đổi</h2>\
                             <p>Yêu cầu thiếu mã xác nhận của phiên nên đã bị chặn để \
                             bảo vệ tài khoản của bạn. Hãy tải lại trang rồi thử lại.</p>\
                             <p><a class=\"btn primary\" href=\"/portal/overview\">Về Tổng quan</a></p></section>",
                        ),
                    );
                }
            }
            let resp = match (req.method.as_str(), req.path.as_str()) {
                ("POST", "/portal/logout") => {
                    if let Some(id) = req.cookie("tunnello_portal") {
                        dash.portal.drop_session(&id);
                    }
                    state.audit("portal_logout", None, "via=portal");
                    Response::redirect("/portal/login")
                        .with_header("Set-Cookie", cleared_portal_cookie(dash))
                }
                ("GET", "/portal/overview") => overview_page(state, dash, theme, &customer, None),
                ("GET", "/portal/tokens") => tokens_page(state, dash, theme, &customer, None),
                ("POST", "/portal/tokens/create") => {
                    token_create(state, dash, &req, theme, &customer)
                }
                ("POST", "/portal/tokens/revoke") => {
                    token_revoke(state, dash, &req, theme, &customer)
                }
                ("GET", "/portal/domains") => domains_page(state, dash, theme, &customer, None),
                ("POST", "/portal/domains/create") => {
                    domain_create(state, dash, &req, theme, &customer)
                }
                ("POST", "/portal/domains/verify") => {
                    domain_verify(state, dash, &req, theme, &customer).await
                }
                ("POST", "/portal/domains/revoke") => {
                    domain_revoke(state, dash, &req, theme, &customer)
                }
                ("GET", "/portal/quota") => quota_page(state, dash, theme, &customer),
                ("GET", "/portal/abuse") => abuse_page(dash, theme, &customer, None),
                ("POST", "/portal/abuse/report") => {
                    abuse_report(state, dash, &req, theme, &customer)
                }
                _ => Response::redirect("/portal/overview"),
            };
            if req.method == "POST" && req.path != "/portal/logout" {
                // Audit: route + status only, never form values,
                // username or account identity.
                state.audit(
                    "portal_action",
                    None,
                    &format!("route={} {} status={}", req.method, req.path, resp.status()),
                );
            }
            resp
        }
    }
}

async fn register_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
) -> Response {
    if !check_anon_csrf(req) {
        return register_page(
            dash,
            theme,
            Some((403, "Phiên đăng ký đã hết hạn. Hãy thử lại.".into())),
        );
    }
    if !PortalState::admit(
        &dash.portal.register_guard,
        req.peer.ip(),
        PORTAL_REGISTER_MAX_PER_HOUR,
        Duration::from_secs(3600),
    ) {
        state.audit("portal_register_rate_limited", None, "via=portal");
        return register_page(
            dash,
            theme,
            Some((
                429,
                "Đăng ký quá nhiều lần từ địa chỉ này. Hãy đợi một lúc rồi thử lại.".into(),
            )),
        )
        .with_header("Retry-After", "3600".to_string());
    }
    let username = req
        .form
        .get("username")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let password = req.form.get("password").cloned().unwrap_or_default();
    // Format errors reveal nothing about existing accounts.
    if !valid_username(&username) || username == crate::rbac::BOOTSTRAP_OWNER {
        return register_page(
            dash,
            theme,
            Some((
                400,
                "Tên đăng nhập cần 3–32 ký tự: chữ thường, số, dấu chấm, gạch dưới, gạch nối."
                    .into(),
            )),
        );
    }
    if password.chars().count() < PORTAL_MIN_PASSWORD_CHARS {
        return register_page(
            dash,
            theme,
            Some((
                400,
                format!("Mật khẩu cần ít nhất {PORTAL_MIN_PASSWORD_CHARS} ký tự."),
            )),
        );
    }
    // Hash BEFORE knowing whether the name is taken, through the
    // shared gate: duplicate and fresh signups cost the same work
    // and get the same answer below (anti-enumeration).
    let hash = match dash
        .argon2_gate()
        .run(move || hash_admin_password(&password))
        .await
    {
        Ok(Ok(hash)) => hash,
        Ok(Err(_)) => {
            return register_page(
                dash,
                theme,
                Some((400, "Mật khẩu chưa hợp lệ. Hãy thử mật khẩu khác.".into())),
            )
        }
        Err(Argon2Busy) => {
            state.audit("portal_register_argon2_busy", None, "via=portal");
            return register_page(
                dash,
                theme,
                Some((
                    429,
                    "Hệ thống đang bận. Hãy đợi vài giây rồi thử lại.".into(),
                )),
            )
            .with_header("Retry-After", "2".to_string());
        }
    };
    let Some(store) = state.store() else {
        return unavailable_page(dash, theme);
    };
    match store.create_portal_customer(
        &username,
        &hash,
        Some(PORTAL_ACCOUNT_MONTHLY_BYTES),
        Some(PORTAL_ACCOUNT_MAX_SESSIONS),
    ) {
        // Fresh or duplicate: identical page, no auto-login. A
        // duplicate keeps the original password; the legitimate
        // owner simply signs in.
        Ok(_) => login_page(
            dash,
            theme,
            Some((
                200,
                "Nếu thông tin hợp lệ, tài khoản đã sẵn sàng. Hãy đăng nhập bằng \
                 tên và mật khẩu bạn vừa chọn."
                    .into(),
            )),
        ),
        Err(_) => register_page(
            dash,
            theme,
            Some((
                500,
                "Chưa đăng ký được lúc này. Hãy thử lại sau ít phút.".into(),
            )),
        ),
    }
}

async fn login_post(
    state: &Arc<BrokerState>,
    dash: &Arc<DashboardState>,
    req: &Request,
    theme: &str,
) -> Response {
    if !check_anon_csrf(req) {
        return login_page(
            dash,
            theme,
            Some((403, "Phiên đăng nhập đã hết hạn. Hãy thử lại.".into())),
        );
    }
    let username = req
        .form
        .get("username")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if dash.portal.login_locked(req.peer.ip(), &username) {
        state.audit("portal_login_lockout", None, "via=portal");
        return login_page(
            dash,
            theme,
            Some((
                429,
                "Đăng nhập sai nhiều lần. Hãy đợi một lúc rồi thử lại.".into(),
            )),
        );
    }
    let password = req.form.get("password").cloned().unwrap_or_default();
    let customer = state
        .store()
        .and_then(|store| store.get_portal_customer(&username).ok().flatten())
        .filter(|c| c.disabled_at.is_none());
    let phc = customer
        .as_ref()
        .map(|c| c.password_hash.clone())
        .unwrap_or_else(|| dash.portal.dummy_hash.clone());
    let ok = match dash
        .argon2_gate()
        .run(move || verify_admin_password(&phc, &password))
        .await
    {
        Ok(ok) => ok,
        Err(Argon2Busy) => {
            state.audit("portal_login_argon2_busy", None, "via=portal");
            return login_page(
                dash,
                theme,
                Some((
                    429,
                    "Hệ thống đang bận xác thực đăng nhập. Hãy đợi vài giây rồi thử lại.".into(),
                )),
            )
            .with_header("Retry-After", "2".to_string());
        }
    };
    let Some(customer) = customer.filter(|_| ok) else {
        dash.portal.record_login_failure(req.peer.ip(), &username);
        return login_page(
            dash,
            theme,
            Some((
                401,
                "Mật khẩu chưa đúng, hoặc tên đăng nhập chưa đúng. Hãy thử lại.".into(),
            )),
        );
    };
    dash.portal.record_login_success(req.peer.ip(), &username);
    // Fixation-proof: any pre-login portal session id dies here.
    if let Some(old) = req.cookie("tunnello_portal") {
        dash.portal.drop_session(&old);
    }
    let session_id = dash
        .portal
        .mint_session(&customer, dash.session_ttl_secs() as i64);
    state.audit("portal_login", None, "via=portal");
    Response::redirect("/portal/overview")
        .with_header("Set-Cookie", portal_cookie(dash, &session_id))
}

fn own_tokens(state: &Arc<BrokerState>, customer: &Customer) -> Vec<TokenRecord> {
    state
        .store()
        .and_then(|store| {
            store
                .list_tokens_for_account(&customer.account_id, true)
                .ok()
        })
        .unwrap_or_default()
}

/// The tenant-isolation core: a token is visible/actionable only
/// when its stored `account_id` equals the session's account.
/// Other tenants' ids and nonexistent ids are indistinguishable.
fn own_token(state: &Arc<BrokerState>, customer: &Customer, token_id: &str) -> Option<TokenRecord> {
    let record = state.store()?.get_token(token_id).ok().flatten()?;
    (record.account_id.as_deref() == Some(customer.account_id.as_str())).then_some(record)
}

fn scope_label(record: &TokenRecord) -> String {
    record
        .scopes
        .iter()
        .map(|s| match s {
            TunnelKind::Http => "HTTP",
            TunnelKind::Tcp => "TCP",
        })
        .collect::<Vec<_>>()
        .join(" + ")
}

fn token_status_badge(record: &TokenRecord) -> &'static str {
    match record.status_at(now_unix_secs()) {
        "active" => "<span class=\"badge ok\">Đang hoạt động</span>",
        "expired" => "<span class=\"badge warn\">Hết hạn</span>",
        "suspended" => "<span class=\"badge danger\">Tài khoản bị khoá</span>",
        _ => "<span class=\"badge danger\">Đã thu hồi</span>",
    }
}

fn overview_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    customer: &Customer,
    notice: Option<(u16, String)>,
) -> Response {
    let tokens = own_tokens(state, customer);
    let active = tokens
        .iter()
        .filter(|r| r.status_at(now_unix_secs()) == "active")
        .count();
    let domains = state
        .store()
        .and_then(|s| s.list_domains_for_account(&customer.account_id, false).ok())
        .unwrap_or_default();
    let verified = domains.iter().filter(|d| d.routes()).count();
    let period = utc_period(now_unix_secs());
    let usage = state
        .store()
        .and_then(|s| s.account_usage(&customer.account_id, &period).ok())
        .unwrap_or_default();
    let account = state
        .store()
        .and_then(|s| s.get_account(&customer.account_id).ok().flatten());
    let cap = account.as_ref().and_then(|a| a.monthly_bytes);
    let content = format!(
        "{}{}\
         <div class=\"grid\">\
         <section class=\"card stat\"><p class=\"num\">{active}</p>\
         <p class=\"cap\">Token đang hoạt động</p>\
         <p class=\"muted small\">Tối đa {PORTAL_MAX_ACTIVE_TOKENS} token</p></section>\
         <section class=\"card stat\"><p class=\"num\">{verified}/{}</p>\
         <p class=\"cap\">Tên miền đã xác minh</p>\
         <p class=\"muted small\">Chỉ tên miền đã xác minh mới định tuyến</p></section>\
         <section class=\"card stat\"><p class=\"num\">{}</p>\
         <p class=\"cap\">Đã dùng tháng {period}</p>\
         <p class=\"muted small\">Hạn mức {}</p></section>\
         </div>\
         <section class=\"card\"><h2>Bắt đầu nhanh</h2>\
         <p class=\"muted\">Tạo token, lưu token một lần duy nhất, rồi chạy client \
         với token đó. Tên miền riêng gắn vào token HTTP và xác minh bằng DNS.</p>\
         <p><a class=\"btn primary\" href=\"/portal/tokens\">Tạo token</a> \
         <a class=\"btn\" href=\"/portal/domains\">Thêm tên miền</a> \
         <a class=\"btn\" href=\"/portal/quota\">Xem quota</a></p></section>",
        page_head(
            "Tổng quan",
            "Token, tên miền và quota của riêng tài khoản của bạn.",
            ""
        ),
        notice_html(&notice),
        domains.len(),
        fmt_bytes(usage.total()),
        fmt_opt_bytes(cap),
    );
    Response::html(
        notice_status(&notice),
        layout(dash, "Tổng quan", "overview", theme, customer, &content),
    )
}

fn tokens_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    customer: &Customer,
    notice: Option<(u16, String)>,
) -> Response {
    let tokens = own_tokens(state, customer);
    let list = if tokens.is_empty() {
        "<section class=\"card empty\"><h2>Chưa có token nào</h2>\
         <p class=\"muted\">Tạo token đầu tiên ở biểu mẫu bên dưới. Token chỉ hiện \
         một lần khi tạo; hãy lưu vào trình quản lý mật khẩu.</p></section>"
            .to_string()
    } else {
        let mut rows = String::new();
        for record in &tokens {
            let actions = if record.is_revoked() {
                "<span class=\"muted small\">Đã đóng</span>".to_string()
            } else {
                format!(
                    "<details class=\"confirm\"><summary>Thu hồi</summary>\
                     <form method=\"post\" action=\"/portal/tokens/revoke\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
                     <input type=\"hidden\" name=\"token_id\" value=\"{}\">\
                     <button class=\"btn danger\" type=\"submit\">Thu hồi ngay, đóng phiên</button>\
                     </form></details>",
                    customer.csrf,
                    esc(&record.id)
                )
            };
            rows.push_str(&format!(
                "<tr><td data-label=\"Slug\"><span><strong>{}</strong><br>\
                 <span class=\"muted small\" style=\"white-space:nowrap\">{}</span></span></td>\
                 <td data-label=\"Phạm vi\">{}</td>\
                 <td data-label=\"Trạng thái\">{}</td>\
                 <td data-label=\"Tạo lúc\">{}</td>\
                 <td data-label=\"Hành động\">{actions}</td></tr>",
                esc(record.slug.as_deref().unwrap_or("slug ngẫu nhiên")),
                esc(&record.id),
                esc(&scope_label(record)),
                token_status_badge(record),
                esc(&fmt_time(record.created_at.unwrap_or(0))),
            ));
        }
        format!(
            "<section class=\"card\"><div class=\"table-wrap\"><table>\
             <thead><tr><th>Slug</th><th>Phạm vi</th><th>Trạng thái</th>\
             <th>Tạo lúc</th><th>Hành động</th></tr></thead>\
             <tbody>{rows}</tbody></table></div></section>"
        )
    };
    let form = if customer.suspended {
        String::new()
    } else {
        format!(
            "<section class=\"card\"><h2>Tạo token mới</h2>\
             <p class=\"muted\">Phạm vi quyết định loại tunnel token được mở. \
             Mỗi token tối đa {PORTAL_TOKEN_MAX_SESSIONS} phiên đồng thời; \
             tài khoản tối đa {PORTAL_MAX_ACTIVE_TOKENS} token đang hoạt động.</p>\
             <form method=\"post\" action=\"/portal/tokens/create\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <div class=\"form-grid\">\
             <div><label for=\"slug\">Slug cố định (không bắt buộc)</label>\
             <input id=\"slug\" name=\"slug\" type=\"text\" maxlength=\"63\" \
             autocomplete=\"off\" autocapitalize=\"none\" spellcheck=\"false\" \
             placeholder=\"shop-cua-toi\">\
             <p class=\"help\">Để trống để nhận slug ngẫu nhiên. Slug đã có người dùng sẽ bị từ chối.</p></div>\
             <div><label>Phạm vi</label>\
             <label class=\"check\"><input type=\"checkbox\" name=\"scope_http\" checked> HTTP (web)</label>\
             <label class=\"check\"><input type=\"checkbox\" name=\"scope_tcp\"> TCP (cổng thô)</label>\
             </div></div>\
             <button class=\"btn primary\" type=\"submit\">Tạo token</button></form></section>",
            customer.csrf
        )
    };
    let content = format!(
        "{}{}{list}{form}",
        page_head(
            "Token của tôi",
            "Chỉ token của tài khoản của bạn. Thu hồi đóng phiên đang chạy ngay.",
            ""
        ),
        notice_html(&notice),
    );
    Response::html(
        notice_status(&notice),
        layout(dash, "Token của tôi", "tokens", theme, customer, &content),
    )
}

fn token_create(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    if customer.suspended {
        return tokens_page(
            state,
            dash,
            theme,
            customer,
            Some((
                403,
                "Tài khoản đang bị khoá nên chưa tạo được token.".into(),
            )),
        );
    }
    let mut scopes = Vec::new();
    if req.form.contains_key("scope_http") {
        scopes.push(TunnelKind::Http);
    }
    if req.form.contains_key("scope_tcp") {
        scopes.push(TunnelKind::Tcp);
    }
    if scopes.is_empty() {
        return tokens_page(
            state,
            dash,
            theme,
            customer,
            Some((400, "Hãy chọn ít nhất một phạm vi (HTTP hoặc TCP).".into())),
        );
    }
    // Count + create under one lock: concurrent creates must not
    // race past the active-token cap (lab.5 pentest).
    let _create_guard = dash.portal.token_create_lock.lock().unwrap();
    let active = state
        .store()
        .and_then(|s| s.count_active_tokens_for_account(&customer.account_id).ok())
        .unwrap_or(i64::MAX);
    if active >= PORTAL_MAX_ACTIVE_TOKENS {
        return tokens_page(
            state,
            dash,
            theme,
            customer,
            Some((
                409,
                format!(
                    "Đã đạt tối đa {PORTAL_MAX_ACTIVE_TOKENS} token đang hoạt động. \
                     Hãy thu hồi token không dùng trước."
                ),
            )),
        );
    }
    let slug = req
        .form
        .get("slug")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let new = NewToken {
        tenant: Some(format!("portal:{}", customer.username)),
        slug,
        scopes,
        limits: Limits {
            monthly_bytes: Some(PORTAL_ACCOUNT_MONTHLY_BYTES),
            ..NewToken::default().limits
        },
        max_sessions: Some(PORTAL_TOKEN_MAX_SESSIONS),
        expires_at: None,
        account_id: Some(customer.account_id.clone()),
        created_by: Some(format!("portal:{}", customer.username)),
    };
    match state.create_token_dashboard(new) {
        Ok((record, token)) => {
            let content = format!(
                "{}\
                 <section class=\"card narrow\">\
                 <p class=\"alert warn\" role=\"alert\" \
                 style=\"background:var(--warn-bg);color:var(--warn)\">\
                 Token dưới đây chỉ hiện <strong>một lần duy nhất</strong>. Sao chép ngay \
                 và lưu vào trình quản lý mật khẩu; rời trang này là không xem lại được.</p>\
                 <label for=\"token_once\">Token cho {}</label>\
                 <input id=\"token_once\" class=\"token-once\" type=\"text\" readonly \
                 value=\"{}\" autocomplete=\"off\">\
                 <p class=\"muted small\">Mã token: {} · phạm vi {}</p>\
                 <p><a class=\"btn primary\" href=\"/portal/tokens\">Đã lưu, về danh sách token</a></p>\
                 </section>",
                page_head("Đã tạo token", "Lưu token ngay bây giờ.", ""),
                esc(record.slug.as_deref().unwrap_or("slug ngẫu nhiên")),
                esc(token.as_str()),
                esc(&record.id),
                esc(&scope_label(&record)),
            );
            Response::html(
                200,
                layout(dash, "Đã tạo token", "tokens", theme, customer, &content),
            )
        }
        Err(e) => tokens_page(
            state,
            dash,
            theme,
            customer,
            Some((
                400,
                format!("Chưa tạo được token: {e}. Hãy kiểm tra lại slug/phạm vi rồi thử lại."),
            )),
        ),
    }
}

fn token_revoke(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let id = req.form.get("token_id").cloned().unwrap_or_default();
    // Uniform 404: another tenant's token and a nonexistent id look
    // exactly the same, and nothing is revoked either way.
    let Some(record) = own_token(state, customer, &id).filter(|r| !r.is_revoked()) else {
        return tokens_page(
            state,
            dash,
            theme,
            customer,
            Some((
                404,
                "Không tìm thấy token này trong tài khoản của bạn.".into(),
            )),
        );
    };
    if state.revoke_token_by_id(&record.id) {
        tokens_page(
            state,
            dash,
            theme,
            customer,
            Some((
                200,
                "Đã thu hồi token và đóng các phiên đang dùng token đó.".into(),
            )),
        )
    } else {
        tokens_page(
            state,
            dash,
            theme,
            customer,
            Some((
                404,
                "Không tìm thấy token này trong tài khoản của bạn.".into(),
            )),
        )
    }
}

fn domain_status_badge(domain: &crate::CustomDomain) -> &'static str {
    if domain.is_revoked() {
        "<span class=\"badge danger\">Đã thu hồi</span>"
    } else {
        match domain.status {
            crate::DomainStatus::Verified => "<span class=\"badge ok\">Đã xác minh</span>",
            crate::DomainStatus::Pending => "<span class=\"badge warn\">Chờ xác minh</span>",
            crate::DomainStatus::Failed => "<span class=\"badge danger\">Xác minh lỗi</span>",
        }
    }
}

fn domains_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    customer: &Customer,
    notice: Option<(u16, String)>,
) -> Response {
    let domains = state
        .store()
        .and_then(|s| s.list_domains_for_account(&customer.account_id, true).ok())
        .unwrap_or_default();
    let http_tokens: Vec<TokenRecord> = own_tokens(state, customer)
        .into_iter()
        .filter(|r| r.scopes.contains(&TunnelKind::Http) && !r.is_revoked())
        .collect();
    let list = if domains.is_empty() {
        "<section class=\"card empty\"><h2>Chưa có tên miền riêng nào</h2>\
         <p class=\"muted\">Thêm tên miền của bạn ở biểu mẫu bên dưới, đăng bản ghi \
         DNS xác minh sở hữu, rồi bấm Xác minh. Chỉ tên miền đã xác minh mới \
         định tuyến tới tunnel của bạn.</p></section>"
            .to_string()
    } else {
        let mut rows = String::new();
        for domain in &domains {
            let (rec_name, rec_type, rec_value) =
                domain.verification_record(state.base_domain.as_str());
            let proof = if domain.is_revoked() {
                "<span class=\"muted small\">Đã đóng định tuyến</span>".to_string()
            } else {
                format!(
                    "<span class=\"small\" style=\"word-break:break-all\">{} <code>{}</code><br>→ <code>{}</code></span>",
                    rec_type,
                    esc(&rec_name),
                    esc(&rec_value)
                )
            };
            let last_error = domain
                .last_error
                .as_deref()
                .map(|e| {
                    format!(
                        "<br><span class=\"muted small\">Lỗi gần nhất: {}</span>",
                        esc(e)
                    )
                })
                .unwrap_or_default();
            let actions = if domain.is_revoked() {
                "<span class=\"muted small\">Đã đóng</span>".to_string()
            } else {
                let verify_label = if domain.status == crate::DomainStatus::Verified {
                    "Kiểm tra lại"
                } else {
                    "Xác minh"
                };
                format!(
                    "<div class=\"row-actions\">\
                     <form method=\"post\" action=\"/portal/domains/verify\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"token_id\" value=\"{tid}\">\
                     <input type=\"hidden\" name=\"domain\" value=\"{dom}\">\
                     <button class=\"btn\" type=\"submit\">{verify_label}</button></form>\
                     <details class=\"confirm\"><summary>Thu hồi</summary>\
                     <form method=\"post\" action=\"/portal/domains/revoke\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"token_id\" value=\"{tid}\">\
                     <input type=\"hidden\" name=\"domain\" value=\"{dom}\">\
                     <button class=\"btn danger\" type=\"submit\">Thu hồi ngay, đóng định tuyến</button>\
                     </form></details></div>",
                    csrf = customer.csrf,
                    tid = esc(&domain.token_id),
                    dom = esc(&domain.domain),
                )
            };
            rows.push_str(&format!(
                "<tr><td data-label=\"Tên miền\"><span><strong>{}</strong><br>\
                 <span class=\"muted small\" style=\"white-space:nowrap\">token {}</span></span></td>\
                 <td data-label=\"Trạng thái\">{}<br><span class=\"muted small\">{}</span>{}</td>\
                 <td data-label=\"Bản ghi xác minh\">{}</td>\
                 <td data-label=\"Hành động\">{}</td></tr>",
                esc(&domain.domain),
                esc(&domain.token_id),
                domain_status_badge(domain),
                if domain.routes() {
                    "Đang định tuyến"
                } else {
                    "Chưa định tuyến"
                },
                last_error,
                proof,
                actions
            ));
        }
        format!(
            "<section class=\"card\"><div class=\"table-wrap\"><table>\
             <thead><tr><th>Tên miền</th><th>Trạng thái</th>\
             <th>Bản ghi xác minh</th><th>Hành động</th></tr></thead>\
             <tbody>{rows}</tbody></table></div>\
             <p class=\"muted small\">Giữ bản ghi xác minh trên DNS: kiểm tra lại mà \
             bản ghi đã bị gỡ thì tên miền bị hạ xuống lỗi và đóng định tuyến.</p></section>"
        )
    };
    let form = if customer.suspended {
        String::new()
    } else if http_tokens.is_empty() {
        "<section class=\"card empty\"><h2>Chưa có token HTTP nào</h2>\
         <p class=\"muted\">Tên miền riêng chỉ gắn được vào token có phạm vi HTTP \
         của bạn. Hãy tạo token trước.</p>\
         <p><a class=\"btn primary\" href=\"/portal/tokens\">Tạo token</a></p></section>"
            .to_string()
    } else {
        let mut options = String::new();
        for record in &http_tokens {
            options.push_str(&format!(
                "<option value=\"{}\">{} ({})</option>",
                esc(&record.id),
                esc(record.slug.as_deref().unwrap_or("slug ngẫu nhiên")),
                esc(&record.id)
            ));
        }
        format!(
            "<section class=\"card\"><h2>Thêm tên miền riêng</h2>\
             <p class=\"muted\">Sau khi thêm, đăng bản ghi TXT hoặc CNAME hiện trong \
             danh sách để chứng minh sở hữu, rồi bấm Xác minh.</p>\
             <form method=\"post\" action=\"/portal/domains/create\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <div class=\"form-grid\">\
             <div><label for=\"domain\">Tên miền của bạn</label>\
             <input id=\"domain\" name=\"domain\" type=\"text\" maxlength=\"253\" \
             autocomplete=\"off\" autocapitalize=\"none\" spellcheck=\"false\" \
             placeholder=\"shop.example.com\" required>\
             <p class=\"help\">Tên miền đầy đủ, không có https:// hay cổng.</p></div>\
             <div><label for=\"domain_token\">Token sở hữu</label>\
             <select id=\"domain_token\" name=\"token_id\" required>{options}</select>\
             <p class=\"help\">Chỉ tunnel của token này nhận lưu lượng của tên miền.</p></div>\
             <div><label for=\"domain_method\">Cách xác minh</label>\
             <select id=\"domain_method\" name=\"method\">\
             <option value=\"txt\">Bản ghi TXT</option>\
             <option value=\"cname\">Bản ghi CNAME</option></select>\
             <p class=\"help\">Cả hai đều đặt tại _tunnello-verify của tên miền.</p></div>\
             </div>\
             <button class=\"btn primary\" type=\"submit\">Thêm tên miền</button></form></section>",
            customer.csrf
        )
    };
    let content = format!(
        "{}{}{list}{form}",
        page_head(
            "Tên miền riêng",
            "Tên miền của bạn, xác minh sở hữu bằng DNS, chỉ định tuyến khi đã xác minh.",
            ""
        ),
        notice_html(&notice),
    );
    Response::html(
        notice_status(&notice),
        layout(dash, "Tên miền riêng", "domains", theme, customer, &content),
    )
}

fn domain_fields(req: &Request) -> (String, String) {
    (
        req.form.get("token_id").cloned().unwrap_or_default(),
        req.form
            .get("domain")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default(),
    )
}

fn domain_create(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    if customer.suspended {
        return domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                403,
                "Tài khoản đang bị khoá nên chưa thêm được tên miền.".into(),
            )),
        );
    }
    let (token_id, domain) = domain_fields(req);
    // Own-token gate first, uniform 404 (see own_token).
    if own_token(state, customer, &token_id)
        .filter(|r| !r.is_revoked())
        .is_none()
    {
        return domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                404,
                "Không tìm thấy token này trong tài khoản của bạn.".into(),
            )),
        );
    }
    let method = crate::VerificationMethod::parse(
        req.form.get("method").map(|s| s.as_str()).unwrap_or("txt"),
    )
    .unwrap_or(crate::VerificationMethod::Txt);
    match state.register_domain(&token_id, &domain, method) {
        Ok(row) => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                200,
                format!(
                    "Đã thêm {} ở trạng thái chờ xác minh. Hãy đăng bản ghi {} trong danh sách rồi bấm Xác minh.",
                    row.domain,
                    method.as_str().to_ascii_uppercase()
                ),
            )),
        ),
        Err(e) => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((400, format!("Chưa thêm được tên miền: {e}"))),
        ),
    }
}

async fn domain_verify(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let (token_id, domain) = domain_fields(req);
    if own_token(state, customer, &token_id).is_none() {
        return domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                404,
                "Không tìm thấy token này trong tài khoản của bạn.".into(),
            )),
        );
    }
    if !PortalState::admit(
        &dash.portal.verify_guard,
        customer.username.clone(),
        PORTAL_DOMAIN_VERIFY_MAX_PER_HOUR,
        Duration::from_secs(3600),
    ) {
        return domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                429,
                "Kiểm tra tên miền quá nhiều lần trong giờ này. Hãy đợi DNS lan truyền rồi thử lại sau."
                    .into(),
            )),
        )
        .with_header("Retry-After", "3600".to_string());
    }
    let blocking_state = state.clone();
    let result =
        tokio::task::spawn_blocking(move || blocking_state.verify_domain(&token_id, &domain)).await;
    match result {
        Ok(Ok(row)) if row.status == crate::DomainStatus::Verified => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                200,
                format!(
                    "Đã xác minh {}. Tên miền này giờ định tuyến tới tunnel của bạn khi client đang kết nối.",
                    row.domain
                ),
            )),
        ),
        Ok(Ok(row)) => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                400,
                format!(
                    "Chưa xác minh được {} ({}). Hãy kiểm tra bản ghi DNS đã đăng đúng và đã lan truyền, rồi thử lại.",
                    row.domain,
                    row.last_error.as_deref().unwrap_or("dns_mismatch")
                ),
            )),
        ),
        Ok(Err(_)) => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                404,
                "Không tìm thấy tên miền này trong tài khoản của bạn.".into(),
            )),
        ),
        Err(_) => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((500, "Kiểm tra DNS bị gián đoạn. Hãy thử lại.".into())),
        ),
    }
}

fn domain_revoke(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    let (token_id, domain) = domain_fields(req);
    if own_token(state, customer, &token_id).is_none() {
        return domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                404,
                "Không tìm thấy token này trong tài khoản của bạn.".into(),
            )),
        );
    }
    match state.revoke_domain(&token_id, &domain) {
        Ok(true) => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((200, "Đã thu hồi tên miền và đóng định tuyến ngay.".into())),
        ),
        _ => domains_page(
            state,
            dash,
            theme,
            customer,
            Some((
                404,
                "Không tìm thấy tên miền đang hoạt động này trong tài khoản của bạn.".into(),
            )),
        ),
    }
}

fn quota_page(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    theme: &str,
    customer: &Customer,
) -> Response {
    let period = utc_period(now_unix_secs());
    let store = state.store();
    let usage = store
        .and_then(|s| s.account_usage(&customer.account_id, &period).ok())
        .unwrap_or_default();
    let account = store.and_then(|s| s.get_account(&customer.account_id).ok().flatten());
    let cap = account.as_ref().and_then(|a| a.monthly_bytes);
    let pct = match cap {
        Some(cap) if cap > 0 => {
            format!(
                "{:.1}%",
                (usage.total() as f64 / cap as f64 * 100.0).min(999.9)
            )
        }
        _ => "—".to_string(),
    };
    let tokens = own_tokens(state, customer);
    let mut rows = String::new();
    for record in &tokens {
        let u = store
            .and_then(|s| s.usage(&record.id, &period).ok())
            .unwrap_or_default();
        rows.push_str(&format!(
            "<tr><td data-label=\"Slug\"><span><strong>{}</strong><br>\
             <span class=\"muted small\" style=\"white-space:nowrap\">{}</span></span></td>\
             <td data-label=\"Trạng thái\">{}</td>\
             <td data-label=\"Vào\" class=\"num\">{}</td>\
             <td data-label=\"Ra\" class=\"num\">{}</td>\
             <td data-label=\"Tổng\" class=\"num\"><strong>{}</strong></td></tr>",
            esc(record.slug.as_deref().unwrap_or("slug ngẫu nhiên")),
            esc(&record.id),
            token_status_badge(record),
            fmt_bytes(u.bytes_in),
            fmt_bytes(u.bytes_out),
            fmt_bytes(u.total()),
        ));
    }
    let table = if tokens.is_empty() {
        "<section class=\"card empty\"><h2>Chưa có token nào</h2>\
         <p class=\"muted\">Quota theo token sẽ hiện tại đây sau khi bạn tạo token.</p>\
         <p><a class=\"btn primary\" href=\"/portal/tokens\">Tạo token</a></p></section>"
            .to_string()
    } else {
        format!(
            "<section class=\"card\"><h2>Theo token, tháng {period}</h2>\
             <div class=\"table-wrap\"><table>\
             <thead><tr><th>Slug</th><th>Trạng thái</th>\
             <th class=\"num\">Vào</th><th class=\"num\">Ra</th><th class=\"num\">Tổng</th></tr></thead>\
             <tbody>{rows}</tbody></table></div></section>"
        )
    };
    let content = format!(
        "{}\
         <div class=\"grid\">\
         <section class=\"card stat\"><p class=\"num\">{}</p>\
         <p class=\"cap\">Đã dùng tháng {period}</p>\
         <p class=\"muted small\">Vào {} · Ra {}</p></section>\
         <section class=\"card stat\"><p class=\"num\">{}</p>\
         <p class=\"cap\">Hạn mức tháng của tài khoản</p>\
         <p class=\"muted small\">Đã dùng {pct} hạn mức</p></section>\
         <section class=\"card stat\"><p class=\"num\">{}</p>\
         <p class=\"cap\">Phiên đồng thời tối đa</p>\
         <p class=\"muted small\">Mỗi token tối đa {PORTAL_TOKEN_MAX_SESSIONS} phiên</p></section>\
         </div>{table}\
         <p class=\"muted small\">Hạn mức staging cố định, chưa phải gói cước. \
         Đạt hạn mức thì tunnel ngừng truyền dữ liệu tới đầu tháng sau (UTC).</p>",
        page_head(
            "Quota của tôi",
            "Lưu lượng tháng này của riêng tài khoản của bạn (UTC).",
            ""
        ),
        fmt_bytes(usage.total()),
        fmt_bytes(usage.bytes_in),
        fmt_bytes(usage.bytes_out),
        fmt_opt_bytes(cap),
        account
            .as_ref()
            .and_then(|a| a.max_sessions)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "Không giới hạn".into()),
    );
    Response::html(
        200,
        layout(dash, "Quota của tôi", "quota", theme, customer, &content),
    )
}

fn abuse_page(
    dash: &DashboardState,
    theme: &str,
    customer: &Customer,
    notice: Option<(u16, String)>,
) -> Response {
    let mut categories = String::new();
    for code in REASON_CODES {
        categories.push_str(&format!("<option value=\"{code}\">{code}</option>"));
    }
    let content = format!(
        "{}{}\
         <section class=\"card narrow\"><h2>Gửi báo cáo lạm dụng</h2>\
         <p class=\"muted\">Báo slug, tên miền hoặc token đang bị lạm dụng \
         (lừa đảo, spam, mã độc…). Báo cáo vào hàng đợi của nhà vận hành; \
         danh tính người báo không được lưu cùng báo cáo. Tối đa \
         {PORTAL_ABUSE_MAX_PER_DAY} báo cáo/ngày cho mỗi tài khoản.</p>\
         <form method=\"post\" action=\"/portal/abuse/report\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <label for=\"target_kind\">Loại đối tượng</label>\
         <select id=\"target_kind\" name=\"target_kind\">\
         <option value=\"slug\">Slug</option>\
         <option value=\"domain\">Tên miền</option>\
         <option value=\"token\">Mã token (tok-…)</option></select>\
         <label for=\"target_ref\">Đối tượng bị báo cáo</label>\
         <input id=\"target_ref\" name=\"target_ref\" type=\"text\" maxlength=\"253\" \
         autocomplete=\"off\" autocapitalize=\"none\" spellcheck=\"false\" required>\
         <p class=\"help\">Ví dụ: slug-cua-ke-xau hoặc shop.example.com. Không dán token bí mật.</p>\
         <label for=\"category\">Loại lạm dụng</label>\
         <select id=\"category\" name=\"category\">{categories}</select>\
         <label for=\"detail\">Mô tả ngắn (không bắt buộc)</label>\
         <input id=\"detail\" name=\"detail\" type=\"text\" maxlength=\"500\" \
         autocomplete=\"off\">\
         <p class=\"help\">Tối đa 500 ký tự; hệ thống tự che token/IP nếu lỡ dán vào.</p>\
         <button class=\"btn primary\" type=\"submit\">Gửi báo cáo</button></form></section>",
        page_head(
            "Báo cáo lạm dụng",
            "Giúp nhà vận hành gỡ nội dung xấu khỏi hệ thống.",
            ""
        ),
        notice_html(&notice),
        customer.csrf
    );
    Response::html(
        notice_status(&notice),
        layout(dash, "Báo cáo lạm dụng", "abuse", theme, customer, &content),
    )
}

fn abuse_report(
    state: &Arc<BrokerState>,
    dash: &DashboardState,
    req: &Request,
    theme: &str,
    customer: &Customer,
) -> Response {
    if !PortalState::admit(
        &dash.portal.abuse_guard,
        customer.username.clone(),
        PORTAL_ABUSE_MAX_PER_DAY,
        Duration::from_secs(86_400),
    ) {
        return abuse_page(
            dash,
            theme,
            customer,
            Some((
                429,
                format!(
                    "Đã đạt tối đa {PORTAL_ABUSE_MAX_PER_DAY} báo cáo trong ngày. \
                     Hãy thử lại vào ngày mai."
                ),
            )),
        );
    }
    let kind = ReportTargetKind::parse(
        req.form
            .get("target_kind")
            .map(|s| s.as_str())
            .unwrap_or("slug"),
    )
    .filter(|k| *k != ReportTargetKind::Account)
    .unwrap_or(ReportTargetKind::Slug);
    let target = req.form.get("target_ref").cloned().unwrap_or_default();
    let category = req
        .form
        .get("category")
        .map(|s| s.as_str())
        .unwrap_or("other");
    let detail = req.form.get("detail").cloned().unwrap_or_default();
    let Some(store) = state.store() else {
        return unavailable_page(dash, theme);
    };
    match store.create_abuse_report(kind, &target, category, &detail) {
        Ok(report) => abuse_page(
            dash,
            theme,
            customer,
            Some((
                200,
                format!(
                    "Đã nhận báo cáo {} và chuyển tới nhà vận hành. Cảm ơn bạn.",
                    report.id
                ),
            )),
        ),
        Err(_) => abuse_page(
            dash,
            theme,
            customer,
            Some((
                400,
                "Chưa gửi được báo cáo: hãy kiểm tra đối tượng và loại lạm dụng rồi thử lại."
                    .into(),
            )),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portal_route_table_is_unique_and_public_set_is_minimal() {
        let mut seen = std::collections::HashSet::new();
        for (method, path) in PORTAL_ROUTES {
            assert!(seen.insert((method, path)), "dup {method} {path}");
            assert!(path.starts_with("/portal"), "{path}");
        }
        assert_eq!(PORTAL_ROUTES.len(), 17);
        // Only signup/login are public; everything else needs a
        // session, and no portal route is an admin route.
        for (method, path) in PORTAL_ROUTES {
            if is_public(method, path) {
                assert!(matches!(*path, "/portal/register" | "/portal/login"));
            }
        }
        assert!(!is_public("GET", "/portal/overview"));
        assert!(!is_public("POST", "/portal/tokens/create"));
    }

    #[test]
    fn login_lockout_applies_per_username_across_addresses() {
        let portal = PortalState::new(LoginPolicy::default());
        let ip_a: IpAddr = "192.0.2.1".parse().unwrap();
        let ip_b: IpAddr = "192.0.2.2".parse().unwrap();
        for _ in 0..5 {
            portal.record_login_failure(ip_a, "khach-a");
        }
        // Locked for the targeted username from any address…
        assert!(portal.login_locked(ip_b, "khach-a"));
        // …but a different username from a fresh address is not.
        assert!(!portal.login_locked(ip_b, "khach-b"));
        // Success clears both guards.
        portal.record_login_success(ip_a, "khach-a");
        assert!(!portal.login_locked(ip_a, "khach-a"));
    }

    #[test]
    fn sliding_window_admission_is_bounded() {
        let guard: Mutex<HashMap<String, Vec<Instant>>> = Mutex::new(HashMap::new());
        for _ in 0..3 {
            assert!(PortalState::admit(
                &guard,
                "k".to_string(),
                3,
                Duration::from_secs(60)
            ));
        }
        assert!(!PortalState::admit(
            &guard,
            "k".to_string(),
            3,
            Duration::from_secs(60)
        ));
        assert!(PortalState::admit(
            &guard,
            "other".to_string(),
            3,
            Duration::from_secs(60)
        ));
    }
}
