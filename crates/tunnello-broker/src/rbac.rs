//! Role-based access control for the embedded dashboard/API (Wave 6
//! Track B). Four roles, strictly ordered:
//!
//! `viewer` (read-only) < `operator` (day-to-day tunnel operations on
//! tokens they created) < `admin` (accounts, takedown, managing
//! operator/viewer users) < `owner` (everything, incl. admin/owner
//! users).
//!
//! Enforcement is server-side on **every** route: [`ROUTE_POLICY`] is
//! the single source of truth the dashboard dispatcher consults before
//! running any handler, and `docs/rbac.md` mirrors it. A role is only
//! ever taken from the server-side session (re-validated against the
//! store on each request for database users) — never from a form
//! field, query parameter, cookie value or header, so a client cannot
//! raise its own role by adding `role=owner` to a request.
//!
//! The bootstrap admin password (`--admin-password-file`) is the
//! `owner` account (username `owner`); it exists with or without the
//! SQLite store so an operator can never lock themselves out.
//! Additional users live in the store (`dashboard_users`, schema v5)
//! and therefore need `--db`.

use serde::Serialize;

/// Dashboard role. Ordering is the privilege order; comparisons use
/// `>=` ("at least operator" etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Operator,
    Admin,
    Owner,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Admin => "admin",
            Role::Owner => "owner",
        }
    }

    /// Exact lowercase names only; anything else is refused rather
    /// than guessed (fail-closed on a hand-edited database row).
    pub fn parse(raw: &str) -> Option<Role> {
        match raw {
            "viewer" => Some(Role::Viewer),
            "operator" => Some(Role::Operator),
            "admin" => Some(Role::Admin),
            "owner" => Some(Role::Owner),
            _ => None,
        }
    }

    pub fn at_least(&self, required: Role) -> bool {
        *self >= required
    }
}

/// Who is acting, as established by the server-side session. Carried
/// into audit rows (`actor` / `actor_role` columns).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    pub username: String,
    pub role: Role,
}

/// Username of the bootstrap owner (password-file account). Reserved:
/// a database user may not take this name, so audit rows and sessions
/// can never confuse the two.
pub const BOOTSTRAP_OWNER: &str = "owner";

/// Valid dashboard usernames: 3..=32 chars of `[a-z0-9._-]`, starting
/// with a letter or digit. The tight charset keeps usernames safe in
/// audit rows, logs and HTML without escaping surprises, and makes
/// the reserved-name check exact.
pub fn valid_username(raw: &str) -> bool {
    (3..=32).contains(&raw.len())
        && raw
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && raw.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// One row of the route × role matrix. `required: None` means the
/// route is public (health probes, login); `Some(role)` means a live
/// session whose role is at least `role`. `/metrics` is listed as
/// viewer but the dispatcher additionally allows unauthenticated
/// loopback scrapes, exactly as before RBAC.
#[derive(Debug, Clone, Copy)]
pub struct RoutePolicy {
    pub method: &'static str,
    pub path: &'static str,
    pub required: Option<Role>,
}

const fn route(method: &'static str, path: &'static str, required: Option<Role>) -> RoutePolicy {
    RoutePolicy {
        method,
        path,
        required,
    }
}

/// The full dashboard/API surface. The dispatcher refuses (403 +
/// `rbac_denied` audit) any authenticated request below the required
/// role, and any route not listed here falls through to 404/405
/// without running a handler. Ownership rules on top of this matrix
/// (operator may only modify tokens they created) live in
/// [`can_modify_token`]; user-management rules in
/// [`can_manage_user`].
pub const ROUTE_POLICY: &[RoutePolicy] = &[
    // Public: probes + login.
    route("GET", "/healthz", None),
    route("GET", "/readyz", None),
    route("GET", "/login", None),
    route("POST", "/login", None),
    // Basic OIDC SSO + TOTP MFA step (Wave 6 lane C): public like
    // /login because they run before/without a full session; each
    // handler enforces its own state/binding/CSRF checks.
    route("GET", "/login/oidc", None),
    route("GET", "/login/oidc/callback", None),
    route("GET", "/login/mfa", None),
    route("POST", "/login/mfa", None),
    // Any authenticated role (viewer+). `/metrics` also allows
    // unauthenticated loopback (see dispatcher).
    route("GET", "/metrics", Some(Role::Viewer)),
    route("GET", "/", Some(Role::Viewer)),
    route("GET", "/overview", Some(Role::Viewer)),
    route("GET", "/tunnels", Some(Role::Viewer)),
    route("GET", "/tokens", Some(Role::Viewer)),
    route("GET", "/domains", Some(Role::Viewer)),
    route("GET", "/quota", Some(Role::Viewer)),
    route("GET", "/abuse", Some(Role::Viewer)),
    route("GET", "/logs", Some(Role::Viewer)),
    // Self-service: every role may log out and change its *own*
    // password (current password required; see handler).
    route("POST", "/logout", Some(Role::Viewer)),
    // Owner revokes all accounts' sessions; other roles only their
    // own (enforced in the handler).
    route("POST", "/logout-all", Some(Role::Viewer)),
    route("POST", "/password/change", Some(Role::Viewer)),
    // Operator+: day-to-day tunnel operations. Revoke/rotate/quota
    // and domain revoke additionally require token ownership for
    // operators (admin+ unrestricted) — see `can_modify_token`.
    route("POST", "/tokens/create", Some(Role::Operator)),
    route("POST", "/tokens/revoke", Some(Role::Operator)),
    route("POST", "/tokens/rotate", Some(Role::Operator)),
    route("POST", "/domains/create", Some(Role::Operator)),
    route("POST", "/domains/verify", Some(Role::Operator)),
    route("POST", "/domains/revoke", Some(Role::Operator)),
    route("POST", "/domains/acme-begin", Some(Role::Operator)),
    route("POST", "/domains/acme-complete", Some(Role::Operator)),
    route("POST", "/quota/set", Some(Role::Operator)),
    route("POST", "/abuse/report", Some(Role::Operator)),
    route("POST", "/abuse/dismiss", Some(Role::Operator)),
    // Admin+: hosted accounts, takedown, user management (bounded
    // by `can_manage_user`: admins only manage operator/viewer).
    route("POST", "/accounts/create", Some(Role::Admin)),
    route("POST", "/accounts/suspend", Some(Role::Admin)),
    route("POST", "/accounts/reactivate", Some(Role::Admin)),
    route("POST", "/abuse/takedown", Some(Role::Admin)),
    route("POST", "/users/create", Some(Role::Admin)),
    route("POST", "/users/role", Some(Role::Admin)),
    route("POST", "/users/disable", Some(Role::Admin)),
    route("POST", "/users/password", Some(Role::Admin)),
];

/// Required role for a route: `Some(None)` = public,
/// `Some(Some(role))` = at least `role`, `None` = no such route.
pub fn required_role(method: &str, path: &str) -> Option<Option<Role>> {
    ROUTE_POLICY
        .iter()
        .find(|r| r.method == method && r.path == path)
        .map(|r| r.required)
}

/// May `actor` modify (revoke/rotate/quota/domain-revoke) a token
/// created by `created_by`? Admin and owner may modify any token.
/// An operator may modify only tokens they created themselves;
/// legacy/CLI tokens (`created_by: None`) and tokens created by
/// someone else — including the owner — are off limits to operators.
/// This is the IDOR guard: knowing a token id is not enough.
pub fn can_modify_token(actor: &Actor, created_by: Option<&str>) -> bool {
    actor.role.at_least(Role::Admin)
        || (actor.role == Role::Operator && created_by == Some(actor.username.as_str()))
}

/// May `actor` create a user with `new_role`, or change/disable/
/// reset-password a user who currently has `target_role` and would
/// end up with `new_role` (pass the same role for disable/reset)?
/// Only the owner manages admin/owner accounts or grants those
/// roles; an admin manages operator/viewer accounts only. Nobody
/// manages their own account through the user-management routes
/// (self-service is `/password/change`), and the bootstrap owner
/// account is not a database user at all.
pub fn can_manage_user(
    actor: &Actor,
    target_username: &str,
    target_role: Role,
    new_role: Role,
) -> bool {
    if actor.username == target_username || target_username == BOOTSTRAP_OWNER {
        return false;
    }
    match actor.role {
        Role::Owner => true,
        Role::Admin => target_role <= Role::Operator && new_role <= Role::Operator,
        Role::Operator | Role::Viewer => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(username: &str, role: Role) -> Actor {
        Actor {
            username: username.into(),
            role,
        }
    }

    #[test]
    fn role_order_and_parse_are_fail_closed() {
        assert!(Role::Owner > Role::Admin);
        assert!(Role::Admin > Role::Operator);
        assert!(Role::Operator > Role::Viewer);
        for role in [Role::Viewer, Role::Operator, Role::Admin, Role::Owner] {
            assert_eq!(Role::parse(role.as_str()), Some(role));
        }
        for bad in ["", "Owner", "OWNER", "superuser", " owner", "owner "] {
            assert_eq!(Role::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn username_charset_is_tight() {
        for ok in ["owner", "ops.lead", "a1-b_c", "abc"] {
            assert!(valid_username(ok), "{ok}");
        }
        for bad in ["", "ab", "Ops", "a b", "-abc", ".abc", "a/b", "a@b", "ééé"] {
            assert!(!valid_username(bad), "{bad:?}");
        }
        assert!(!valid_username(&"a".repeat(33)));
    }

    #[test]
    fn route_matrix_covers_every_handler_route_exactly_once() {
        // Every (method, path) the dispatcher handles must appear in
        // the matrix exactly once, so no route can skip the check.
        let mut seen = std::collections::HashSet::new();
        for r in ROUTE_POLICY {
            assert!(
                seen.insert((r.method, r.path)),
                "dup {} {}",
                r.method,
                r.path
            );
        }
        assert_eq!(ROUTE_POLICY.len(), 39);
        // Viewer is read-only apart from logout/own password.
        for r in ROUTE_POLICY {
            if r.method == "POST"
                && !matches!(
                    r.path,
                    "/login" | "/login/mfa" | "/logout" | "/logout-all" | "/password/change"
                )
            {
                assert!(
                    r.required.is_some_and(|req| req >= Role::Operator),
                    "POST {} must need operator+",
                    r.path
                );
            }
        }
        assert_eq!(required_role("GET", "/nope"), None);
        assert_eq!(required_role("DELETE", "/tokens"), None);
    }

    #[test]
    fn operator_cannot_modify_others_tokens() {
        let op = actor("ops1", Role::Operator);
        assert!(can_modify_token(&op, Some("ops1")));
        assert!(!can_modify_token(&op, Some("owner")));
        assert!(!can_modify_token(&op, Some("ops2")));
        assert!(!can_modify_token(&op, None), "legacy/CLI token");
        let viewer = actor("view1", Role::Viewer);
        assert!(!can_modify_token(&viewer, Some("view1")));
        for role in [Role::Admin, Role::Owner] {
            let a = actor("boss", role);
            assert!(can_modify_token(&a, Some("owner")));
            assert!(can_modify_token(&a, None));
        }
    }

    #[test]
    fn user_management_bounds() {
        let admin = actor("admin1", Role::Admin);
        assert!(can_manage_user(
            &admin,
            "ops1",
            Role::Operator,
            Role::Viewer
        ));
        assert!(!can_manage_user(
            &admin,
            "ops1",
            Role::Operator,
            Role::Admin
        ));
        assert!(!can_manage_user(
            &admin,
            "admin2",
            Role::Admin,
            Role::Viewer
        ));
        assert!(!can_manage_user(
            &admin,
            "admin1",
            Role::Admin,
            Role::Viewer
        ));
        let owner = actor(BOOTSTRAP_OWNER, Role::Owner);
        assert!(can_manage_user(&owner, "admin1", Role::Admin, Role::Owner));
        assert!(!can_manage_user(
            &owner,
            BOOTSTRAP_OWNER,
            Role::Owner,
            Role::Viewer
        ));
        let op = actor("ops1", Role::Operator);
        assert!(!can_manage_user(&op, "view1", Role::Viewer, Role::Viewer));
    }
}
