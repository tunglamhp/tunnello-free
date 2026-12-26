//! Structured JSON logs with mandatory redaction.
//!
//! Contract (Wave 3, R3 log-privacy): a log line must never contain a
//! token, authorization/cookie value, password/secret, slug, customer
//! hostname or IP address — including when a caller mistakenly puts one
//! in a message or a field. Defence in depth:
//! 1. Field keys are `&'static str` from code, and any key that looks
//!    sensitive has its value replaced wholesale, whatever its type.
//! 2. Every remaining string (message and field values) is scrubbed for
//!    bearer/basic credentials, Tunnello tokens, JWT-shaped strings,
//!    `key=value`/`key: value` sensitive pairs, e-mail addresses,
//!    IPv4/IPv6 addresses and tunnel hostnames.
//!
//! Redaction is a safety net, not a licence to log secrets: callers
//! must still log aggregates and fixed event names, never payloads or
//! per-tenant identity (see docs/observability.md).

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

pub const REDACTED: &str = "[REDACTED]";

/// Key fragments that make a field sensitive (matched on the
/// lower-cased key with `-`/`_` removed).
const SENSITIVE_KEY_FRAGMENTS: &[&str] = &[
    "token",
    "authorization",
    "cookie",
    "password",
    "passwd",
    "secret",
    "apikey",
    "credential",
    "privatekey",
    "sessionid",
    "slug",
    "hostname",
    "remoteaddr",
    "clientip",
    "xforwardedfor",
    "email",
    "username",
];

/// Whole keys that are sensitive even though no fragment matches.
const SENSITIVE_KEYS_EXACT: &[&str] = &["ip", "host", "url", "uri", "query", "referer", "session"];

pub fn is_sensitive_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|c| *c != '-' && *c != '_')
        .flat_map(|c| c.to_lowercase())
        .collect();
    SENSITIVE_KEYS_EXACT.contains(&normalized.as_str())
        || SENSITIVE_KEY_FRAGMENTS
            .iter()
            .any(|fragment| normalized.contains(fragment))
}

/// Scrub one free-form string. See module docs for what is covered.
pub fn redact_str(input: &str) -> String {
    let s = scrub_auth_schemes(input);
    let s = scrub_prefixed_tokens(&s);
    let s = scrub_jwt(&s);
    let s = scrub_sensitive_pairs(&s);
    let s = scrub_emails(&s);
    let s = scrub_ipv4(&s);
    let s = scrub_ipv6(&s);
    scrub_tunnel_hostnames(&s)
}

/// Recursively redact a JSON value: sensitive keys wholesale, every
/// other string through [`redact_str`].
pub fn redact_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    if is_sensitive_key(k) {
                        (k.clone(), Value::String(REDACTED.to_string()))
                    } else {
                        (k.clone(), redact_json(v))
                    }
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(redact_json).collect()),
        Value::String(s) => Value::String(redact_str(s)),
        other => other.clone(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Debug => "debug",
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
        }
    }
}

enum FieldValue {
    Str(String),
    U64(u64),
    I64(i64),
    Bool(bool),
}

/// One structured log event. `event` is a fixed snake_case name from
/// code (for example `session_accepted`). A valid name is
/// `[a-z0-9_.]` and must contain an underscore: slugs and hostnames
/// cannot contain one, so identity can never ride in the event name.
/// Anything else renders as `invalid_event`.
pub struct LogEvent {
    level: Level,
    event: &'static str,
    message: Option<String>,
    fields: BTreeMap<&'static str, FieldValue>,
}

impl LogEvent {
    pub fn new(level: Level, event: &'static str) -> Self {
        Self {
            level,
            event,
            message: None,
            fields: BTreeMap::new(),
        }
    }

    pub fn message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }

    pub fn field_str(mut self, key: &'static str, value: impl Into<String>) -> Self {
        if valid_field_key(key) {
            self.fields.insert(key, FieldValue::Str(value.into()));
        }
        self
    }

    pub fn field_u64(mut self, key: &'static str, value: u64) -> Self {
        if valid_field_key(key) {
            self.fields.insert(key, FieldValue::U64(value));
        }
        self
    }

    pub fn field_i64(mut self, key: &'static str, value: i64) -> Self {
        if valid_field_key(key) {
            self.fields.insert(key, FieldValue::I64(value));
        }
        self
    }

    pub fn field_bool(mut self, key: &'static str, value: bool) -> Self {
        if valid_field_key(key) {
            self.fields.insert(key, FieldValue::Bool(value));
        }
        self
    }

    /// One JSON object on one line. Reserved keys (`ts_unix_ms`,
    /// `level`, `event`, `msg`) cannot be overridden by fields.
    pub fn render_json(&self, ts_unix_ms: i64) -> String {
        let mut map = Map::new();
        map.insert("ts_unix_ms".into(), Value::from(ts_unix_ms));
        map.insert("level".into(), Value::from(self.level.label()));
        map.insert("event".into(), Value::from(valid_event_name(self.event)));
        if let Some(message) = &self.message {
            map.insert("msg".into(), Value::from(redact_str(message)));
        }
        for (key, value) in &self.fields {
            if matches!(*key, "ts_unix_ms" | "level" | "event" | "msg") {
                continue;
            }
            let rendered = if is_sensitive_key(key) {
                Value::from(REDACTED)
            } else {
                match value {
                    FieldValue::Str(s) => Value::from(redact_str(s)),
                    FieldValue::U64(n) => Value::from(*n),
                    FieldValue::I64(n) => Value::from(*n),
                    FieldValue::Bool(b) => Value::from(*b),
                }
            };
            map.insert((*key).to_string(), rendered);
        }
        Value::Object(map).to_string()
    }

    pub fn render_now(&self) -> String {
        self.render_json(now_unix_ms())
    }
}

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn valid_event_name(event: &'static str) -> &'static str {
    if !event.is_empty()
        && event.len() <= 64
        && event.contains('_')
        && event
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
    {
        event
    } else {
        "invalid_event"
    }
}

fn valid_field_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

// ---------------------------------------------------------------------
// Scrubbers. All operate on chars so multi-byte text is preserved.
// ---------------------------------------------------------------------

fn chars_of(s: &str) -> Vec<char> {
    s.chars().collect()
}

fn string_of(chars: &[char]) -> String {
    chars.iter().collect()
}

/// Case-insensitive substring search starting at `from`.
fn find_ci(chars: &[char], needle: &str, from: usize) -> Option<usize> {
    let needle: Vec<char> = needle.chars().collect();
    if needle.is_empty() || chars.len() < needle.len() {
        return None;
    }
    (from..=chars.len() - needle.len()).find(|&i| {
        chars[i..i + needle.len()]
            .iter()
            .zip(&needle)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~' | '+' | '/' | '=')
}

/// `Bearer <value>` / `Basic <value>` (any case).
fn scrub_auth_schemes(input: &str) -> String {
    let mut chars = chars_of(input);
    for scheme in ["bearer", "basic"] {
        let mut from = 0;
        while let Some(i) = find_ci(&chars, scheme, from) {
            let after = i + scheme.len();
            // Must be a standalone word followed by whitespace + value.
            let word_before_ok = i == 0 || !chars[i - 1].is_ascii_alphanumeric();
            let mut j = after;
            while j < chars.len() && chars[j] == ' ' {
                j += 1;
            }
            if word_before_ok && j > after && j < chars.len() && is_token_char(chars[j]) {
                let start = j;
                while j < chars.len() && is_token_char(chars[j]) {
                    j += 1;
                }
                let replacement: Vec<char> = REDACTED.chars().collect();
                chars.splice(start..j, replacement);
                from = start + REDACTED.len();
            } else {
                from = after;
            }
        }
    }
    string_of(&chars)
}

/// Tunnello tokens: `tnl_` followed by 8+ token chars.
fn scrub_prefixed_tokens(input: &str) -> String {
    let mut chars = chars_of(input);
    let mut from = 0;
    while let Some(i) = find_ci(&chars, "tnl_", from) {
        let mut j = i + 4;
        while j < chars.len() && (chars[j].is_ascii_alphanumeric() || matches!(chars[j], '-' | '_'))
        {
            j += 1;
        }
        if j - (i + 4) >= 8 {
            let replacement: Vec<char> = REDACTED.chars().collect();
            chars.splice(i..j, replacement);
            from = i + REDACTED.len();
        } else {
            from = i + 4;
        }
    }
    string_of(&chars)
}

/// JWT-shaped strings: `eyJ...` with two dot-separated segments.
fn scrub_jwt(input: &str) -> String {
    let mut chars = chars_of(input);
    let mut from = 0;
    while let Some(i) = find_ci(&chars, "eyj", from) {
        let mut j = i;
        while j < chars.len() && is_token_char(chars[j]) {
            j += 1;
        }
        let segment = &chars[i..j];
        if segment.len() >= 20 && segment.iter().filter(|c| **c == '.').count() >= 2 {
            let replacement: Vec<char> = REDACTED.chars().collect();
            chars.splice(i..j, replacement);
            from = i + REDACTED.len();
        } else {
            from = i + 3;
        }
    }
    string_of(&chars)
}

const PAIR_KEYS: &[&str] = &[
    "authorization",
    "set-cookie",
    "cookie",
    "access_token",
    "refresh_token",
    "token",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "secret",
    "session_id",
    "session",
    "credential",
    "private_key",
    "slug",
    "hostname",
    "host",
    "client_ip",
    "remote_addr",
    "x-forwarded-for",
    "email",
    "username",
    "ip",
];

/// `key=value`, `key: value`, `"key": "value"` for sensitive keys.
fn scrub_sensitive_pairs(input: &str) -> String {
    let mut chars = chars_of(input);
    for key in PAIR_KEYS {
        let mut from = 0;
        while let Some(i) = find_ci(&chars, key, from) {
            let after_key = i + key.len();
            // Optional closing quote (JSON), then `=` or `:`.
            let mut j = after_key;
            if j < chars.len() && (chars[j] == '"' || chars[j] == '\'') {
                j += 1;
            }
            while j < chars.len() && chars[j] == ' ' {
                j += 1;
            }
            if j >= chars.len() || (chars[j] != '=' && chars[j] != ':') {
                from = after_key;
                continue;
            }
            j += 1;
            while j < chars.len() && chars[j] == ' ' {
                j += 1;
            }
            // Optional opening quote; value runs to a delimiter.
            let quoted = j < chars.len() && (chars[j] == '"' || chars[j] == '\'');
            if quoted {
                j += 1;
            }
            let start = j;
            while j < chars.len()
                && !matches!(
                    chars[j],
                    ' ' | '\t' | '\n' | '\r' | ',' | ';' | '"' | '\'' | ']' | '}' | '&' | ')'
                )
            {
                j += 1;
            }
            if j > start {
                let replacement: Vec<char> = REDACTED.chars().collect();
                chars.splice(start..j, replacement);
                from = start + REDACTED.len();
            } else {
                from = after_key;
            }
        }
    }
    string_of(&chars)
}

fn scrub_emails(input: &str) -> String {
    let chars = chars_of(input);
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '@' && !out.is_empty() {
            // Walk back over the local part already emitted.
            let mut start = out.len();
            while start > 0
                && (out[start - 1].is_ascii_alphanumeric()
                    || matches!(out[start - 1], '.' | '_' | '-' | '+' | '%'))
            {
                start -= 1;
            }
            let mut j = i + 1;
            while j < chars.len()
                && (chars[j].is_ascii_alphanumeric() || matches!(chars[j], '.' | '-'))
            {
                j += 1;
            }
            let domain = &chars[i + 1..j];
            if start < out.len()
                && domain.contains(&'.')
                && domain.first().is_some_and(|c| c.is_ascii_alphanumeric())
                && domain.last().is_some_and(|c| c.is_ascii_alphanumeric())
            {
                out.truncate(start);
                out.extend(REDACTED.chars());
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    string_of(&out)
}

fn scrub_ipv4(input: &str) -> String {
    let chars = chars_of(input);
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit()
            && (i == 0 || !(chars[i - 1].is_ascii_digit() || chars[i - 1] == '.'))
        {
            if let Some(end) = parse_ipv4(&chars, i) {
                out.extend(REDACTED.chars());
                i = end;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    string_of(&out)
}

/// Returns end index (including an optional `:port`) if a dotted quad
/// with each octet 0..=255 starts at `start`.
fn parse_ipv4(chars: &[char], start: usize) -> Option<usize> {
    let mut i = start;
    for octet in 0..4 {
        let digits_start = i;
        let mut value: u32 = 0;
        while i < chars.len() && chars[i].is_ascii_digit() && i - digits_start < 3 {
            value = value * 10 + chars[i].to_digit(10)?;
            i += 1;
        }
        if i == digits_start || value > 255 {
            return None;
        }
        // A fourth digit means this is not an octet boundary.
        if i < chars.len() && chars[i].is_ascii_digit() {
            return None;
        }
        if octet < 3 {
            if i >= chars.len() || chars[i] != '.' {
                return None;
            }
            i += 1;
        }
    }
    // Optional :port.
    if i < chars.len() && chars[i] == ':' {
        let mut j = i + 1;
        while j < chars.len() && chars[j].is_ascii_digit() && j - i <= 5 {
            j += 1;
        }
        if j > i + 1 {
            return Some(j);
        }
    }
    Some(i)
}

fn scrub_ipv6(input: &str) -> String {
    let chars = chars_of(input);
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_hexdigit() || c == ':' {
            let mut j = i;
            while j < chars.len() && (chars[j].is_ascii_hexdigit() || chars[j] == ':') {
                j += 1;
            }
            let token = &chars[i..j];
            if looks_like_ipv6(token) {
                out.extend(REDACTED.chars());
                i = j;
                continue;
            }
            out.extend_from_slice(token);
            i = j;
            continue;
        }
        out.push(c);
        i += 1;
    }
    string_of(&out)
}

fn looks_like_ipv6(token: &[char]) -> bool {
    let colons = token.iter().filter(|c| **c == ':').count();
    if colons < 2 {
        return false;
    }
    let text: String = token.iter().collect();
    if text.contains("::") {
        // `::`, `::1`, `fe80::1`, ... but not a bare `::` in prose/code
        // unless it stands alone as an address: require a hex digit or
        // the whole token being exactly `::`.
        return token.iter().any(|c| c.is_ascii_hexdigit()) || text == "::";
    }
    // Full form: at least 4 groups (also covers MAC addresses). This
    // deliberately spares times like 12:34:56 (3 groups).
    let groups: Vec<&str> = text.split(':').collect();
    groups.len() >= 4
        && groups
            .iter()
            .all(|g| !g.is_empty() && g.len() <= 4 && g.chars().all(|c| c.is_ascii_hexdigit()))
}

/// `<label>.localhost` and `<label>.tunnello.top` tunnel hostnames.
fn scrub_tunnel_hostnames(input: &str) -> String {
    let mut chars = chars_of(input);
    for suffix in [".localhost", ".tunnello.top"] {
        let mut from = 0;
        while let Some(i) = find_ci(&chars, suffix, from) {
            // Walk back over the label in front of the suffix.
            let mut start = i;
            while start > 0 && (chars[start - 1].is_ascii_alphanumeric() || chars[start - 1] == '-')
            {
                start -= 1;
            }
            if start < i {
                let end = i + suffix.len();
                let replacement: Vec<char> = REDACTED.chars().collect();
                chars.splice(start..end, replacement);
                from = start + REDACTED.len();
            } else {
                from = i + suffix.len();
            }
        }
    }
    string_of(&chars)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_keys_cover_spellings() {
        for key in [
            "token",
            "access_token",
            "Authorization",
            "set-cookie",
            "cookie",
            "password",
            "api_key",
            "client_secret",
            "session_id",
            "slug",
            "hostname",
            "host",
            "ip",
            "client_ip",
            "remote_addr",
            "x-forwarded-for",
            "email",
        ] {
            assert!(is_sensitive_key(key), "{key} must be sensitive");
        }
        for key in [
            "result",
            "protocol",
            "bytes",
            "duration_ms",
            "auth_result",
            "count",
        ] {
            assert!(!is_sensitive_key(key), "{key} must not be sensitive");
        }
    }

    #[test]
    fn scrubs_bearer_basic_and_tunnello_tokens() {
        let s = redact_str("auth failed Bearer abcDEF123._-xyz and tnl_0123456789abcdefXYZ");
        assert!(!s.contains("abcDEF123"), "{s}");
        assert!(!s.contains("tnl_"), "{s}");
        let s = redact_str("basic dXNlcjpwYXNz");
        assert!(!s.contains("dXNlcjpwYXNz"), "{s}");
    }

    #[test]
    fn scrubs_cookie_and_authorization_pairs() {
        let s = redact_str("Cookie: session=abc123; theme=dark Authorization: Bearer xyz789");
        assert!(!s.contains("abc123"), "{s}");
        assert!(!s.contains("xyz789"), "{s}");
        let s = redact_str(r#"{"token": "supersecret", "slug": "myshop"}"#);
        assert!(!s.contains("supersecret"), "{s}");
        assert!(!s.contains("myshop"), "{s}");
    }

    #[test]
    fn scrubs_ips_but_spares_times_and_versions() {
        let s = redact_str("from 203.0.113.7:8443 and [2001:db8::1] and fe80::a634:d9ff:fe07:c5a8");
        assert!(!s.contains("203.0.113.7"), "{s}");
        assert!(!s.contains("2001:db8"), "{s}");
        assert!(!s.contains("fe80"), "{s}");
        let s = redact_str("at 12:34:56 version 0.1.0 build 2026");
        assert_eq!(s, "at 12:34:56 version 0.1.0 build 2026");
    }

    #[test]
    fn scrubs_email_slug_pairs_and_tunnel_hostnames() {
        let s = redact_str("user alice@example.com slug=myshop host myshop.localhost ok");
        assert!(!s.contains("alice@example.com"), "{s}");
        assert!(!s.contains("myshop"), "{s}");
        let s = redact_str("https://myshop.tunnello.top/path?token=abc123&x=1");
        assert!(!s.contains("myshop"), "{s}");
        assert!(!s.contains("abc123"), "{s}");
    }

    #[test]
    fn log_event_redacts_fields_and_reserved_keys() {
        let line = LogEvent::new(Level::Info, "session_accepted")
            .message("accepted from 198.51.100.9")
            .field_str("token", "tnl_0123456789abcdef")
            .field_str("slug", "myshop")
            .field_str("result", "accepted")
            .field_u64("bytes", 42)
            .field_str("level", "error")
            .render_json(1_700_000_000_000);
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["level"], "info");
        assert_eq!(v["event"], "session_accepted");
        assert_eq!(v["token"], REDACTED);
        assert_eq!(v["slug"], REDACTED);
        assert_eq!(v["result"], "accepted");
        assert_eq!(v["bytes"], 42);
        assert!(!line.contains("198.51.100.9"), "{line}");
        assert!(!line.contains("myshop"), "{line}");
    }

    #[test]
    fn invalid_event_name_cannot_carry_identity() {
        let line = LogEvent::new(Level::Warn, "myshop.example.com").render_json(0);
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["event"], "invalid_event");
    }

    #[test]
    fn redact_json_recurses() {
        let v = serde_json::json!({
            "result": "ok",
            "nested": {"authorization": "Bearer abc", "note": "ip 192.0.2.1"},
            "list": [{"cookie": "session=abc"}]
        });
        let out = redact_json(&v).to_string();
        assert!(!out.contains("Bearer abc"), "{out}");
        assert!(!out.contains("192.0.2.1"), "{out}");
        assert!(!out.contains("session=abc"), "{out}");
        assert!(out.contains("\"ok\""), "{out}");
    }
}
