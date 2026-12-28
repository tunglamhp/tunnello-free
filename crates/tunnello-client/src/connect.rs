//! Two-touch client connection (Phase 3, Lane A).
//!
//! Before this module the only way in was a long flag command plus a token
//! in an environment variable or a hand-made file: the user had to collect
//! the broker URL, the token and the local target separately, store the
//! token safely themselves, then compose and debug the command. Measured
//! baseline (see the Phase 3 track-A report): at least five discrete user
//! actions on the happy path, one extra edit-and-rerun per mistake.
//!
//! Now the operator hands over ONE artefact — a connect code
//! (`tnlc1.…`) or the same code inside a `tunnello://connect?code=…`
//! link — and the user does at most two things:
//!
//! 1. click the link, or paste the code into `tunnello-client connect`
//!    (paste mode keeps the code out of argv and shell history);
//! 2. confirm the one-screen summary of exactly what will be exposed.
//!
//! The validated settings are saved to a mode-600 config file, so every
//! later start is a single `tunnello-client connect`.
//!
//! # Security shape (read before changing)
//! - The code contains the bearer token. It is a password-equivalent:
//!   anyone holding it can connect as that token until the token itself
//!   is revoked by the operator. Codes minted here expire (default 24 h);
//!   expiry only makes THIS client refuse the code — it does not revoke
//!   the token at the broker. The help text and the minting command say
//!   so plainly.
//! - A code passed as a command-line argument is visible in `ps` and
//!   shell history, exactly like `--token` (which stays refused). The
//!   recommended paths are the link (OS handler argv, no history) and
//!   paste mode (stdin). The argument form exists for automation and
//!   prints a warning.
//! - Nothing in a code can weaken the existing invariants: the bundle is
//!   turned into a [`ClientConfig`] and must pass [`validate_config`]
//!   before anything is saved or dialled, so plain `ws://` to a remote
//!   broker, a non-loopback target without the explicit flag, and
//!   link-local/metadata targets are all refused exactly as before.
//!   There is deliberately no field for `--insecure-dev` or a CA path:
//!   a code cannot switch off TLS verification or point at a local file.
//! - Saving is atomic (temp file + rename in the same directory), the
//!   directory is mode 700 and the file mode 600 on Unix, and the
//!   previous config is kept as a timestamped backup so a bad code can
//!   be rolled back by copying one file back.

use std::io::{BufRead, Read as _, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tunnello_proto::Token;

use crate::{parse_token_str, validate_config, ClientConfig, ClientError, Result};

/// Prefix of a connect code. Versioned so a future format can coexist.
pub const CODE_PREFIX: &str = "tnlc1.";
/// Hard cap on a pasted code/link; a real bundle is well under 1 KiB.
pub const MAX_CODE_LEN: usize = 4096;
/// Default lifetime of a minted code, in hours.
pub const DEFAULT_CODE_TTL_HOURS: u64 = 24;

pub const CONNECT_HELP: &str = "\
tunnello-client connect — kết nối trong tối đa 2 chạm

CÁCH DÙNG:
  tunnello-client connect                  Dán mã kết nối khi được hỏi
                                           (mã không vào lịch sử shell),
                                           hoặc dùng cấu hình đã lưu
  tunnello-client connect <mã|link>        Mã tnlc1.… hoặc link
                                           tunnello://connect?code=tnlc1.…
  tunnello-client connect --yes <mã|link>  Bỏ qua bước xác nhận (tự động hoá)

TUỲ CHỌN:
  --config <file>   File cấu hình đã lưu (mặc định:
                    $XDG_CONFIG_HOME/tunnello/client.json hoặc
                    ~/.config/tunnello/client.json, quyền 600)
  --dry-run         Kiểm tra + lưu cấu hình rồi dừng, không kết nối
  --yes             Không hỏi xác nhận
  -h, --help        Trợ giúp này

LẦN ĐẦU: dán mã/link người vận hành gửi, xem tóm tắt (máy chủ nào, dịch vụ
local nào sẽ lộ ra Internet), gõ y để xác nhận — xong, client kết nối ngay.
LẦN SAU: chỉ cần `tunnello-client connect`.

MÃ KẾT NỐI LÀ BÍ MẬT ngang mật khẩu: ai có mã đều kết nối được bằng token
trong mã. Đừng gửi mã qua kênh công khai, đừng dán mã thẳng vào dòng lệnh
trên máy dùng chung (nó nằm trong lịch sử shell) — hãy chạy
`tunnello-client connect` rồi dán khi được hỏi. Mã hết hạn chỉ khiến máy
này từ chối mã; muốn cắt quyền thật, người vận hành phải thu hồi token.
Gặp lỗi thường gặp: chạy `tunnello-client doctor` (thêm --fix để tự sửa
có xác nhận + sao lưu rollback).
";

pub const CODE_HELP: &str = "\
tunnello-client code — tạo mã kết nối 2 chạm để gửi cho người dùng
(người vận hành chạy lệnh này; token đọc từ stdin, không qua dòng lệnh)

CÁCH DÙNG:
  tunnello-client code --server wss://broker.example.com \\
      --http-target 127.0.0.1:8080 --token-stdin [--ttl-hours 24] [--link]

TUỲ CHỌN:
  --server <wss://host>     URL broker (ws:// chỉ cho loopback dev)
  --fallback-server <url>   Broker dự phòng HA (lặp được, tối đa 8)
  --http-target <ip:port>   Dịch vụ HTTP local sẽ lộ
  --tcp-target <ip:port>    Dịch vụ TCP local sẽ lộ
  --udp-target <ip:port>    Dịch vụ UDP local sẽ lộ (token cần scope udp)
  --allow-private-target    Cho phép đích không phải loopback (cảnh báo
                            lớn sẽ hiện ở màn xác nhận của người dùng)
  --ttl-hours <n>           Hạn của mã, giờ (mặc định 24, tối đa 720)
  --link                    In dạng link tunnello://connect?code=…
  --token-stdin             Đọc token từ stdin (bắt buộc)
  -h, --help                Trợ giúp này

Mã chứa token: gửi qua kênh riêng tư như gửi mật khẩu. Hết hạn mã không
thu hồi token ở broker.
";

// ------------------------------------------------------------- base64url
// Small strict codec for the code envelope (not cryptography). The token
// format itself is validated by tunnello-proto; this only carries JSON.

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(B64[n as usize & 63] as char);
        }
    }
    out
}

pub fn b64url_decode(text: &str) -> Result<Vec<u8>> {
    let bad = || ClientError::Config("mã kết nối không hợp lệ (base64url hỏng)".into());
    if text.is_empty() || text.len() % 4 == 1 {
        return Err(bad());
    }
    let mut vals = Vec::with_capacity(text.len());
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(bad()),
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        let mut n: u32 = 0;
        for (i, v) in chunk.iter().enumerate() {
            n |= u32::from(*v) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    // Canonical form only: re-encoding must reproduce the input, so a
    // mutated last character cannot smuggle a second spelling.
    if b64url_encode(&out) != text {
        return Err(bad());
    }
    Ok(out)
}

// --------------------------------------------------------------- bundle

/// The payload inside a connect code. Unknown fields are refused so a
/// future/foreign bundle fails closed instead of being half-understood.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectBundle {
    pub v: u32,
    pub server: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_private: bool,
    pub token: String,
    /// Unix seconds after which this client refuses the code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<u64>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl ConnectBundle {
    /// Validate everything and convert to the saved-config shape. This is
    /// the single gate a code must pass before it is shown, saved or used.
    pub fn into_saved(self, now_unix: u64) -> Result<SavedConfig> {
        if self.v != 1 {
            return Err(ClientError::Config(format!(
                "mã kết nối phiên bản {} chưa được hỗ trợ (cần v1)",
                self.v
            )));
        }
        if let Some(exp) = self.exp {
            if now_unix >= exp {
                return Err(ClientError::Config(
                    "mã kết nối đã hết hạn — xin người vận hành mã mới \
                     (token cũ vẫn còn hiệu lực ở broker cho tới khi bị thu hồi)"
                        .into(),
                ));
            }
        }
        let parse_target = |name: &str, raw: &Option<String>| -> Result<Option<SocketAddr>> {
            match raw {
                None => Ok(None),
                Some(s) => s.parse::<SocketAddr>().map(Some).map_err(|_| {
                    ClientError::Config(format!("mã kết nối: đích {name} {s:?} không phải ip:port"))
                }),
            }
        };
        let saved = SavedConfig {
            version: 1,
            server_url: self.server,
            fallback_server_urls: self.fallback,
            http_target: parse_target("http", &self.http)?,
            tcp_target: parse_target("tcp", &self.tcp)?,
            udp_target: parse_target("udp", &self.udp)?,
            allow_private_target: self.allow_private,
            ca_pem: None,
            token: self.token,
        };
        // Full existing validation: scheme/TLS rules, target rules
        // (loopback/metadata), fallback rules, token format.
        saved.to_client_config()?;
        Ok(saved)
    }
}

/// Mint a connect code (or link) from validated parts.
pub fn mint_code(bundle: &ConnectBundle, as_link: bool) -> Result<String> {
    // Refuse to mint a code this same client would reject.
    let _ = bundle.clone().into_saved(0)?;
    let json = serde_json::to_vec(bundle)
        .map_err(|e| ClientError::Config(format!("không tạo được mã kết nối: {e}")))?;
    let code = format!("{CODE_PREFIX}{}", b64url_encode(&json));
    if as_link {
        Ok(format!("tunnello://connect?code={code}"))
    } else {
        Ok(code)
    }
}

/// Parse user input: a bare `tnlc1.…` code or a
/// `tunnello://connect?code=tnlc1.…` link. Anything else fails closed.
pub fn parse_connect_input(input: &str) -> Result<ConnectBundle> {
    let input = input.trim();
    if input.is_empty() {
        return Err(ClientError::Config("mã kết nối trống".into()));
    }
    if input.len() > MAX_CODE_LEN {
        return Err(ClientError::Config(format!(
            "mã kết nối dài bất thường (>{MAX_CODE_LEN} ký tự) — từ chối"
        )));
    }
    let code = if let Some(rest) = input.strip_prefix("tunnello://connect") {
        let query = rest
            .strip_prefix('?')
            .ok_or_else(|| ClientError::Config("link kết nối thiếu ?code=…".into()))?;
        let mut found: Option<&str> = None;
        for pair in query.split('&') {
            if let Some(v) = pair.strip_prefix("code=") {
                if found.is_some() {
                    return Err(ClientError::Config(
                        "link kết nối có hai tham số code — từ chối".into(),
                    ));
                }
                found = Some(v);
            } else if !pair.is_empty() {
                return Err(ClientError::Config(format!(
                    "link kết nối có tham số lạ {pair:?} — từ chối"
                )));
            }
        }
        found.ok_or_else(|| ClientError::Config("link kết nối thiếu ?code=…".into()))?
    } else {
        input
    };
    let body = code.strip_prefix(CODE_PREFIX).ok_or_else(|| {
        ClientError::Config(
            "không nhận ra mã kết nối (cần mã tnlc1.… hoặc link tunnello://connect?code=…)".into(),
        )
    })?;
    let raw = b64url_decode(body)?;
    let bundle: ConnectBundle = serde_json::from_slice(&raw).map_err(|_| {
        ClientError::Config("mã kết nối hỏng (nội dung không đọc được) — xin mã mới".into())
    })?;
    Ok(bundle)
}

// ----------------------------------------------------------- saved config

/// What `connect` persists after confirmation. Contains the token, so the
/// file is mode 600 and `Debug` is redacted.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedConfig {
    pub version: u32,
    pub server_url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_server_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_target: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_target: Option<SocketAddr>,
    /// Fixed local UDP target (lab.18); absent in older files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_target: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_private_target: bool,
    /// Extra CA bundle path (set by hand / doctor, never by a code).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<PathBuf>,
    pub token: String,
}

impl std::fmt::Debug for SavedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SavedConfig")
            .field("version", &self.version)
            .field("server_url", &self.server_url)
            .field("fallback_server_urls", &self.fallback_server_urls)
            .field("http_target", &self.http_target)
            .field("tcp_target", &self.tcp_target)
            .field("udp_target", &self.udp_target)
            .field("allow_private_target", &self.allow_private_target)
            .field("ca_pem", &self.ca_pem)
            .field("token", &"***")
            .finish()
    }
}

impl SavedConfig {
    pub fn token(&self) -> Result<Token> {
        parse_token_str(&self.token)
    }

    /// Convert + run the full existing validation. Every path that dials
    /// or saves goes through here first.
    pub fn to_client_config(&self) -> Result<ClientConfig> {
        if self.version != 1 {
            return Err(ClientError::Config(format!(
                "file cấu hình phiên bản {} chưa được hỗ trợ (cần v1)",
                self.version
            )));
        }
        let mut config = ClientConfig::new(self.server_url.clone(), self.token()?);
        config.fallback_server_urls = self.fallback_server_urls.clone();
        config.http_target = self.http_target;
        config.tcp_target = self.tcp_target;
        config.udp_target = self.udp_target;
        config.allow_private_target = self.allow_private_target;
        config.ca_pem = self.ca_pem.clone();
        validate_config(&config)?;
        Ok(config)
    }

    /// One-screen summary for the confirmation step. Never shows the token.
    pub fn summary(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("  Máy chủ broker : {}\n", self.server_url));
        for fb in &self.fallback_server_urls {
            out.push_str(&format!("  Broker dự phòng: {fb}\n"));
        }
        if let Some(t) = self.http_target {
            out.push_str(&format!(
                "  Dịch vụ HTTP   : {t} (sẽ lộ ra Internet qua broker)\n"
            ));
        }
        if let Some(t) = self.tcp_target {
            out.push_str(&format!(
                "  Dịch vụ TCP    : {t} (sẽ lộ ra Internet qua broker)\n"
            ));
        }
        if let Some(t) = self.udp_target {
            out.push_str(&format!(
                "  Dịch vụ UDP    : {t} (sẽ lộ ra Internet qua broker)\n"
            ));
        }
        if self.allow_private_target {
            out.push_str(
                "  CẢNH BÁO: đích không phải loopback — một máy khác trong mạng \
                 của bạn sẽ bị lộ ra Internet. Chỉ xác nhận khi bạn chắc chắn.\n",
            );
        }
        if let Some(ca) = &self.ca_pem {
            out.push_str(&format!("  CA riêng       : {}\n", ca.display()));
        }
        out.push_str("  Token          : đã ẩn (lưu trong file cấu hình quyền 600)\n");
        out
    }
}

/// Default saved-config location, honouring `TUNNELLO_CONFIG`,
/// `XDG_CONFIG_HOME`, then `~/.config`.
pub fn default_config_path() -> PathBuf {
    if let Ok(p) = std::env::var("TUNNELLO_CONFIG") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("tunnello").join("client.json");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join(".config")
                .join("tunnello")
                .join("client.json");
        }
    }
    PathBuf::from(".tunnello-client.json")
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

/// Create the config directory (mode 700 on Unix) if missing.
pub fn ensure_config_dir(path: &Path) -> Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() && !dir.exists() {
            std::fs::create_dir_all(dir).map_err(|e| {
                ClientError::Config(format!(
                    "không tạo được thư mục cấu hình {}: {e}",
                    dir.display()
                ))
            })?;
            let _ = set_mode(dir, 0o700);
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct SaveOutcome {
    /// Previous config kept for rollback, if there was one.
    pub backup: Option<PathBuf>,
}

/// Atomically save `saved` to `path` (temp + rename, mode 600), keeping a
/// timestamped backup of any previous file. The new content is re-read
/// and re-validated after the rename; if that fails the backup is
/// restored and an error returned (rollback).
pub fn save_config(path: &Path, saved: &SavedConfig) -> Result<SaveOutcome> {
    saved.to_client_config()?;
    ensure_config_dir(path)?;
    let body = serde_json::to_string_pretty(saved)
        .map_err(|e| ClientError::Config(format!("không ghi được cấu hình: {e}")))?;
    let backup = if path.exists() {
        let bak = path.with_extension(format!("json.bak-{}", now_unix()));
        std::fs::copy(path, &bak).map_err(|e| {
            ClientError::Config(format!(
                "không sao lưu được cấu hình cũ {}: {e} — chưa ghi gì",
                path.display()
            ))
        })?;
        let _ = set_mode(&bak, 0o600);
        Some(bak)
    } else {
        None
    };
    let tmp = path.with_extension(format!("json.tmp-{}", std::process::id()));
    let write_tmp = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        set_mode(&tmp, 0o600)
    })();
    if let Err(e) = write_tmp {
        let _ = std::fs::remove_file(&tmp);
        return Err(ClientError::Config(format!(
            "không ghi được cấu hình {}: {e}",
            path.display()
        )));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(ClientError::Config(format!(
            "không thay được cấu hình {}: {e}",
            path.display()
        )));
    }
    let _ = set_mode(path, 0o600);
    // Verify what is now on disk; roll back to the backup if it does not
    // parse and validate (e.g. disk corruption mid-write).
    if let Err(e) = load_config(path).and_then(|c| c.to_client_config().map(|_| ())) {
        if let Some(bak) = &backup {
            let _ = std::fs::copy(bak, path);
            let _ = set_mode(path, 0o600);
        } else {
            let _ = std::fs::remove_file(path);
        }
        return Err(ClientError::Config(format!(
            "cấu hình vừa ghi không kiểm chứng được ({e}); đã rollback về bản trước"
        )));
    }
    Ok(SaveOutcome { backup })
}

pub fn load_config(path: &Path) -> Result<SavedConfig> {
    // Trần 64 KiB áp trong lúc đọc (lab.17 lane A; trước đây
    // kiểm tra sau khi đã nạp toàn bộ file). Lỗi không chứa
    // đường dẫn/nội dung — doctor an toàn để dán hỗ trợ.
    let raw = crate::capped_file::read_capped_string(path, crate::capped_file::MAX_CONFIG_BYTES)
        .map_err(|e| {
            ClientError::Config(format!(
                "{} (chạy `tunnello-client connect` và dán mã, \
             hoặc `tunnello-client doctor`)",
                crate::capped_file::capped_error_message(
                    "cấu hình",
                    crate::capped_file::MAX_CONFIG_BYTES,
                    &e,
                )
            ))
        })?;
    serde_json::from_str(&raw).map_err(|_| {
        ClientError::Config(
            "file cấu hình hỏng (không phải JSON cấu hình v1); \
             chạy `tunnello-client doctor --fix` hoặc dán mã mới bằng `connect`"
                .into(),
        )
    })
}

// ------------------------------------------------------------ lock (port
// "busy" from the user's point of view is usually a second client already
// running, or the local service not listening — doctor checks both.)

/// Single-instance lock next to the config file. Holds our PID; a lock
/// whose PID is gone is stale and may be removed (doctor `--fix` does
/// that with confirmation; `connect` only reports it).
pub struct InstanceLock {
    path: PathBuf,
    pid: u32,
}

pub fn lock_path(config_path: &Path) -> PathBuf {
    config_path.with_extension("lock")
}

/// PID recorded in the lock file, if it parses. The read is
/// size-capped (lab.17 lane A): an oversized lock file parses
/// as no PID, i.e. stale/corrupt, never trusted.
pub fn lock_pid(config_path: &Path) -> Option<u32> {
    lock_pid_from(&lock_path(config_path))
}

pub fn pid_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}

impl InstanceLock {
    pub fn acquire(config_path: &Path) -> Result<Self> {
        ensure_config_dir(config_path)?;
        let path = lock_path(config_path);
        let pid = std::process::id();
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                let _ = writeln!(f, "{pid}");
                let _ = set_mode(&path, 0o600);
                Ok(Self { path, pid })
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                match lock_pid(config_path) {
                    Some(other) if other != pid && pid_alive(other) => {
                        Err(ClientError::Config(format!(
                            "một tunnello-client khác đang chạy (PID {other}) — \
                             cổng/phiên đang bận. Dừng tiến trình đó trước, \
                             hoặc chạy `tunnello-client doctor` để kiểm tra"
                        )))
                    }
                    _ => Err(ClientError::Config(
                        "file khoá cũ còn sót (tiến trình trước đã dừng); \
                         chạy `tunnello-client doctor --fix` để dọn có xác nhận"
                            .into(),
                    )),
                }
            }
            Err(e) => Err(ClientError::Config(format!(
                "không tạo được file khoá {}: {e}",
                path.display()
            ))),
        }
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        if lock_pid_from(&self.path) == Some(self.pid) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn lock_pid_from(path: &Path) -> Option<u32> {
    crate::capped_file::read_capped_string(path, crate::capped_file::MAX_LOCK_FILE_BYTES)
        .ok()?
        .trim()
        .parse()
        .ok()
}

// ------------------------------------------------------------ confirmation

/// Ask a yes/no question; default (empty line, EOF, anything but y/yes)
/// is No. `--yes` callers skip this entirely.
pub fn ask_confirm<R: BufRead + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    prompt: &str,
) -> bool {
    let _ = write!(writer, "{prompt} [y/N] ");
    let _ = writer.flush();
    let mut line = String::new();
    // Bounded answer read (lab.17 lane A): a confirmation is
    // `y`/`yes`; anything past 4 KiB is simply not a yes.
    if (&mut *reader).take(4097).read_line(&mut line).unwrap_or(0) == 0 {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_token() -> String {
        // 32 zero bytes, canonical base64url — format-valid fixture only.
        format!("tnl_{}", "A".repeat(43))
    }

    fn bundle() -> ConnectBundle {
        ConnectBundle {
            v: 1,
            server: "wss://broker.example.com".into(),
            fallback: vec![],
            http: Some("127.0.0.1:8080".into()),
            tcp: None,
            udp: None,
            allow_private: false,
            token: test_token(),
            exp: Some(2_000_000_000),
        }
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tunnello-connect-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn b64url_roundtrip_and_strictness() {
        for data in [&b""[..], b"a", b"ab", b"abc", b"abcd", &[0xff, 0x00, 0xfe]] {
            if data.is_empty() {
                continue;
            }
            let enc = b64url_encode(data);
            assert_eq!(b64url_decode(&enc).unwrap(), data);
        }
        assert!(b64url_decode("").is_err());
        assert!(b64url_decode("a").is_err());
        assert!(b64url_decode("ab=c").is_err());
        assert!(b64url_decode("ab c").is_err());
        // Non-canonical last char (unused bits set) is refused.
        assert!(b64url_decode("AB").is_err());
    }

    #[test]
    fn code_and_link_roundtrip() {
        let code = mint_code(&bundle(), false).unwrap();
        assert!(code.starts_with(CODE_PREFIX));
        let parsed = parse_connect_input(&code).unwrap();
        let saved = parsed.into_saved(1_700_000_000).unwrap();
        assert_eq!(saved.server_url, "wss://broker.example.com");
        assert_eq!(saved.http_target, Some("127.0.0.1:8080".parse().unwrap()));
        let link = mint_code(&bundle(), true).unwrap();
        assert!(link.starts_with("tunnello://connect?code=tnlc1."));
        let saved2 = parse_connect_input(&link)
            .unwrap()
            .into_saved(1_700_000_000)
            .unwrap();
        assert_eq!(saved2.token, test_token());
        // Summary never leaks the token.
        assert!(!saved.summary().contains(&test_token()));
        assert!(!format!("{saved:?}").contains(&test_token()));
    }

    #[test]
    fn expired_and_foreign_codes_refused() {
        let mut b = bundle();
        b.exp = Some(100);
        let code = mint_code(&b, false).unwrap();
        let err = parse_connect_input(&code)
            .unwrap()
            .into_saved(200)
            .unwrap_err();
        assert!(err.to_string().contains("hết hạn"), "{err}");
        assert!(parse_connect_input("hello").is_err());
        assert!(parse_connect_input("").is_err());
        assert!(parse_connect_input(&"x".repeat(MAX_CODE_LEN + 1)).is_err());
        assert!(parse_connect_input("tunnello://connect?code=tnlc1.AA&code=tnlc1.AA").is_err());
        assert!(parse_connect_input("tunnello://connect?evil=1").is_err());
        assert!(parse_connect_input("tunnello://other?code=tnlc1.AA").is_err());
    }

    #[test]
    fn code_cannot_weaken_invariants() {
        // Plain ws to a remote broker.
        let mut b = bundle();
        b.server = "ws://broker.example.com".into();
        assert!(mint_code(&b, false).is_err());
        // Private target without the explicit flag.
        let mut b = bundle();
        b.http = Some("192.168.1.10:8080".into());
        assert!(mint_code(&b, false).is_err());
        // With the flag it mints, and the summary warns loudly.
        b.allow_private = true;
        let saved = parse_connect_input(&mint_code(&b, false).unwrap())
            .unwrap()
            .into_saved(1_700_000_000)
            .unwrap();
        assert!(saved.summary().contains("CẢNH BÁO"));
        // Metadata target blocked even with the flag.
        let mut b = bundle();
        b.http = Some("169.254.169.254:80".into());
        b.allow_private = true;
        assert!(mint_code(&b, false).is_err());
        // Bad token, no target, unknown field, wrong version.
        let mut b = bundle();
        b.token = "nope".into();
        assert!(mint_code(&b, false).is_err());
        let mut b = bundle();
        b.http = None;
        assert!(mint_code(&b, false).is_err());
        let mut b = bundle();
        b.v = 2;
        assert!(b.into_saved(0).is_err());
        let raw = format!(
            "{CODE_PREFIX}{}",
            b64url_encode(
                br#"{"v":1,"server":"wss://h","http":"127.0.0.1:80","token":"x","insecure":true}"#
            )
        );
        assert!(parse_connect_input(&raw).is_err());
    }

    #[test]
    fn save_load_backup_and_permissions() {
        let dir = tmpdir("save");
        let path = dir.join("sub").join("client.json");
        let saved = bundle().into_saved(1_700_000_000).unwrap();
        let out = save_config(&path, &saved).unwrap();
        assert!(out.backup.is_none());
        assert_eq!(load_config(&path).unwrap().server_url, saved.server_url);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dmode = std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dmode, 0o700);
        }
        // Second save keeps a rollback backup of the first.
        let mut saved2 = saved.clone();
        saved2.server_url = "wss://other.example.com".into();
        let out2 = save_config(&path, &saved2).unwrap();
        let bak = out2.backup.expect("backup kept");
        assert_eq!(
            load_config(&bak).unwrap().server_url,
            "wss://broker.example.com"
        );
        assert_eq!(
            load_config(&path).unwrap().server_url,
            "wss://other.example.com"
        );
        // Corrupt file is reported, not panicked on.
        std::fs::write(&path, "not json").unwrap();
        assert!(load_config(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn confirm_defaults_to_no() {
        let mut out: Vec<u8> = Vec::new();
        assert!(ask_confirm(&mut &b"y\n"[..], &mut out, "?"));
        assert!(ask_confirm(&mut &b"YES\n"[..], &mut out, "?"));
        assert!(!ask_confirm(&mut &b"\n"[..], &mut out, "?"));
        assert!(!ask_confirm(&mut &b"n\n"[..], &mut out, "?"));
        assert!(!ask_confirm(&mut &b""[..], &mut out, "?"));
    }

    #[test]
    fn instance_lock_live_and_stale() {
        let dir = tmpdir("lock");
        let cfg = dir.join("client.json");
        let lock = InstanceLock::acquire(&cfg).unwrap();
        // Second acquire while we hold it: live PID (ours) is reported.
        // Our own PID is alive, but acquire treats same-PID as stale-path
        // error rather than success — either way it must refuse.
        assert!(InstanceLock::acquire(&cfg).is_err());
        drop(lock);
        assert!(!lock_path(&cfg).exists());
        // Stale lock (dead PID) refuses with the doctor hint, not success.
        std::fs::write(lock_path(&cfg), "999999999\n").unwrap();
        let err = match InstanceLock::acquire(&cfg) {
            Ok(_) => panic!("stale lock must not silently succeed"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("doctor"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// Lab.17 lane A: config and lock reads are size-capped
    /// while reading; errors carry no path or content, and a
    /// legitimate config still loads.
    #[test]
    fn oversized_config_and_lock_rejected_cleanly() {
        let marker = "OVERSIZE-OPERATOR-MARKER";
        let dir = tmpdir("caps");
        let cfg = dir.join("client.json");
        save_config(&cfg, &saved_config_for_caps()).unwrap();
        assert!(load_config(&cfg).is_ok());

        std::fs::write(&cfg, marker.repeat(64 * 1024 / marker.len() + 1)).unwrap();
        let err = load_config(&cfg).unwrap_err().to_string();
        assert!(
            err.contains("file cấu hình vượt giới hạn kích thước (65536 byte)"),
            "{err}"
        );
        assert!(!err.contains(marker), "content leaked: {err}");
        assert!(!err.contains("client.json"), "path leaked: {err}");

        // Oversized lock file: no PID is trusted from it.
        std::fs::write(lock_path(&cfg), marker.repeat(4 * 1024 / marker.len() + 1)).unwrap();
        assert_eq!(lock_pid(&cfg), None);
        std::fs::write(lock_path(&cfg), "4242\n").unwrap();
        assert_eq!(lock_pid(&cfg), Some(4242));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn saved_config_for_caps() -> SavedConfig {
        SavedConfig {
            version: 1,
            server_url: "wss://broker.example.com".into(),
            fallback_server_urls: vec![],
            http_target: Some("127.0.0.1:9".parse().unwrap()),
            tcp_target: None,
            udp_target: None,
            allow_private_target: false,
            ca_pem: None,
            token: test_token(),
        }
    }
}
