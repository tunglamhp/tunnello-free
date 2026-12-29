//! Client doctor (Phase 3, Lane A): diagnose the common connection
//! failures and, with explicit confirmation, fix the ones that are safe
//! to fix locally — always with a backup to roll back to.
//!
//! Covered, in the order a user hits them:
//! - **Missing/corrupt config** — reported; fixed by pasting a connect
//!   code (`connect`), or by `doctor --fix` when a code is supplied via
//!   `TUNNELLO_CONNECT_CODE`.
//! - **Config permissions too wide** (token readable by other local
//!   users) — fix: chmod 600 (directory 700).
//! - **Token missing/invalid format, or rejected/expired at the broker**
//!   (`--online` probe) — the doctor cannot mint or renew a token; only
//!   the operator can. Fix: install a replacement token the user pastes
//!   via `--token-stdin`, with backup + rollback. Without a replacement
//!   it says exactly who to ask, instead of pretending to repair it.
//! - **Local target not listening / wrong port** ("cổng bận" from the
//!   user's side is usually this, or a second client — see below) —
//!   probed with a short TCP connect; fix: point the config at a new
//!   target the user names (`--http-target`/`--tcp-target`). The doctor
//!   never scans other ports guessing where the service went, and never
//!   kills whatever holds a port.
//! - **UDP target** — probed only at the fixed `udp_target` already
//!   saved in the config (never at an address named on the doctor
//!   command line, which is only a `--fix` replacement value), with
//!   exactly one empty datagram on a connected socket and no retry:
//!   a reply is Pass, ICMP port-unreachable is Fail, silence is Warn
//!   (UDP has no handshake, so silence proves nothing). Public,
//!   multicast, broadcast, link-local/metadata, unspecified and
//!   port-0 destinations are never probed at all; private/ULA
//!   destinations only when `allow_private_target` is already set.
//! - **Second client already running / stale lock** — a live duplicate
//!   is reported with its PID and left alone; a stale lock file is
//!   removed only under `--fix` confirmation.
//! - **CA certificate missing/expired/not-yet-valid/unparseable** —
//!   expiry is read with `x509-parser` (already used by tunnello-acme;
//!   no hand-rolled ASN.1). Fix: quarantine the CA file (rename, never
//!   delete) and clear `ca_pem`, falling back to the system roots with
//!   verification still ON. It never enables `--insecure-dev`.
//!
//! Safety shape: checks are read-only. `--fix` prints the exact plan,
//! asks once (default No; `--yes` for automation), snapshots the config
//! bytes + modes before touching anything, applies, re-runs the checks,
//! and rolls everything back if applying or verifying fails. Output
//! never contains the token.

use std::io::{BufRead, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::connect::{
    ask_confirm, default_config_path, ensure_config_dir, load_config, lock_path, lock_pid,
    now_unix, parse_connect_input, pid_alive, save_config,
};
use crate::{ClientError, Result};

pub const DOCTOR_HELP: &str = "\
tunnello-client doctor — kiểm tra và tự sửa lỗi kết nối thường gặp

CÁCH DÙNG:
  tunnello-client doctor              Chỉ kiểm tra, không sửa gì
  tunnello-client doctor --fix        Hiện kế hoạch sửa, hỏi xác nhận,
                                      sao lưu rồi mới sửa; lỗi giữa
                                      chừng sẽ rollback về bản sao lưu
  tunnello-client doctor --online     Kiểm tra thêm với broker thật
                                      (token còn hiệu lực không)

TUỲ CHỌN:
  --config <file>        File cấu hình (mặc định như lệnh connect)
  --fix                  Tự sửa các lỗi sửa được tại máy này
  --yes                  Bỏ qua hỏi xác nhận khi --fix (tự động hoá)
  --online               Thử kết nối broker một lần để kiểm tra token
  --token-stdin          Token thay thế đọc từ stdin (khi token cũ hết
                         hạn/bị thu hồi — xin token mới từ người vận hành)
  --http-target <ip:port>  Đích HTTP mới khi sửa lỗi cổng/đích
  --tcp-target <ip:port>   Đích TCP mới khi sửa lỗi cổng/đích
  --udp-target <ip:port>   Đích UDP mới khi sửa lỗi cổng/đích
                         (chỉ là giá trị sửa; doctor chỉ probe
                         đích UDP đã lưu trong cấu hình, gửi đúng
                         một gói rỗng, không thử lại)
  -h, --help             Trợ giúp này

Doctor sửa được: thiếu/hỏng cấu hình (khi có mã qua biến môi trường
TUNNELLO_CONNECT_CODE), quyền file quá rộng, khoá cũ còn sót, CA hết hạn
(cách ly file, quay về CA hệ thống, vẫn kiểm chứng TLS), thay token/đích
khi bạn cung cấp giá trị mới. Doctor KHÔNG tự cấp token, không giết tiến
trình đang giữ cổng, không tắt kiểm chứng TLS.
Mã thoát: 0 khoẻ, 1 còn lỗi, 2 lỗi cách dùng/cấu hình nghiêm trọng.
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Status::Pass => "OK  ",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
        }
    }
}

/// A repair the doctor can perform under `--fix` confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fix {
    /// Create the config directory (700).
    CreateConfigDir,
    /// chmod config file 600 / directory 700.
    TightenPermissions,
    /// Remove a lock file whose PID is gone.
    RemoveStaleLock,
    /// Rename the CA file aside and clear `ca_pem` (system roots, TLS on).
    QuarantineCa,
    /// Install the replacement token supplied via `--token-stdin`.
    ReplaceToken,
    /// Point the config at the target(s) supplied on the command line.
    UpdateTargets,
    /// Create the config from `TUNNELLO_CONNECT_CODE`.
    CreateFromCode,
}

impl Fix {
    pub fn describe(&self) -> &'static str {
        match self {
            Fix::CreateConfigDir => "tạo thư mục cấu hình (quyền 700)",
            Fix::TightenPermissions => "siết quyền file cấu hình về 600 (thư mục 700)",
            Fix::RemoveStaleLock => "xoá file khoá cũ của tiến trình đã dừng",
            Fix::QuarantineCa => {
                "cách ly file CA hỏng/hết hạn (đổi tên, không xoá) và dùng CA hệ thống, vẫn kiểm chứng TLS"
            }
            Fix::ReplaceToken => "thay token bằng token mới bạn cung cấp (sao lưu bản cũ)",
            Fix::UpdateTargets => "cập nhật đích local theo giá trị bạn cung cấp (sao lưu bản cũ)",
            Fix::CreateFromCode => "tạo cấu hình từ mã kết nối trong TUNNELLO_CONNECT_CODE",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    pub id: &'static str,
    pub status: Status,
    pub detail: String,
    pub fix: Option<Fix>,
}

impl Check {
    fn new(id: &'static str, status: Status, detail: impl Into<String>) -> Self {
        Self {
            id,
            status,
            detail: detail.into(),
            fix: None,
        }
    }
    fn with_fix(mut self, fix: Fix) -> Self {
        self.fix = Some(fix);
        self
    }
    pub fn render(&self) -> String {
        format!("[{}] {}: {}", self.status.label(), self.id, self.detail)
    }
}

#[derive(Debug, Clone, Default)]
pub struct DoctorOptions {
    /// Probe local targets with a short TCP connect.
    pub probe_targets: bool,
    /// Replacement token already read from stdin, if supplied.
    pub new_token: Option<String>,
    pub new_http_target: Option<SocketAddr>,
    pub new_tcp_target: Option<SocketAddr>,
    /// Replacement UDP target for `--fix` only; never probed until it
    /// has been saved into the config by a confirmed fix.
    pub new_udp_target: Option<SocketAddr>,
    /// Connect code from the environment, if supplied.
    pub connect_code: Option<String>,
    pub now_unix: u64,
}

#[cfg(unix)]
fn mode_of(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn mode_of(_path: &Path) -> Option<u32> {
    None
}

/// Read-only checks. Never prints the token; safe to paste into support.
pub fn run_checks(config_path: &Path, opts: &DoctorOptions) -> Vec<Check> {
    let mut checks = Vec::new();

    // --- config presence / parse -------------------------------------
    if !config_path.exists() {
        let mut c = Check::new(
            "config",
            Status::Fail,
            "chưa có cấu hình đã lưu — chạy `tunnello-client connect` và dán mã người vận hành gửi",
        );
        if opts.connect_code.is_some() {
            c = c.with_fix(Fix::CreateFromCode);
        }
        checks.push(c);
        return checks;
    }
    let saved = match load_config(config_path) {
        Ok(s) => {
            checks.push(Check::new("config", Status::Pass, "cấu hình đọc được"));
            s
        }
        Err(e) => {
            let mut c = Check::new("config", Status::Fail, e.to_string());
            if opts.connect_code.is_some() {
                c = c.with_fix(Fix::CreateFromCode);
            }
            checks.push(c);
            return checks;
        }
    };

    // --- permissions ---------------------------------------------------
    if let Some(mode) = mode_of(config_path) {
        if mode & 0o077 != 0 {
            checks.push(
                Check::new(
                    "permissions",
                    Status::Fail,
                    format!("file cấu hình quyền {mode:o} — người dùng local khác đọc được token"),
                )
                .with_fix(Fix::TightenPermissions),
            );
        } else {
            checks.push(Check::new(
                "permissions",
                Status::Pass,
                "file cấu hình quyền 600",
            ));
        }
    }

    // --- token format (expiry is the broker's call; see --online) -----
    match saved.token() {
        Ok(_) => checks.push(Check::new(
            "token",
            Status::Pass,
            "token đúng định dạng (hạn hiệu lực do broker quyết — dùng --online để kiểm tra)",
        )),
        Err(_) => {
            let mut c = Check::new(
                "token",
                Status::Fail,
                "token trong cấu hình sai định dạng — xin token mới từ người vận hành, \
                 rồi chạy doctor --fix --token-stdin",
            );
            if opts.new_token.is_some() {
                c = c.with_fix(Fix::ReplaceToken);
            }
            checks.push(c);
        }
    }
    if opts.new_token.is_some() && saved.token().is_ok() {
        // User explicitly supplied a replacement (e.g. old token expired
        // at the broker): offer the swap as a fixable warning.
        checks.push(
            Check::new(
                "token-replace",
                Status::Warn,
                "bạn đã cung cấp token thay thế; --fix sẽ cài token mới",
            )
            .with_fix(Fix::ReplaceToken),
        );
    }

    // --- server / target rules (full existing validation) -------------
    match saved.to_client_config() {
        Ok(_) => checks.push(Check::new(
            "rules",
            Status::Pass,
            format!("máy chủ {} và đích local hợp lệ", saved.server_url),
        )),
        Err(e) => checks.push(Check::new("rules", Status::Fail, e.to_string())),
    }

    // --- local target listening? --------------------------------------
    if opts.probe_targets {
        for (name, target) in [
            ("http-target", saved.http_target),
            ("tcp-target", saved.tcp_target),
        ] {
            if let Some(addr) = target {
                match TcpStream::connect_timeout(&addr, Duration::from_millis(400)) {
                    Ok(_) => checks.push(Check::new(
                        name,
                        Status::Pass,
                        format!("dịch vụ local {addr} đang nghe"),
                    )),
                    Err(_) => {
                        let mut c = Check::new(
                            name,
                            Status::Fail,
                            format!(
                                "không nối được dịch vụ local {addr} — dịch vụ chưa chạy, \
                                 sai cổng, hoặc cổng đang bị chương trình khác giữ. \
                                 Khởi động dịch vụ, hoặc chạy doctor --fix --{name} <ip:port đúng>"
                            ),
                        );
                        if (name == "http-target" && opts.new_http_target.is_some())
                            || (name == "tcp-target" && opts.new_tcp_target.is_some())
                        {
                            c = c.with_fix(Fix::UpdateTargets);
                        }
                        checks.push(c);
                    }
                }
            }
        }
        if let Some(addr) = saved.udp_target {
            checks.push(udp_target_check(
                addr,
                saved.allow_private_target,
                opts.new_udp_target.is_some(),
            ));
        }
    }
    if saved.udp_target.is_none() && opts.new_udp_target.is_some() {
        // The named address is a fix value only: it is not probed
        // until a confirmed fix has saved it as the fixed target.
        checks.push(
            Check::new(
                "udp-target",
                Status::Warn,
                "chưa cấu hình đích UDP; --fix sẽ thêm đích bạn cung cấp                  (doctor không probe đích chưa lưu trong cấu hình)",
            )
            .with_fix(Fix::UpdateTargets),
        );
    }

    // --- duplicate / stale instance ------------------------------------
    match lock_pid(config_path) {
        Some(pid) if pid_alive(pid) && pid != std::process::id() => {
            checks.push(Check::new(
                "instance",
                Status::Warn,
                format!(
                    "một tunnello-client khác đang chạy (PID {pid}); \
                     kết nối thêm sẽ bị từ chối để tránh tranh phiên"
                ),
            ));
        }
        Some(_) => {
            checks.push(
                Check::new(
                    "instance",
                    Status::Fail,
                    "file khoá cũ còn sót của tiến trình đã dừng",
                )
                .with_fix(Fix::RemoveStaleLock),
            );
        }
        None => {
            if lock_path(config_path).exists() {
                checks.push(
                    Check::new("instance", Status::Fail, "file khoá hỏng/không đọc được")
                        .with_fix(Fix::RemoveStaleLock),
                );
            } else {
                checks.push(Check::new(
                    "instance",
                    Status::Pass,
                    "không có client nào khác đang giữ khoá",
                ));
            }
        }
    }

    // --- CA certificate -------------------------------------------------
    if let Some(ca) = &saved.ca_pem {
        checks.push(check_ca(ca, opts.now_unix));
    } else {
        checks.push(Check::new(
            "cert",
            Status::Pass,
            "dùng CA hệ thống (kiểm chứng TLS bật)",
        ));
    }

    checks
}

// ------------------------------------------------------------ UDP probe

/// One empty datagram, one short wait, no retry (lab.22 lane A).
const UDP_PROBE_TIMEOUT: Duration = Duration::from_millis(400);

/// Why a UDP destination must not be probed. `Invalid` is a broken
/// target (Fail); `NotProbed` is a target doctor refuses to send to
/// by policy (Warn — the service may be fine, doctor just will not
/// be the one to poke it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpGateBlock {
    Invalid(&'static str),
    NotProbed(&'static str),
}

/// Fail-closed destination gate for the UDP probe, checked before
/// any socket is created. Only loopback, or a private (RFC 1918) /
/// unique-local destination already fixed in the config with
/// `allow_private_target` set, may be probed. Everything else —
/// public, CGNAT, documentation, multicast, broadcast, link-local,
/// cloud metadata, unspecified, port 0 — is refused without
/// sending, so doctor can never be aimed at an arbitrary host and
/// never emits a datagram that could reflect/amplify.
fn udp_probe_gate(
    addr: SocketAddr,
    allow_private_target: bool,
) -> std::result::Result<(), UdpGateBlock> {
    if addr.port() == 0 {
        return Err(UdpGateBlock::Invalid("cổng đích UDP bằng 0"));
    }
    // An IPv4-mapped IPv6 address is classified by its IPv4 form so
    // ::ffff:8.8.8.8 cannot smuggle a public destination past the
    // IPv6 checks (and ::ffff:127.0.0.1 stays loopback).
    let ip = match addr.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return Ok(());
            }
            if v4.is_unspecified() || v4.octets()[0] == 0 {
                return Err(UdpGateBlock::Invalid(
                    "đích UDP là địa chỉ unspecified/0.0.0.0-8",
                ));
            }
            if v4.is_multicast() || v4.is_broadcast() {
                return Err(UdpGateBlock::Invalid("đích UDP là multicast/broadcast"));
            }
            if v4.is_link_local() {
                // Includes 169.254.169.254 cloud metadata.
                return Err(UdpGateBlock::Invalid(
                    "đích UDP là link-local/cloud-metadata",
                ));
            }
            if v4.is_private() {
                return if allow_private_target {
                    Ok(())
                } else {
                    Err(UdpGateBlock::NotProbed(
                        "đích UDP private nhưng cấu hình chưa bật allow_private_target",
                    ))
                };
            }
            Err(UdpGateBlock::NotProbed(
                "đích UDP là địa chỉ công cộng/không phải mạng local",
            ))
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return Ok(());
            }
            if v6.is_unspecified() {
                return Err(UdpGateBlock::Invalid("đích UDP là địa chỉ unspecified"));
            }
            if v6.is_multicast() {
                return Err(UdpGateBlock::Invalid("đích UDP là multicast"));
            }
            let seg = v6.segments();
            if (seg[0] & 0xffc0) == 0xfe80 {
                return Err(UdpGateBlock::Invalid("đích UDP là link-local"));
            }
            if v6 == "fd00:ec2::254".parse::<std::net::Ipv6Addr>().unwrap() {
                return Err(UdpGateBlock::Invalid("đích UDP là cloud-metadata"));
            }
            if (seg[0] & 0xfe00) == 0xfc00 {
                // Unique-local fc00::/7.
                return if allow_private_target {
                    Ok(())
                } else {
                    Err(UdpGateBlock::NotProbed(
                        "đích UDP unique-local nhưng cấu hình chưa bật allow_private_target",
                    ))
                };
            }
            Err(UdpGateBlock::NotProbed(
                "đích UDP là địa chỉ công cộng/không phải mạng local",
            ))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpProbeOutcome {
    /// The fixed destination answered (payload read bounded, discarded).
    Reply,
    /// ICMP port-unreachable: nothing is listening there.
    Refused,
    /// No answer within the timeout: inconclusive for UDP.
    Silent,
    Blocked(UdpGateBlock),
    /// Local socket failure (bind/connect/send), not the service's fault.
    Failed,
}

/// Send exactly one empty datagram to the fixed configured target
/// on a connected socket (the kernel drops datagrams from any other
/// source) and wait once for a reply. No retry, no DNS, no payload
/// that a service could amplify, and the reply is never printed.
fn probe_udp_target(addr: SocketAddr, allow_private_target: bool) -> UdpProbeOutcome {
    if let Err(block) = udp_probe_gate(addr, allow_private_target) {
        return UdpProbeOutcome::Blocked(block);
    }
    let bind: SocketAddr = match addr.ip() {
        IpAddr::V4(v4) if v4.is_loopback() => "127.0.0.1:0".parse().unwrap(),
        IpAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        IpAddr::V6(v6) if v6.is_loopback() => "[::1]:0".parse().unwrap(),
        IpAddr::V6(_) => "[::]:0".parse().unwrap(),
    };
    let socket = match UdpSocket::bind(bind) {
        Ok(s) => s,
        Err(_) => return UdpProbeOutcome::Failed,
    };
    if socket.set_read_timeout(Some(UDP_PROBE_TIMEOUT)).is_err() || socket.connect(addr).is_err() {
        return UdpProbeOutcome::Failed;
    }
    match socket.send(&[]) {
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            return UdpProbeOutcome::Refused;
        }
        Err(_) => return UdpProbeOutcome::Failed,
    }
    let mut buf = [0u8; 64];
    loop {
        match socket.recv(&mut buf) {
            Ok(_) => return UdpProbeOutcome::Reply,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return UdpProbeOutcome::Silent;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                return UdpProbeOutcome::Refused;
            }
            Err(_) => return UdpProbeOutcome::Failed,
        }
    }
}

/// Doctor check for the saved UDP target. `fix_offered` is true when
/// the user named a replacement with `--udp-target`.
fn udp_target_check(addr: SocketAddr, allow_private_target: bool, fix_offered: bool) -> Check {
    let check = match probe_udp_target(addr, allow_private_target) {
        UdpProbeOutcome::Reply => Check::new(
            "udp-target",
            Status::Pass,
            format!("dịch vụ UDP local {addr} đã trả lời gói thăm dò rỗng duy nhất của doctor"),
        ),
        UdpProbeOutcome::Refused => Check::new(
            "udp-target",
            Status::Fail,
            format!(
                "không có dịch vụ UDP nào nghe ở {addr} (ICMP port unreachable) — \
                 khởi động dịch vụ, sai cổng, hoặc chạy doctor --fix --udp-target <ip:port đúng>"
            ),
        ),
        UdpProbeOutcome::Silent => Check::new(
            "udp-target",
            Status::Warn,
            format!(
                "dịch vụ UDP {addr} không trả lời gói rỗng duy nhất trong {} ms; \
                 UDP không có bắt tay nên chưa kết luận được dịch vụ chết — nhiều \
                 dịch vụ chỉ trả lời gói đúng giao thức. Kiểm tra bằng ứng dụng thật",
                UDP_PROBE_TIMEOUT.as_millis()
            ),
        ),
        UdpProbeOutcome::Blocked(UdpGateBlock::Invalid(reason)) => Check::new(
            "udp-target",
            Status::Fail,
            format!("{reason} ({addr}) — doctor không gửi gói nào; sửa đích UDP trong cấu hình"),
        ),
        UdpProbeOutcome::Blocked(UdpGateBlock::NotProbed(reason)) => Check::new(
            "udp-target",
            Status::Warn,
            format!(
                "{reason} ({addr}) — doctor không probe đích này (chỉ loopback, \
                 hoặc private/unique-local cố định đã bật allow_private_target), \
                 nên chưa kiểm chứng được dịch vụ UDP"
            ),
        ),
        UdpProbeOutcome::Failed => Check::new(
            "udp-target",
            Status::Fail,
            format!(
                "không thăm dò được dịch vụ UDP {addr} do lỗi socket local — \
                 kiểm tra mạng/cấu hình của máy này"
            ),
        ),
    };
    if fix_offered && check.status != Status::Pass {
        check.with_fix(Fix::UpdateTargets)
    } else {
        check
    }
}

/// CA file check: exists, parses as PEM certificates, validity window.
/// Subject/SAN are never printed (hostnames stay private).
pub fn check_ca(ca: &Path, now_unix: u64) -> Check {
    if !ca.exists() {
        return Check::new("cert", Status::Fail, "file CA không tồn tại")
            .with_fix(Fix::QuarantineCa);
    }
    // Size-capped while reading (lab.17 lane A); the detail
    // carries no path or content (doctor output is paste-safe).
    let pem = match crate::capped_file::read_capped(ca, crate::capped_file::MAX_CA_PEM_BYTES) {
        Ok(p) => p,
        Err(e) => {
            return Check::new(
                "cert",
                Status::Fail,
                crate::capped_file::capped_error_message(
                    "CA",
                    crate::capped_file::MAX_CA_PEM_BYTES,
                    &e,
                ),
            )
            .with_fix(Fix::QuarantineCa)
        }
    };
    match ca_validity(&pem) {
        Ok((not_before, not_after)) => {
            let now = now_unix as i64;
            if now >= not_after {
                Check::new(
                    "cert",
                    Status::Fail,
                    format!(
                        "chứng chỉ CA đã hết hạn {} ngày trước — kết nối WSS sẽ bị từ chối",
                        (now - not_after).div_euclid(86_400)
                    ),
                )
                .with_fix(Fix::QuarantineCa)
            } else if now < not_before {
                Check::new(
                    "cert",
                    Status::Fail,
                    "chứng chỉ CA chưa tới ngày hiệu lực (kiểm tra đồng hồ máy)",
                )
                .with_fix(Fix::QuarantineCa)
            } else {
                let days = (not_after - now).div_euclid(86_400);
                if days < 30 {
                    Check::new(
                        "cert",
                        Status::Warn,
                        format!("chứng chỉ CA còn {days} ngày — nên xin cấp lại sớm"),
                    )
                } else {
                    Check::new(
                        "cert",
                        Status::Pass,
                        format!("chứng chỉ CA còn hiệu lực {days} ngày"),
                    )
                }
            }
        }
        Err(detail) => Check::new("cert", Status::Fail, detail).with_fix(Fix::QuarantineCa),
    }
}

/// (not_before, not_after) unix seconds of the first PEM certificate.
pub fn ca_validity(pem: &[u8]) -> std::result::Result<(i64, i64), String> {
    use rustls::pki_types::pem::PemObject as _;
    let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| "file CA không phải PEM chứng chỉ hợp lệ".to_string())?;
    let leaf = certs
        .first()
        .ok_or_else(|| "file CA không chứa chứng chỉ nào".to_string())?;
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|_| "không phân tích được chứng chỉ CA".to_string())?;
    Ok((
        parsed.validity().not_before.timestamp(),
        parsed.validity().not_after.timestamp(),
    ))
}

// ------------------------------------------------------------------ fixes

/// Snapshot taken before any fix, for rollback.
struct Snapshot {
    config_bytes: Option<Vec<u8>>,
    config_mode: Option<u32>,
    ca_original: Option<PathBuf>,
    ca_quarantined: Option<PathBuf>,
}

impl Snapshot {
    /// Bounded snapshot (lab.17 lane A). A config that exists
    /// but cannot be read within the snapshot cap is an error:
    /// fixes must refuse rather than run without a faithful
    /// rollback copy (the old unbounded read, and a capped read
    /// silently treated as "no config", could each lose the
    /// original on rollback).
    fn take(config_path: &Path) -> Result<Self> {
        let config_bytes = if config_path.exists() {
            Some(
                crate::capped_file::read_capped(
                    config_path,
                    crate::capped_file::MAX_CONFIG_SNAPSHOT_BYTES,
                )
                .map_err(|e| {
                    ClientError::Config(format!(
                        "{}; doctor từ chối sửa khi không chụp được bản gốc để rollback",
                        crate::capped_file::capped_error_message(
                            "cấu hình",
                            crate::capped_file::MAX_CONFIG_SNAPSHOT_BYTES,
                            &e,
                        )
                    ))
                })?,
            )
        } else {
            None
        };
        Ok(Self {
            config_bytes,
            config_mode: mode_of(config_path),
            ca_original: None,
            ca_quarantined: None,
        })
    }
    fn rollback(&self, config_path: &Path) {
        match &self.config_bytes {
            Some(bytes) => {
                let _ = std::fs::write(config_path, bytes);
                if let Some(mode) = self.config_mode {
                    set_mode(config_path, mode);
                }
            }
            None => {
                let _ = std::fs::remove_file(config_path);
            }
        }
        if let (Some(orig), Some(quar)) = (&self.ca_original, &self.ca_quarantined) {
            if quar.exists() && !orig.exists() {
                let _ = std::fs::rename(quar, orig);
            }
        }
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

/// Apply the planned fixes. All-or-nothing: on any error the snapshot is
/// restored and the error returned. Returns descriptions of what was done.
pub fn apply_fixes(config_path: &Path, fixes: &[Fix], opts: &DoctorOptions) -> Result<Vec<String>> {
    let mut snapshot = Snapshot::take(config_path)?;
    let mut done: Vec<String> = Vec::new();
    let result = apply_fixes_inner(config_path, fixes, opts, &mut snapshot, &mut done);
    match result {
        Ok(()) => Ok(done),
        Err(e) => {
            snapshot.rollback(config_path);
            Err(ClientError::Config(format!(
                "sửa lỗi thất bại ({e}); đã rollback về trạng thái trước khi sửa"
            )))
        }
    }
}

fn apply_fixes_inner(
    config_path: &Path,
    fixes: &[Fix],
    opts: &DoctorOptions,
    snapshot: &mut Snapshot,
    done: &mut Vec<String>,
) -> Result<()> {
    for fix in fixes {
        match fix {
            Fix::CreateConfigDir => {
                ensure_config_dir(config_path)?;
            }
            Fix::TightenPermissions => {
                set_mode(config_path, 0o600);
                if let Some(dir) = config_path.parent() {
                    set_mode(dir, 0o700);
                }
                if let Some(mode) = mode_of(config_path) {
                    if mode & 0o077 != 0 {
                        return Err(ClientError::Config(format!(
                            "không siết được quyền file cấu hình (vẫn {mode:o})"
                        )));
                    }
                }
            }
            Fix::RemoveStaleLock => {
                // Re-check liveness at apply time: never remove a lock a
                // live client just took.
                if let Some(pid) = lock_pid(config_path) {
                    if pid_alive(pid) && pid != std::process::id() {
                        return Err(ClientError::Config(format!(
                            "client PID {pid} vừa chạy — không xoá khoá của tiến trình sống"
                        )));
                    }
                }
                let _ = std::fs::remove_file(lock_path(config_path));
            }
            Fix::CreateFromCode => {
                let code = opts.connect_code.as_deref().ok_or_else(|| {
                    ClientError::Config("thiếu mã kết nối để tạo cấu hình".into())
                })?;
                let saved = parse_connect_input(code)?.into_saved(opts.now_unix)?;
                save_config(config_path, &saved)?;
            }
            Fix::QuarantineCa => {
                let mut saved = load_config(config_path)?;
                if let Some(ca) = saved.ca_pem.take() {
                    if ca.exists() {
                        let quarantined =
                            ca.with_extension(format!("pem.quarantined-{}", now_unix()));
                        std::fs::rename(&ca, &quarantined).map_err(|e| {
                            ClientError::Config(format!(
                                "không cách ly được file CA {}: {e}",
                                ca.display()
                            ))
                        })?;
                        snapshot.ca_original = Some(ca);
                        snapshot.ca_quarantined = Some(quarantined);
                    }
                }
                save_config(config_path, &saved)?;
            }
            Fix::ReplaceToken => {
                let token = opts
                    .new_token
                    .as_deref()
                    .ok_or_else(|| ClientError::Config("thiếu token thay thế".into()))?;
                // Validate before touching the file.
                let mut saved = load_config(config_path)?;
                saved.token = token.trim().to_string();
                saved.to_client_config()?;
                save_config(config_path, &saved)?;
            }
            Fix::UpdateTargets => {
                let mut saved = load_config(config_path)?;
                if let Some(t) = opts.new_http_target {
                    saved.http_target = Some(t);
                }
                if let Some(t) = opts.new_tcp_target {
                    saved.tcp_target = Some(t);
                }
                if let Some(t) = opts.new_udp_target {
                    saved.udp_target = Some(t);
                }
                saved.to_client_config()?;
                save_config(config_path, &saved)?;
            }
        }
        done.push(fix.describe().to_string());
    }
    Ok(())
}

/// Distinct fixable repairs from a check list, in check order.
pub fn planned_fixes(checks: &[Check]) -> Vec<Fix> {
    let mut fixes: Vec<Fix> = Vec::new();
    for check in checks {
        if let Some(fix) = &check.fix {
            if !fixes.contains(fix) {
                fixes.push(fix.clone());
            }
        }
    }
    fixes
}

pub fn has_fail(checks: &[Check]) -> bool {
    checks.iter().any(|c| c.status == Status::Fail)
}

/// Full doctor CLI flow (offline part). Returns the process exit code.
/// `online_check` is the optional broker probe result supplied by the
/// caller (async), already rendered as a check.
pub fn run_doctor_cli(
    config_path: &Path,
    fix: bool,
    yes: bool,
    opts: &DoctorOptions,
    online_check: Option<Check>,
    stdin: &mut dyn BufRead,
    stdout: &mut dyn Write,
) -> i32 {
    let mut checks = run_checks(config_path, opts);
    if let Some(c) = online_check {
        checks.push(c);
    }
    for check in &checks {
        let _ = writeln!(stdout, "{}", check.render());
    }
    if !fix {
        if has_fail(&checks) {
            let _ = writeln!(
                stdout,
                "doctor: còn lỗi ở trên. Chạy lại với --fix để tự sửa các lỗi sửa được \
                 (có xác nhận + sao lưu rollback)."
            );
            return 1;
        }
        let _ = writeln!(stdout, "doctor: khoẻ.");
        return 0;
    }
    let fixes = planned_fixes(&checks);
    if fixes.is_empty() {
        if has_fail(&checks) {
            let _ = writeln!(
                stdout,
                "doctor: lỗi còn lại không tự sửa được tại máy này (xem hướng dẫn từng dòng ở trên)."
            );
            return 1;
        }
        let _ = writeln!(stdout, "doctor: khoẻ, không cần sửa.");
        return 0;
    }
    let _ = writeln!(stdout, "Kế hoạch sửa (sao lưu trước, rollback nếu lỗi):");
    for f in &fixes {
        let _ = writeln!(stdout, "  - {}", f.describe());
    }
    if !yes && !ask_confirm(stdin, stdout, "Thực hiện các sửa chữa trên?") {
        let _ = writeln!(stdout, "doctor: đã huỷ, chưa sửa gì.");
        return 1;
    }
    match apply_fixes(config_path, &fixes, opts) {
        Ok(done) => {
            for d in &done {
                let _ = writeln!(stdout, "đã sửa: {d}");
            }
            // Verify: re-run checks without the one-shot inputs so a
            // supplied token/target does not re-trigger its own warning.
            let verify_opts = DoctorOptions {
                probe_targets: opts.probe_targets,
                now_unix: opts.now_unix,
                ..DoctorOptions::default()
            };
            let after = run_checks(config_path, &verify_opts);
            for check in &after {
                let _ = writeln!(stdout, "{}", check.render());
            }
            if has_fail(&after) {
                let _ = writeln!(
                    stdout,
                    "doctor: đã sửa phần sửa được; vẫn còn FAIL ở trên cần xử lý tay."
                );
                1
            } else {
                let _ = writeln!(stdout, "doctor: đã sửa xong và kiểm chứng lại — khoẻ.");
                0
            }
        }
        Err(e) => {
            let _ = writeln!(stdout, "doctor: {e}");
            1
        }
    }
}

/// Default config path re-exported for the CLI dispatcher.
pub fn cli_default_config_path() -> PathBuf {
    default_config_path()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::{ConnectBundle, SavedConfig};

    fn test_token() -> String {
        format!("tnl_{}", "A".repeat(43))
    }

    fn saved() -> SavedConfig {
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

    fn tmpdir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("tunnello-doctor-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn opts() -> DoctorOptions {
        DoctorOptions {
            probe_targets: false,
            now_unix: 1_700_000_000,
            ..DoctorOptions::default()
        }
    }

    #[test]
    fn missing_config_reported_and_fixed_from_code() {
        let dir = tmpdir("missing");
        let cfg = dir.join("client.json");
        let checks = run_checks(&cfg, &opts());
        assert!(has_fail(&checks));
        assert!(planned_fixes(&checks).is_empty());
        // With a code supplied, --fix creates it.
        let bundle = ConnectBundle {
            v: 1,
            server: "wss://broker.example.com".into(),
            fallback: vec![],
            http: Some("127.0.0.1:8080".into()),
            tcp: None,
            udp: None,
            allow_private: false,
            token: test_token(),
            exp: None,
        };
        let code = crate::connect::mint_code(&bundle, false).unwrap();
        let mut o = opts();
        o.connect_code = Some(code);
        let checks = run_checks(&cfg, &o);
        let fixes = planned_fixes(&checks);
        assert_eq!(fixes, vec![Fix::CreateFromCode]);
        apply_fixes(&cfg, &fixes, &o).unwrap();
        assert!(cfg.exists());
        assert!(!has_fail(&run_checks(&cfg, &opts())));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wide_permissions_fixed() {
        let dir = tmpdir("perms");
        let cfg = dir.join("client.json");
        save_config(&cfg, &saved()).unwrap();
        set_mode(&cfg, 0o644);
        let checks = run_checks(&cfg, &opts());
        assert!(checks
            .iter()
            .any(|c| c.id == "permissions" && c.status == Status::Fail));
        apply_fixes(&cfg, &planned_fixes(&checks), &opts()).unwrap();
        assert_eq!(mode_of(&cfg), Some(0o600));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_token_replaced_only_with_supplied_token_and_rollback() {
        let dir = tmpdir("token");
        let cfg = dir.join("client.json");
        let mut s = saved();
        // Write directly: save_config would refuse the bad token.
        std::fs::write(
            &cfg,
            serde_json::to_string(&{
                s.token = "expired-or-garbage".into();
                s.clone()
            })
            .unwrap(),
        )
        .unwrap();
        let checks = run_checks(&cfg, &opts());
        assert!(checks
            .iter()
            .any(|c| c.id == "token" && c.status == Status::Fail));
        assert!(
            !planned_fixes(&checks).contains(&Fix::ReplaceToken),
            "no token fix without a new token"
        );
        // Invalid replacement: apply fails and config is rolled back.
        let mut o = opts();
        o.new_token = Some("still-bad".into());
        let before = std::fs::read(&cfg).unwrap();
        assert!(apply_fixes(&cfg, &[Fix::ReplaceToken], &o).is_err());
        assert_eq!(
            std::fs::read(&cfg).unwrap(),
            before,
            "rollback restores bytes"
        );
        // Valid replacement installs.
        o.new_token = Some(test_token());
        apply_fixes(&cfg, &[Fix::ReplaceToken], &o).unwrap();
        assert_eq!(load_config(&cfg).unwrap().token, test_token());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn target_down_detected_and_retargeted() {
        let dir = tmpdir("target");
        let cfg = dir.join("client.json");
        // A listening service on an ephemeral port.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let live = listener.local_addr().unwrap();
        let mut s = saved();
        s.http_target = Some(live);
        save_config(&cfg, &s).unwrap();
        let mut o = opts();
        o.probe_targets = true;
        let checks = run_checks(&cfg, &o);
        assert!(checks
            .iter()
            .any(|c| c.id == "http-target" && c.status == Status::Pass));
        // Point at a dead port: FAIL; fix only when user names a new one.
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        s.http_target = Some(dead);
        save_config(&cfg, &s).unwrap();
        let checks = run_checks(&cfg, &o);
        assert!(checks
            .iter()
            .any(|c| c.id == "http-target" && c.status == Status::Fail));
        assert!(planned_fixes(&checks).is_empty());
        o.new_http_target = Some(live);
        let checks = run_checks(&cfg, &o);
        apply_fixes(&cfg, &planned_fixes(&checks), &o).unwrap();
        assert_eq!(load_config(&cfg).unwrap().http_target, Some(live));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_lock_removed_live_lock_kept() {
        let dir = tmpdir("lock");
        let cfg = dir.join("client.json");
        save_config(&cfg, &saved()).unwrap();
        std::fs::write(lock_path(&cfg), "999999999\n").unwrap();
        let checks = run_checks(&cfg, &opts());
        assert!(checks
            .iter()
            .any(|c| c.id == "instance" && c.status == Status::Fail));
        apply_fixes(&cfg, &planned_fixes(&checks), &opts()).unwrap();
        assert!(!lock_path(&cfg).exists());
        // Live PID (this test process is another PID from doctor's view?
        // same process — pid_alive true and pid == own, so run_checks
        // treats it as stale; apply must still refuse a *different* live
        // PID. Simulate with PID 1 when alive.)
        if pid_alive(1) {
            std::fs::write(lock_path(&cfg), "1\n").unwrap();
            assert!(apply_fixes(&cfg, &[Fix::RemoveStaleLock], &opts()).is_err());
            assert!(lock_path(&cfg).exists(), "live lock untouched");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ca_missing_and_garbage_quarantined() {
        let dir = tmpdir("ca");
        let cfg = dir.join("client.json");
        let ca = dir.join("ca.pem");
        let mut s = saved();
        s.ca_pem = Some(ca.clone());
        // save_config validates CA existence, so write the file first.
        std::fs::write(&ca, "not a pem").unwrap();
        save_config(&cfg, &s).unwrap();
        let checks = run_checks(&cfg, &opts());
        assert!(checks
            .iter()
            .any(|c| c.id == "cert" && c.status == Status::Fail));
        apply_fixes(&cfg, &planned_fixes(&checks), &opts()).unwrap();
        assert!(!ca.exists(), "quarantined away");
        assert!(load_config(&cfg).unwrap().ca_pem.is_none());
        // Quarantine keeps the bytes for rollback/inspection.
        let kept: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("quarantined"))
            .collect();
        assert_eq!(kept.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ca_expiry_window_read_from_real_cert() {
        // Self-signed fixture, valid 2026-12-26..27 (CN never printed).
        const PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIDIzCCAgugAwIBAgIUBJ+7/rmO85GiOf3WBTUtlokZmiwwDQYJKoZIhvcNAQEL\nBQAwITEfMB0GA1UEAwwWZG9jdG9yLWZpeHR1cmUuaW52YWxpZDAeFw0yNjEyMjYw\nOTA5MzdaFw0yNjEyMjcwOTA5MzdaMCExHzAdBgNVBAMMFmRvY3Rvci1maXh0dXJl\nLmludmFsaWQwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCtkW/htelG\nvYBPpgeebnN4v5GGSGQgP2b9nNmpvJGgEM8kM9Zqz/x+OlCJc/kn5+y0xVIz1Rbs\nKCmrojhxlI575cnM7uZ3ll9EiLHYmLny2DnKbBeJNQG2K5884+Z7hgdPnQino8Wi\nmEj6acQVQFtHQ4J8uR4CH8AWTB4njnf4EEymtalDwBn1yAgjsqOP3WlPHxqjg//A\nUwDHhUssINz6vfncIZVqvcXDhJTZDQd1Mh61jTiyRx5PXyUoAqr1JT2TqXHBKtye\n+JfPvJ9NohGM8+/1KDJjd5pEKO/AixnTwsy4VzykZbG1oUPNxttmZUep1/xUMreG\nXr+yoWRc+/gJAgMBAAGjUzBRMB0GA1UdDgQWBBQGAyGGewa2eZzimequCJwrC0RV\nVTAfBgNVHSMEGDAWgBQGAyGGewa2eZzimequCJwrC0RVVTAPBgNVHRMBAf8EBTAD\nAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAESKBbSn4808DxSaj2M/48l3CSouBrWzEZ\n1WllDiPWs7ahQ59guDSg55uQ4pOjXna1vAfhHyX6P2UOLSlSuH47WHDRe/3LUtEe\nAqkm+wh8QoZWwNsxchisGJzlYEbd60pmBRGAtrLzvhjmaGAvDtRG9mZ0LztoBN7D\nD8qM3LiKc3muObxPeMvwCRv5T/hn9e/VBqn2voCOKTc7zfeUO262dofVRq25b+lO\nmj2gXyClJkStQssjEnyltbOPs52ivIJsHPwaZ6lpN5+HK+ZhfyzWzX23eX2LJ9dw\nSj1r7BCbrfDwDEuL9sDFLnh2O2/vfLp7DJc4Ct5oJL29qB0zouBO\n-----END CERTIFICATE-----\n";
        let (nb, na) = ca_validity(PEM.as_bytes()).unwrap();
        assert_eq!(na - nb, 86_400);
        let dir = tmpdir("caexp");
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, PEM).unwrap();
        // Inside window but <30 days: WARN, no fix.
        let c = check_ca(&ca, nb as u64 + 60);
        assert_eq!(c.status, Status::Warn);
        assert!(c.fix.is_none());
        // After expiry: FAIL with quarantine fix; hostname never shown.
        let c = check_ca(&ca, na as u64 + 86_400);
        assert_eq!(c.status, Status::Fail);
        assert_eq!(c.fix, Some(Fix::QuarantineCa));
        assert!(!c.detail.contains("doctor-fixture"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn doctor_cli_confirm_and_cancel() {
        let dir = tmpdir("cli");
        let cfg = dir.join("client.json");
        save_config(&cfg, &saved()).unwrap();
        set_mode(&cfg, 0o644);
        // Cancel: nothing changes, exit 1.
        let mut out: Vec<u8> = Vec::new();
        let rc = run_doctor_cli(&cfg, true, false, &opts(), None, &mut &b"n\n"[..], &mut out);
        assert_eq!(rc, 1);
        assert_eq!(mode_of(&cfg), Some(0o644));
        // Confirm: fixed, verified, exit 0. Token never in output.
        let mut out: Vec<u8> = Vec::new();
        let rc = run_doctor_cli(&cfg, true, false, &opts(), None, &mut &b"y\n"[..], &mut out);
        assert_eq!(rc, 0);
        assert_eq!(mode_of(&cfg), Some(0o600));
        assert!(!String::from_utf8_lossy(&out).contains(&test_token()));
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// Lab.17 lane A: oversized CA fails the cert check with a
    /// clean detail; a config too large to snapshot makes
    /// --fix refuse before touching anything.
    #[test]
    fn oversized_ca_and_unsnapshotable_config_refused() {
        let marker = "OVERSIZE-OPERATOR-MARKER";
        let dir = tmpdir("caps");
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, marker.repeat(1024 * 1024 / marker.len() + 1)).unwrap();
        let c = check_ca(&ca, 1_700_000_000);
        assert_eq!(c.status, Status::Fail);
        assert!(
            c.detail
                .contains("file CA vượt giới hạn kích thước (1048576 byte)"),
            "{}",
            c.detail
        );
        assert!(!c.detail.contains(marker), "content leaked: {}", c.detail);
        assert!(!c.detail.contains("ca.pem"), "path leaked: {}", c.detail);

        let cfg = dir.join("client.json");
        let big = marker.repeat(1024 * 1024 / marker.len() + 1);
        std::fs::write(&cfg, &big).unwrap();
        let err = apply_fixes(&cfg, &[Fix::RemoveStaleLock], &opts())
            .unwrap_err()
            .to_string();
        assert!(err.contains("vượt giới hạn kích thước"), "{err}");
        assert!(!err.contains(marker), "content leaked: {err}");
        // Untouched: refusal happens before any fix runs.
        assert_eq!(std::fs::read_to_string(&cfg).unwrap(), big);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ------------------------------------------------ lab.22 lane A
    // Doctor UDP probe: fixed configured destination only, one
    // empty datagram, fail-closed gate.

    fn udp_check(checks: &[Check]) -> &Check {
        checks.iter().find(|c| c.id == "udp-target").unwrap()
    }

    /// Echo server: answers the first datagram, then reports how
    /// many datagrams it saw and the first one's length.
    fn udp_echo() -> (SocketAddr, std::thread::JoinHandle<(usize, usize)>) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0u8; 64];
            let (n, peer) = socket.recv_from(&mut buf).unwrap();
            socket.send_to(b"ok", peer).unwrap();
            let mut count = 1;
            socket
                .set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            while socket.recv_from(&mut buf).is_ok() {
                count += 1;
            }
            (count, n)
        });
        (addr, handle)
    }

    #[test]
    fn udp_probe_gate_matrix_fail_closed() {
        let ok = |a: &str, allow: bool| {
            assert!(
                udp_probe_gate(a.parse().unwrap(), allow).is_ok(),
                "{a} allow={allow} must be probeable"
            );
        };
        let blocked =
            |a: &str, allow: bool, invalid: bool| match udp_probe_gate(a.parse().unwrap(), allow) {
                Err(UdpGateBlock::Invalid(_)) => assert!(invalid, "{a} must be NotProbed"),
                Err(UdpGateBlock::NotProbed(_)) => assert!(!invalid, "{a} must be Invalid"),
                Ok(()) => panic!("{a} allow={allow} must be blocked"),
            };
        // Loopback always; private/ULA only with the opt-in already set.
        ok("127.0.0.1:53", false);
        ok("127.5.0.9:53", false);
        ok("[::1]:53", false);
        ok("[::ffff:127.0.0.1]:53", false);
        ok("192.168.1.10:53", true);
        ok("10.0.0.5:53", true);
        ok("172.16.0.5:53", true);
        ok("[fd00::5]:53", true);
        blocked("192.168.1.10:53", false, false);
        blocked("[fd00::5]:53", false, false);
        blocked("[::ffff:192.168.1.10]:53", false, false);
        // Public / CGNAT / documentation: never, even with opt-in.
        for a in [
            "8.8.8.8:53",
            "203.0.113.1:53",
            "100.64.0.1:53",
            "[2606:4700:4700::1111]:53",
            "[::ffff:8.8.8.8]:53",
        ] {
            blocked(a, true, false);
            blocked(a, false, false);
        }
        // Invalid destinations: never, regardless of opt-in.
        for a in [
            "127.0.0.1:0",
            "0.0.0.0:53",
            "0.1.2.3:53",
            "224.0.0.1:53",
            "255.255.255.255:53",
            "169.254.169.254:80",
            "[::]:53",
            "[ff02::1]:53",
            "[fe80::1]:53",
            "[fd00:ec2::254]:80",
        ] {
            blocked(a, true, true);
            blocked(a, false, true);
        }
    }

    #[test]
    fn udp_probe_echo_passes_with_one_empty_datagram() {
        let (addr, server) = udp_echo();
        let check = udp_target_check(addr, false, false);
        assert_eq!(check.status, Status::Pass, "{}", check.detail);
        let (count, first_len) = server.join().unwrap();
        assert_eq!(count, 1, "exactly one probe datagram, no retry");
        assert_eq!(first_len, 0, "probe payload is empty (nothing to amplify)");
    }

    #[test]
    fn udp_probe_silent_warns_and_refused_fails() {
        // Listening but silent: WARN, never a death verdict.
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let check = udp_target_check(silent_addr, false, false);
        assert_eq!(check.status, Status::Warn, "{}", check.detail);
        silent
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = silent.recv_from(&mut buf).unwrap();
        assert_eq!(n, 0, "silent service saw the one empty probe");
        assert!(
            silent.recv_from(&mut buf).is_err(),
            "no second probe datagram"
        );
        drop(silent);
        // Nothing listening on loopback: ICMP refused is a real FAIL.
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let check = udp_target_check(dead_addr, false, true);
        assert_eq!(check.status, Status::Fail, "{}", check.detail);
        assert_eq!(check.fix, Some(Fix::UpdateTargets));
        // Without a named replacement there is no fix to offer.
        let check = udp_target_check(dead_addr, false, false);
        assert_eq!(check.status, Status::Fail);
        assert!(check.fix.is_none());
    }

    #[test]
    fn udp_cli_target_not_probed_until_saved_by_fix() {
        let dir = tmpdir("udp-add");
        let cfg = dir.join("client.json");
        save_config(&cfg, &saved()).unwrap();
        let (echo_addr, server) = udp_echo();
        let mut o = opts();
        o.probe_targets = true;
        o.new_udp_target = Some(echo_addr);
        // Before the fix the named address must receive nothing:
        // it is a replacement value, not a probe destination.
        let checks = run_checks(&cfg, &o);
        let check = udp_check(&checks);
        assert_eq!(check.status, Status::Warn, "{}", check.detail);
        assert_eq!(check.fix, Some(Fix::UpdateTargets));
        apply_fixes(&cfg, &planned_fixes(&checks), &o).unwrap();
        assert_eq!(load_config(&cfg).unwrap().udp_target, Some(echo_addr));
        // Now it is the fixed configured target and may be probed.
        let mut verify = opts();
        verify.probe_targets = true;
        let checks = run_checks(&cfg, &verify);
        assert_eq!(udp_check(&checks).status, Status::Pass);
        let (count, first_len) = server.join().unwrap();
        assert_eq!(count, 1, "only the post-fix probe reached the service");
        assert_eq!(first_len, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn udp_public_configured_target_not_probed() {
        let dir = tmpdir("udp-public");
        let cfg = dir.join("client.json");
        let mut s = saved();
        // Documentation-range public address; even with the private
        // opt-in set, doctor must refuse to send to it.
        s.udp_target = Some("203.0.113.1:53".parse().unwrap());
        s.allow_private_target = true;
        save_config(&cfg, &s).unwrap();
        let mut o = opts();
        o.probe_targets = true;
        let checks = run_checks(&cfg, &o);
        let check = udp_check(&checks);
        assert_eq!(check.status, Status::Warn, "{}", check.detail);
        assert!(check.detail.contains("không probe"), "{}", check.detail);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn udp_dead_target_retargeted_by_fix() {
        let dir = tmpdir("udp-retarget");
        let cfg = dir.join("client.json");
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let mut s = saved();
        s.udp_target = Some(dead_addr);
        save_config(&cfg, &s).unwrap();
        let (echo_addr, server) = udp_echo();
        let mut o = opts();
        o.probe_targets = true;
        o.new_udp_target = Some(echo_addr);
        let checks = run_checks(&cfg, &o);
        assert_eq!(udp_check(&checks).status, Status::Fail);
        apply_fixes(&cfg, &planned_fixes(&checks), &o).unwrap();
        assert_eq!(load_config(&cfg).unwrap().udp_target, Some(echo_addr));
        let mut verify = opts();
        verify.probe_targets = true;
        let checks = run_checks(&cfg, &verify);
        assert_eq!(udp_check(&checks).status, Status::Pass);
        let (count, _) = server.join().unwrap();
        assert_eq!(count, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
