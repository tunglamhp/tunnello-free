# ARM64 (aarch64 musl) — build cross và ngân sách

> **Trạng thái trung thực:** build cross `aarch64-unknown-linux-musl`
> (static) đã xanh và test đã chạy dưới **qemu-user emulation** trên máy
> x86_64 (đợt lab.3, 2026-12-26, nền `ea5d27f`). **Chưa chạy trên phần
> cứng ARM64 thật**, chưa build target glibc
> `aarch64-unknown-linux-gnu`, và **không có số hiệu năng ARM64** —
> thời gian dưới qemu không dùng làm tuyên bố được. Gói phát hành lab
> hiện tại vẫn là x86_64; tài liệu này là hướng dẫn build + bằng chứng
> kích thước/test, không phải tuyên bố hỗ trợ ARM64 production.

## Kết quả đo (lab.3)

Build release (profile workspace: `lto="fat"`, `codegen-units=1`,
`opt-level="s"`) cả 3 binary exit 0. Stripped bằng
`rust-objcopy --strip-all`; `file` cả 3:
`ELF 64-bit LSB executable, ARM aarch64, statically linked, stripped`.

| Binary | Stripped (B) | Stripped (MiB) | Ngân sách | % ngân sách | gzip-9 (B) |
|---|---:|---:|---:|---:|---:|
| tunnello-broker | 4.107.392 | 3,917 | ≤6 MiB | 65,3% | 2.223.415 |
| tunnello-client | 2.035.336 | 1,941 | ≤3 MiB | 64,7% | 1.147.889 |
| tunnello-acme | 2.575.392 | 2,456 | ≤6 MiB | 40,9% | 1.420.433 |

SHA-256 bản stripped đo được: broker
`96487fda6e0f5a8c26821fccdfc26ac91f5e96a0ca5157a10995f415216971c3`,
client
`b345d7b072f503b3096a86514ce46da6430c9bfb22ebac1f77deadbdfb810713`,
acme
`290a8245f609b8643e1d38b7bdffbe4725c3d385243bf10e30738e86ce687ac1`.
(Artifact đo nằm ngoài repo; hash để đối chiếu khi build lại cùng
toolchain — toolchain khác cho hash khác.)

Test: 344 test của 4 crate (proto + client + acme + broker; không gồm
obs/echo/bench/quic-proto) đã xanh dưới `qemu-aarch64-static`, nhưng
**không phải một lượt chạy sạch duy nhất**: lượt debug đầu 331/344;
9 fail `Exec format error` (test spawn binary ARM64 con, máy x86_64
không có binfmt handler aarch64) xanh 9/9 khi shim qua qemu; 4 fail
timeout 10 s (Argon2 debug + emulation) xanh 4/4 ở profile release.
Cả 3 binary `--help` chạy được dưới qemu (broker/client exit 0; acme
exit 2 là hành vi CLI của chính nó).

## Cách build cross (đã kiểm chứng trên x86_64)

Cần C compiler cho aarch64 vì `ring` (qua rustls) và `rusqlite`
bundled (SQLite C) biên dịch mã C — thiếu thì build fail
(`failed to find tool "aarch64-linux-musl-gcc"`). Cách đã dùng, không
cần sudo: zig làm C compiler, `rust-lld` trong sysroot làm linker.

```sh
rustup target add aarch64-unknown-linux-musl
# Tải zig chính thức từ https://ziglang.org/download/ và verify
# checksum theo index.json của ziglang.org trước khi dùng.

# Wrapper cc: zig cc -target aarch64-linux-musl, lọc bỏ mọi
# --target=* mà cc-rs truyền (zig từ chối dạng
# --target=aarch64-unknown-linux-musl).
export CC_aarch64_unknown_linux_musl=/path/to/cc-aarch64-musl
export CXX_aarch64_unknown_linux_musl=/path/to/cxx-aarch64-musl
export AR_aarch64_unknown_linux_musl="zig ar"
export RANLIB_aarch64_unknown_linux_musl="zig ranlib"
SYSROOT="$(rustc --print sysroot)"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
# Chỉ cần cho profile debug/test: zig cc chèn ubsan cho C, rust-lld
# không có runtime ubsan (link fail __ubsan_handle_*).
export CFLAGS_aarch64_unknown_linux_musl="-fno-sanitize=undefined"
export CXXFLAGS_aarch64_unknown_linux_musl="-fno-sanitize=undefined"

cargo build -p tunnello-broker -p tunnello-client -p tunnello-acme \
  --target aarch64-unknown-linux-musl --release
```

Hai điểm nghẽn đã gặp: dùng `zig cc` làm linker thì trùng
`_start`/`_start_c` với crt self-contained của rust musl — vì vậy
linker phải là `rust-lld`, zig chỉ biên dịch C/asm. Strip bằng
`rust-objcopy --strip-all` (cần `LD_LIBRARY_PATH=$SYSROOT/lib`).

Chạy test cross cần `qemu-aarch64-static` (hoặc binfmt handler
aarch64 trong CI để test spawn CLI chạy một lượt sạch):

```sh
cargo test --no-run -p tunnello-proto -p tunnello-client \
  -p tunnello-acme -p tunnello-broker \
  --target aarch64-unknown-linux-musl
qemu-aarch64-static target/aarch64-unknown-linux-musl/debug/<test-binary>
```

## Chưa chứng minh

- Phần cứng ARM64 thật (CPU, kernel/distro, systemd unit trên ARM64).
- Target glibc `aarch64-unknown-linux-gnu`.
- Hiệu năng ARM64; crate obs/echo/bench/quic-proto trên ARM64.
- Pipeline CI chính thức cho cross-build (toolchain trên là bản bổ
  sung thủ công khi đo, chưa chốt cách provision trong CI).
