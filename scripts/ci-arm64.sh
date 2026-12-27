#!/usr/bin/env bash
# Tunnello ARM64 (aarch64-unknown-linux-musl) cross build + qemu test.
#
# One entry point for local runs and CI (.github/workflows/ci-arm64.yml
# calls exactly this script, so what CI proves is what a developer can
# reproduce). It:
#   1. provisions a pinned zig (C compiler for ring/SQLite C code) with
#      SHA-256 verification, unless $ZIG / a zig in PATH is provided;
#   2. cross-builds tunnello-broker/-client/-acme in release profile
#      (zig cc for C/asm, rust-lld from the rustc sysroot as linker —
#      zig cc as linker duplicates _start against rust musl crt);
#   3. strips copies into --out-dir, checks each is a static aarch64
#      ELF and inside its size budget, writes SHA256SUMS;
#   4. smoke-runs `--help` under qemu-aarch64 when qemu is available;
#   5. with --test, builds the release test binaries for
#      proto+client+acme+broker and runs each under qemu, summing the
#      real pass/fail counts. Release profile is deliberate: in debug,
#      Argon2 under qemu emulation exceeds the tests' own 10 s HTTP
#      timeout (lab.3 evidence). Tests that spawn the broker CLI need
#      either a binfmt_misc qemu-aarch64 handler (CI registers one) or
#      the shim this script installs temporarily when binfmt is absent
#      (restored afterwards, even on failure).
#
# This proves cross-build + emulation behaviour only. It is NOT proof
# on real ARM64 hardware and produces no ARM64 performance numbers.
#
# Exit code: 0 = every requested step passed; nonzero otherwise.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TARGET="aarch64-unknown-linux-musl"
ZIG_VERSION="0.17.1"
# SHA-256 of zig-x86_64-linux-0.17.1.tar.xz from ziglang.org index.json
# (verified in lab.3, 2026-12-26). Bump version and hash together.
ZIG_SHA256="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a"
BUDGET_BROKER=6291456   # 6 MiB
BUDGET_CLIENT=3145728   # 3 MiB
BUDGET_ACME=6291456     # 6 MiB

RUN_TEST=0
REQUIRE_QEMU=0
PROVISION_ONLY=0
NO_DOWNLOAD=0
NO_LOCK=0
OUT_DIR=""
TOOLS_DIR=""
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
JOBS="${CARGO_BUILD_JOBS:-2}"
WAIT_LOAD_SECS=600
TEST_TIMEOUT_SECS=900
# In CI there is no shared host to protect: no load wait, no build lock.
if [ -n "${CI:-}" ]; then WAIT_LOAD_SECS=0; NO_LOCK=1; fi

usage() {
  cat <<'EOF'
Usage: scripts/ci-arm64.sh [options]
  --test              also build release test binaries (proto, client,
                      acme, broker) and run them under qemu-aarch64
  --require-qemu      fail if qemu-aarch64 is unavailable (CI uses this;
                      without it, qemu steps are skipped with a warning)
  --provision-only    provision zig/target and print versions, then exit
  --no-download       never download zig; fail if no zig is available
  --no-lock           do not take the /tmp/tunnello-build.lock build lock
  --out-dir <dir>     stripped binaries + SHA256SUMS go here
                      (default: <target-dir>/ci-arm64-out)
  --tools-dir <dir>   downloaded zig cache (default: <target-dir>/ci-arm64-tools)
  --target-dir <dir>  cargo target dir (default: $CARGO_TARGET_DIR or ./target)
  --jobs <n>          cargo build jobs (default: $CARGO_BUILD_JOBS or 2)
  --wait-load <sec>   wait this long for load1 < 6 before building
                      (default: 600 local, 0 when $CI is set)
  --test-timeout <sec> per-test-binary timeout under qemu (default: 900)
  -h, --help          this help
Environment:
  ZIG                 path to a zig binary to use instead of downloading
  QEMU_AARCH64        path to qemu-aarch64 / qemu-aarch64-static
  CARGO_BUILD_JOBS    default for --jobs
  TUNNELLO_BUILD_LOCK_WAIT_SECS  build-lock wait (default: 600)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --test) RUN_TEST=1; shift ;;
    --require-qemu) REQUIRE_QEMU=1; shift ;;
    --provision-only) PROVISION_ONLY=1; shift ;;
    --no-download) NO_DOWNLOAD=1; shift ;;
    --no-lock) NO_LOCK=1; shift ;;
    --out-dir) OUT_DIR="${2:?--out-dir needs a value}"; shift 2 ;;
    --tools-dir) TOOLS_DIR="${2:?--tools-dir needs a value}"; shift 2 ;;
    --target-dir) TARGET_DIR="${2:?--target-dir needs a value}"; shift 2 ;;
    --jobs) JOBS="${2:?--jobs needs a value}"; shift 2 ;;
    --wait-load) WAIT_LOAD_SECS="${2:?--wait-load needs a value}"; shift 2 ;;
    --test-timeout) TEST_TIMEOUT_SECS="${2:?--test-timeout needs a value}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ci-arm64.sh: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

die() { echo "ci-arm64.sh: error: $*" >&2; exit 1; }
log() { echo "ci-arm64.sh: $*"; }

[ -n "$OUT_DIR" ] || OUT_DIR="$TARGET_DIR/ci-arm64-out"
[ -n "$TOOLS_DIR" ] || TOOLS_DIR="$TARGET_DIR/ci-arm64-tools"
mkdir -p "$OUT_DIR" "$TOOLS_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
TOOLS_DIR="$(cd "$TOOLS_DIR" && pwd)"
mkdir -p "$TARGET_DIR"
TARGET_DIR="$(cd "$TARGET_DIR" && pwd)"

command -v cargo >/dev/null || die "cargo not found in PATH"
command -v rustc >/dev/null || die "rustc not found in PATH"
command -v python3 >/dev/null || die "python3 not found in PATH (needed for cc wrapper + test list)"
HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
SYSROOT="$(rustc --print sysroot)"
RUST_LLD="$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin/rust-lld"
[ -x "$RUST_LLD" ] || die "rust-lld not found at $RUST_LLD"
log "host=$HOST_TRIPLE target=$TARGET jobs=$JOBS"
log "rustc: $(rustc --version)"

# --- load discipline (shared host protection; skipped in CI) -----------
if [ "$WAIT_LOAD_SECS" -gt 0 ] && [ -r /proc/loadavg ]; then
  waited=0
  while :; do
    load1="$(awk '{print $1}' /proc/loadavg)"
    if awk -v l="$load1" 'BEGIN { exit !(l < 6) }'; then break; fi
    if [ "$waited" -ge "$WAIT_LOAD_SECS" ]; then
      die "load1=$load1 still >= 6 after waiting ${WAIT_LOAD_SECS}s; not building"
    fi
    log "load1=$load1 >= 6, waiting 10s (waited ${waited}s/${WAIT_LOAD_SECS}s)"
    sleep 10; waited=$((waited + 10))
  done
  log "load1=$load1 (< 6)"
fi

# --- build lock (same lock as scripts/package.sh; not re-entrant) ------
if [ "$NO_LOCK" -eq 0 ] && command -v flock >/dev/null; then
  exec 9>/tmp/tunnello-build.lock
  if ! flock -w "${TUNNELLO_BUILD_LOCK_WAIT_SECS:-600}" 9; then
    die "could not acquire build lock /tmp/tunnello-build.lock (another build is running, or the caller wrapped this script in the same flock — do not); not building"
  fi
  log "build lock acquired (/tmp/tunnello-build.lock)"
fi

# --- rust target ---------------------------------------------------------
if [ ! -d "$SYSROOT/lib/rustlib/$TARGET" ]; then
  if command -v rustup >/dev/null; then
    log "adding rust target $TARGET via rustup"
    rustup target add "$TARGET"
  else
    die "rust target $TARGET not installed and rustup not available; install it first"
  fi
fi

# --- zig provisioning ------------------------------------------------------
ZIG_BIN=""
if [ -n "${ZIG:-}" ]; then
  [ -x "$ZIG" ] || die "ZIG=$ZIG is not executable"
  ZIG_BIN="$ZIG"
elif command -v zig >/dev/null; then
  ZIG_BIN="$(command -v zig)"
elif [ -x "$TOOLS_DIR/zig/zig" ]; then
  ZIG_BIN="$TOOLS_DIR/zig/zig"
elif [ "$NO_DOWNLOAD" -eq 1 ]; then
  die "no zig found (\$ZIG, PATH, $TOOLS_DIR/zig/zig) and --no-download set"
else
  case "$HOST_TRIPLE" in
    x86_64-unknown-linux-*) zig_arch="x86_64" ;;
    *) die "automatic zig download only pinned for x86_64 linux hosts (host=$HOST_TRIPLE); set ZIG=/path/to/zig" ;;
  esac
  zig_tar="zig-${zig_arch}-linux-${ZIG_VERSION}.tar.xz"
  zig_url="https://ziglang.org/download/${ZIG_VERSION}/${zig_tar}"
  log "downloading zig $ZIG_VERSION from $zig_url"
  if command -v curl >/dev/null; then
    curl -fsSL -o "$TOOLS_DIR/$zig_tar" "$zig_url"
  elif command -v wget >/dev/null; then
    wget -q -O "$TOOLS_DIR/$zig_tar" "$zig_url"
  else
    die "neither curl nor wget available to download zig; set ZIG=/path/to/zig"
  fi
  echo "$ZIG_SHA256  $TOOLS_DIR/$zig_tar" | sha256sum -c - \
    || die "zig tarball SHA-256 mismatch; refusing to use it"
  mkdir -p "$TOOLS_DIR/zig"
  tar -xJf "$TOOLS_DIR/$zig_tar" -C "$TOOLS_DIR/zig" --strip-components=1
  ZIG_BIN="$TOOLS_DIR/zig/zig"
fi
[ -x "$ZIG_BIN" ] || die "zig binary not executable: $ZIG_BIN"
log "zig: $ZIG_BIN ($("$ZIG_BIN" version))"

# --- qemu detection ---------------------------------------------------------
QEMU_BIN=""
if [ -n "${QEMU_AARCH64:-}" ]; then
  [ -x "$QEMU_AARCH64" ] || die "QEMU_AARCH64=$QEMU_AARCH64 is not executable"
  QEMU_BIN="$QEMU_AARCH64"
elif command -v qemu-aarch64-static >/dev/null; then
  QEMU_BIN="$(command -v qemu-aarch64-static)"
elif command -v qemu-aarch64 >/dev/null; then
  QEMU_BIN="$(command -v qemu-aarch64)"
fi
if [ -n "$QEMU_BIN" ]; then
  log "qemu: $QEMU_BIN ($("$QEMU_BIN" --version | head -n1))"
elif [ "$REQUIRE_QEMU" -eq 1 ] || [ "$RUN_TEST" -eq 1 ]; then
  die "qemu-aarch64 not found (set QEMU_AARCH64 or install qemu-user-static); required for --test/--require-qemu"
else
  log "WARNING: qemu-aarch64 not found; smoke run will be skipped (build/size checks still run)"
fi

BINFMT=0
if [ -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ] || [ -e /proc/sys/fs/binfmt_misc/qemu-aarch64-static ]; then
  BINFMT=1
fi
log "binfmt_misc qemu-aarch64 handler: $([ "$BINFMT" -eq 1 ] && echo present || echo absent)"

if [ "$PROVISION_ONLY" -eq 1 ]; then
  log "provision-only: toolchain ready, exiting before build"
  exit 0
fi

# --- cross compiler wrappers ------------------------------------------------
# cc-rs passes --target=aarch64-unknown-linux-musl, which zig rejects;
# the wrapper drops it and pins -target aarch64-linux-musl itself.
WRAP_DIR="$TOOLS_DIR/wrappers"
mkdir -p "$WRAP_DIR"
cat > "$WRAP_DIR/zigcc.py" <<'PYEOF'
import os, sys
zig, mode = sys.argv[1], sys.argv[2]
args, skip = [], False
for a in sys.argv[3:]:
    if skip:
        skip = False
        continue
    if a.startswith('--target=') or a.startswith('-target='):
        continue
    if a in ('--target', '-target'):
        skip = True
        continue
    if a in ('-m64', '-Wl,--fix-cortex-a53-843419'):
        continue
    args.append(a)
os.execv(zig, ['zig', mode, '-target', 'aarch64-linux-musl'] + args)
PYEOF
for pair in "cc-aarch64-musl cc" "cxx-aarch64-musl c++"; do
  set -- $pair
  printf '#!/bin/sh\nexec python3 "%s/zigcc.py" "%s" %s "$@"\n' \
    "$WRAP_DIR" "$ZIG_BIN" "$2" > "$WRAP_DIR/$1"
  chmod +x "$WRAP_DIR/$1"
done
printf '#!/bin/sh\nexec "%s" ar "$@"\n' "$ZIG_BIN" > "$WRAP_DIR/ar-aarch64-musl"
printf '#!/bin/sh\nexec "%s" ranlib "$@"\n' "$ZIG_BIN" > "$WRAP_DIR/ranlib-aarch64-musl"
chmod +x "$WRAP_DIR/ar-aarch64-musl" "$WRAP_DIR/ranlib-aarch64-musl"

export CARGO_TARGET_DIR="$TARGET_DIR"
export CARGO_BUILD_JOBS="$JOBS"
export CC_aarch64_unknown_linux_musl="$WRAP_DIR/cc-aarch64-musl"
export CXX_aarch64_unknown_linux_musl="$WRAP_DIR/cxx-aarch64-musl"
export AR_aarch64_unknown_linux_musl="$WRAP_DIR/ar-aarch64-musl"
export RANLIB_aarch64_unknown_linux_musl="$WRAP_DIR/ranlib-aarch64-musl"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$RUST_LLD"
# zig cc injects ubsan into C code; rust-lld has no ubsan runtime
# (link fails with undefined __ubsan_handle_* without this).
export CFLAGS_aarch64_unknown_linux_musl="-fno-sanitize=undefined"
export CXXFLAGS_aarch64_unknown_linux_musl="-fno-sanitize=undefined"

run_nice() {
  if command -v timeout >/dev/null; then
    timeout "${TIMEOUT_SECS:-1800}" nice -n 10 "$@"
  else
    nice -n 10 "$@"
  fi
}

# --- release build ------------------------------------------------------------
log "building release: tunnello-broker tunnello-client tunnello-acme ($TARGET)"
# Lab.13 lane B: same build-path remap as scripts/package.sh.
REMAP_FLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry/src=/registry --remap-path-prefix=$HOME/.rustup=/rustup --remap-path-prefix=$ROOT=/build"
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$REMAP_FLAGS"
TIMEOUT_SECS=1800 run_nice cargo build --locked --release --target "$TARGET" \
  -p tunnello-broker -p tunnello-client -p tunnello-acme
REL_DIR="$TARGET_DIR/$TARGET/release"

# --- strip, verify ELF, budget, hash -------------------------------------------
STRIP_TOOL=""
if [ -x "$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin/rust-objcopy" ]; then
  STRIP_TOOL="$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin/rust-objcopy"
elif command -v llvm-objcopy >/dev/null; then
  STRIP_TOOL="$(command -v llvm-objcopy)"
elif command -v objcopy >/dev/null; then
  STRIP_TOOL="$(command -v objcopy)"
else
  die "no objcopy found (rust-objcopy/llvm-objcopy/objcopy) to strip binaries"
fi

check_budget() { # name budget
  local name="$1" budget="$2" size
  size="$(stat -c %s "$OUT_DIR/$name")"
  if [ "$size" -gt "$budget" ]; then
    die "$name stripped size $size B exceeds budget $budget B"
  fi
  log "$name stripped $size B / budget $budget B ($((size * 100 / budget))%)"
}

for name in tunnello-broker tunnello-client tunnello-acme; do
  [ -x "$REL_DIR/$name" ] || die "built binary missing: $REL_DIR/$name"
  LD_LIBRARY_PATH="$SYSROOT/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    "$STRIP_TOOL" --strip-all "$REL_DIR/$name" "$OUT_DIR/$name"
  chmod +x "$OUT_DIR/$name"
  if command -v file >/dev/null; then
    desc="$(file -b "$OUT_DIR/$name")"
    log "$name: $desc"
    case "$desc" in
      *"ARM aarch64"*"statically linked"*) ;;
      *) die "$name is not a static aarch64 ELF: $desc" ;;
    esac
  else
    log "WARNING: 'file' not available; ELF arch/static check skipped for $name"
  fi
done
check_budget tunnello-broker "$BUDGET_BROKER"
check_budget tunnello-client "$BUDGET_CLIENT"
check_budget tunnello-acme "$BUDGET_ACME"
(cd "$OUT_DIR" && sha256sum tunnello-broker tunnello-client tunnello-acme > SHA256SUMS)
log "SHA256SUMS:"; sed 's/^/  /' "$OUT_DIR/SHA256SUMS"

# --- qemu smoke ------------------------------------------------------------------
if [ -n "$QEMU_BIN" ]; then
  for name in tunnello-broker tunnello-client tunnello-acme; do
    set +e
    help_out="$(timeout 60 "$QEMU_BIN" "$OUT_DIR/$name" --help 2>&1)"
    help_rc=$?
    set -e
    help_lines="$(printf '%s\n' "$help_out" | wc -l)"
    # acme's CLI returns 2 for --help by design; broker/client return 0.
    if [ "$name" = "tunnello-acme" ]; then ok_rc="0 2"; else ok_rc="0"; fi
    case " $ok_rc " in
      *" $help_rc "*) log "smoke $name --help under qemu: exit $help_rc, $help_lines lines" ;;
      *) die "smoke $name --help under qemu: exit $help_rc (expected $ok_rc); output: $help_out" ;;
    esac
  done
fi

# --- qemu test run -----------------------------------------------------------------
if [ "$RUN_TEST" -eq 1 ]; then
  log "building release test binaries (proto, client, acme, broker)"
  TEST_JSON="$TOOLS_DIR/test-build.json"
  TIMEOUT_SECS=1800 run_nice cargo test --locked --release --no-run \
    --target "$TARGET" \
    -p tunnello-proto -p tunnello-client -p tunnello-acme -p tunnello-broker \
    --message-format=json > "$TEST_JSON"
  mapfile -t TEST_BINS < <(python3 - "$TEST_JSON" <<'PYEOF'
import json, sys
seen = []
for line in open(sys.argv[1]):
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    if msg.get("reason") == "compiler-artifact" \
            and msg.get("profile", {}).get("test") \
            and msg.get("executable"):
        if msg["executable"] not in seen:
            seen.append(msg["executable"])
print("\n".join(seen))
PYEOF
)
  [ "${#TEST_BINS[@]}" -gt 0 ] || die "no test binaries found in cargo JSON output"
  log "test binaries: ${#TEST_BINS[@]}"

  # Tests spawn the broker CLI via CARGO_BIN_EXE. Without a binfmt
  # handler the kernel refuses to exec the aarch64 binary
  # (Exec format error), so shim the release binaries through qemu
  # for the test run and restore them afterwards no matter what.
  SHIMMED=()
  restore_shims() {
    local name
    for name in "${SHIMMED[@]:-}"; do
      [ -n "$name" ] || continue
      if [ -f "$REL_DIR/$name.real-aarch64" ]; then
        mv -f "$REL_DIR/$name.real-aarch64" "$REL_DIR/$name"
      fi
    done
  }
  if [ "$BINFMT" -eq 0 ]; then
    log "no binfmt handler: shimming release binaries through qemu for tests"
    trap restore_shims EXIT
    for name in tunnello-broker tunnello-client tunnello-acme; do
      mv "$REL_DIR/$name" "$REL_DIR/$name.real-aarch64"
      printf '#!/bin/sh\nexec "%s" "%s.real-aarch64" "$@"\n' \
        "$QEMU_BIN" "$REL_DIR/$name" > "$REL_DIR/$name"
      chmod +x "$REL_DIR/$name"
      SHIMMED+=("$name")
    done
  fi

  total_pass=0; total_fail=0; failed_bins=0
  for bin in "${TEST_BINS[@]}"; do
    log "running $(basename "$bin") under qemu"
    set +e
    out="$(timeout "$TEST_TIMEOUT_SECS" nice -n 10 "$QEMU_BIN" "$bin" --test-threads=2 2>&1)"
    rc=$?
    set -e
    summary="$(printf '%s\n' "$out" | grep -E '^test result:' | tail -n1 || true)"
    passed="$(printf '%s' "$summary" | sed -n 's/.* \([0-9][0-9]*\) passed.*/\1/p')"
    failed="$(printf '%s' "$summary" | sed -n 's/.* \([0-9][0-9]*\) failed.*/\1/p')"
    if [ -z "$passed" ] || [ -z "$failed" ]; then
      echo "$out" | tail -n 40 >&2
      die "could not parse test result for $bin (exit $rc)"
    fi
    total_pass=$((total_pass + passed))
    total_fail=$((total_fail + failed))
    log "  $(basename "$bin"): $passed passed, $failed failed (exit $rc)"
    if [ "$rc" -ne 0 ] || [ "$failed" -ne 0 ]; then
      failed_bins=$((failed_bins + 1))
      echo "$out" | grep -E '^test .* FAILED|failures:|^    [a-z_]' >&2 || true
    fi
  done
  restore_shims
  trap - EXIT
  log "qemu test total: $total_pass passed, $total_fail failed, $failed_bins failing binaries / ${#TEST_BINS[@]}"
  [ "$total_fail" -eq 0 ] && [ "$failed_bins" -eq 0 ] \
    || die "qemu test run failed: $total_fail failed tests in $failed_bins binaries"
fi

log "OK: ARM64 musl cross build verified (out: $OUT_DIR)"
