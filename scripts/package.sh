#!/usr/bin/env bash
# Tunnello release packaging: build release binaries and produce a
# tarball + SHA256SUMS (+ per-tarball .sha256) that scripts/install.sh
# verifies before extracting or running anything.
#
# Tarball layout (single top directory tunnello-<version>-<target>/):
#   bin/tunnello-broker|tunnello-client|tunnello-acme [|tunnello-echo]
#   packaging/systemd/*.service|*.timer
#   packaging/config/*.env.example
#   packaging/acme-export-cert.sh
#   scripts/install.sh|uninstall.sh|doctor.sh|ci-arm64.sh
#   docs/install.md|dashboard.md|token-quota.md|observability.md|
#        custom-domain.md|quic-benchmark.md|abuse.md|arm64.md|
#        resource-budget.md|
#        getting-started(.en).md|faq(.en).md|security-plain(.en).md
#   README.md  LICENSE  MANIFEST
# MANIFEST records version/target and the SHA-256 of every file;
# install.sh re-verifies it after extraction, before switching the
# `current` symlink or running any binary.
#
# Signing (dual-sign, lab.8): if TUNNELLO_MINISIGN_SECRET_KEY points
# at an existing Ed25519 minisign secret key file (created offline by
# the operator — this script never generates a key) and minisign is
# installed, both checksum files are signed to `.minisig`. The
# Ed25519 leg is mandatory: minisign 2.x `-G` defaults to SLH-DSA, so
# the Ed25519 key must be generated with `-E`; a wrong-algorithm key
# in either variable refuses before anything is built. Optionally,
# TUNNELLO_MINISIGN2_SECRET_KEY points at an SLH-DSA (minisign2,
# minisign >= 2.0) secret key and adds `.minisig2` signatures next to
# both checksum files — the post-quantum leg install.sh verifies
# fail-closed when present. SLH-DSA never signs alone. Without the
# Ed25519 variable the package is unsigned and says so loudly; see
# docs/install.md (signing BLOCK).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION=""
TARGET=""
OUT_DIR="$ROOT/dist"
INCLUDE_ECHO=0
SKIP_BUILD=0
STRIP=1
WAIT_LOAD_SECS=600

usage() {
  cat <<'EOF'
Usage: scripts/package.sh [options]
  --version <v>      package version (default: workspace Cargo.toml version;
                     a different value is for staging/upgrade tests and is
                     recorded next to cargo_version in MANIFEST)
  --target <triple>  target triple label (default: rustc host triple)
  --out-dir <dir>    output directory (default: dist/)
  --include-echo     include tunnello-echo (test/playbook origin; the
                     production package omits it by default)
  --skip-build       package existing target/release binaries, do not build
  --no-strip         do not strip binaries
  --wait-load <sec>  wait this long for load1 < 6 before building (default 600)
  -h, --help         this help
Environment:
  TUNNELLO_MINISIGN_SECRET_KEY  path to an existing Ed25519 minisign
                                secret key (RW...); when set, both
                                checksum files are signed to .minisig
                                (never generated)
  TUNNELLO_MINISIGN2_SECRET_KEY path to an existing SLH-DSA minisign2
                                secret key (U0..., minisign >= 2.0);
                                optional second leg, adds .minisig2
                                next to both checksum files; requires
                                TUNNELLO_MINISIGN_SECRET_KEY
  TUNNELLO_BUILD_LOCK_WAIT_SECS seconds to wait for the build lock
                                /tmp/tunnello-build.lock (default 600);
                                on timeout the script fails with a clear
                                error instead of waiting forever. Do not
                                wrap this script in the same flock.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
    --target) TARGET="${2:?--target needs a value}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:?--out-dir needs a value}"; shift 2 ;;
    --include-echo) INCLUDE_ECHO=1; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --no-strip) STRIP=0; shift ;;
    --wait-load) WAIT_LOAD_SECS="${2:?--wait-load needs a value}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "package.sh: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

die() { echo "package.sh: error: $*" >&2; exit 1; }

# Signing keys are validated before any build/staging so a
# wrong-algorithm or half-configured dual-sign setup fails fast and
# produces nothing. Algorithm pinning uses the base64 prefix of the
# secret-key line: Ed25519 RW..., SLH-DSA (minisign2) U0...
if [ -n "${TUNNELLO_MINISIGN2_SECRET_KEY:-}" ] && [ -z "${TUNNELLO_MINISIGN_SECRET_KEY:-}" ]; then
  die "TUNNELLO_MINISIGN2_SECRET_KEY (SLH-DSA) set without TUNNELLO_MINISIGN_SECRET_KEY (Ed25519): the Ed25519 leg is mandatory and SLH-DSA never signs alone; refusing"
fi
if [ -n "${TUNNELLO_MINISIGN_SECRET_KEY:-}" ]; then
  [ -f "$TUNNELLO_MINISIGN_SECRET_KEY" ] \
    || die "TUNNELLO_MINISIGN_SECRET_KEY is set but not a file: $TUNNELLO_MINISIGN_SECRET_KEY"
  command -v minisign >/dev/null 2>&1 \
    || die "TUNNELLO_MINISIGN_SECRET_KEY is set but minisign is not installed; refusing to ship unsigned silently"
  case "$(sed -n '2p' "$TUNNELLO_MINISIGN_SECRET_KEY")" in
    RW*) ;;
    *) die "TUNNELLO_MINISIGN_SECRET_KEY is not an Ed25519 minisign key (base64 RW...); minisign 2.x -G defaults to SLH-DSA — generate the Ed25519 leg with -E. Refusing to sign." ;;
  esac
fi
if [ -n "${TUNNELLO_MINISIGN2_SECRET_KEY:-}" ]; then
  [ -f "$TUNNELLO_MINISIGN2_SECRET_KEY" ] \
    || die "TUNNELLO_MINISIGN2_SECRET_KEY is set but not a file: $TUNNELLO_MINISIGN2_SECRET_KEY"
  case "$(sed -n '2p' "$TUNNELLO_MINISIGN2_SECRET_KEY")" in
    U0*) ;;
    *) die "TUNNELLO_MINISIGN2_SECRET_KEY is not an SLH-DSA minisign2 key (base64 U0...); refusing to sign" ;;
  esac
fi

CARGO_VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n1)"
[ -n "$CARGO_VERSION" ] || die "cannot read workspace version from Cargo.toml"
VERSION="${VERSION:-$CARGO_VERSION}"
case "$VERSION" in
  *[!0-9A-Za-z._+-]*|*..*|"") die "invalid version: $VERSION" ;;
esac
if [ -z "$TARGET" ]; then
  TARGET="$(rustc -vV | sed -n 's/^host: //p')"
fi
[ -n "$TARGET" ] || die "cannot determine target triple"
case "$TARGET" in
  *[!0-9A-Za-z._-]*|"") die "invalid target: $TARGET" ;;
esac

BINARIES=(tunnello-broker tunnello-client tunnello-acme)
PACKAGES=(-p tunnello-broker -p tunnello-client -p tunnello-acme)
if [ "$INCLUDE_ECHO" = "1" ]; then
  BINARIES+=(tunnello-echo)
  PACKAGES+=(-p tunnello-echo)
fi

# ------------------------------------------------------------------- build
if [ "$SKIP_BUILD" = "0" ]; then
  # Load discipline: never start a heavy build on a loaded host.
  waited=0
  while :; do
    load1="$(awk '{print $1}' /proc/loadavg)"
    if awk -v l="$load1" 'BEGIN { exit !(l < 6) }'; then
      break
    fi
    if [ "$waited" -ge "$WAIT_LOAD_SECS" ]; then
      die "load1=$load1 still >= 6 after waiting ${WAIT_LOAD_SECS}s; not building"
    fi
    echo "package.sh: load1=$load1 >= 6, waiting 10s (waited ${waited}s/${WAIT_LOAD_SECS}s)"
    sleep 10
    waited=$((waited + 10))
  done
  # SL-5: bounded lock wait with a clear error. The lock is taken on a
  # shell fd so a timeout is distinguishable from a cargo failure.
  # Never wrap this script in `flock /tmp/tunnello-build.lock` from
  # outside: flock is not re-entrant and the inner wait would time out
  # against the caller's own lock (QC Wave 2 near-miss).
  BUILD_LOCK_WAIT="${TUNNELLO_BUILD_LOCK_WAIT_SECS:-600}"
  case "$BUILD_LOCK_WAIT" in
    *[!0-9]*|"") die "TUNNELLO_BUILD_LOCK_WAIT_SECS must be a non-negative integer: $BUILD_LOCK_WAIT" ;;
  esac
  echo "package.sh: building release binaries (load1=$load1, flock -w ${BUILD_LOCK_WAIT}s, nice -n 10, CARGO_BUILD_JOBS=2)"
  exec 9>>/tmp/tunnello-build.lock
  if ! flock -w "$BUILD_LOCK_WAIT" 9; then
    die "could not acquire build lock /tmp/tunnello-build.lock within ${BUILD_LOCK_WAIT}s (another build is running, or the caller wrapped package.sh in the same flock — do not); not building"
  fi
  # Lab.13 lane B: remap build-machine paths out of panic
  # locations (no $HOME/username or workspace path in shipped
  # binaries; also -4,096/-4,096/-8,192 B stripped
  # broker/client/acme measured). Existing RUSTFLAGS are kept.
  REMAP_FLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry/src=/registry --remap-path-prefix=$HOME/.rustup=/rustup --remap-path-prefix=$ROOT=/build"
  timeout 1800 nice -n 10 env CARGO_BUILD_JOBS=2 \
    RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$REMAP_FLAGS" \
    cargo build --release "${PACKAGES[@]}" \
    || die "cargo build --release failed"
  flock -u 9
  exec 9>&-
else
  echo "package.sh: --skip-build: packaging existing target/release binaries"
fi

for b in "${BINARIES[@]}"; do
  [ -x "target/release/$b" ] || die "missing binary target/release/$b (build first or drop --skip-build)"
done
for f in packaging/systemd/tunnello-broker.service \
         packaging/systemd/tunnello-client.service \
         packaging/systemd/tunnello-acme.service \
         packaging/systemd/tunnello-acme.timer \
         packaging/config/broker.env.example \
         packaging/config/client.env.example \
         packaging/config/acme.env.example \
         packaging/acme-export-cert.sh \
         scripts/install.sh scripts/uninstall.sh scripts/doctor.sh scripts/ci-arm64.sh \
         docs/install.md docs/dashboard.md docs/token-quota.md \
         docs/observability.md docs/custom-domain.md \
         docs/quic-benchmark.md docs/abuse.md docs/arm64.md \
         docs/resource-budget.md docs/portal.md \
         docs/getting-started.md docs/getting-started.en.md docs/faq.md docs/faq.en.md docs/security-plain.md docs/security-plain.en.md \
         docs/udp.md docs/udp.en.md \
         scripts/check-public-snapshot.sh README.md LICENSE; do
  [ -f "$f" ] || die "missing packaging input: $f"
done

# ------------------------------------------------------------------- stage
PKG_NAME="tunnello-${VERSION}-${TARGET}"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
STAGE_PARENT="$(mktemp -d "${TMPDIR:-/tmp}/tunnello-package.XXXXXX")"
trap 'rm -rf "$STAGE_PARENT"' EXIT
STAGE="$STAGE_PARENT/$PKG_NAME"
mkdir -p "$STAGE/bin" "$STAGE/packaging/systemd" "$STAGE/packaging/config" \
         "$STAGE/scripts" "$STAGE/docs"

for b in "${BINARIES[@]}"; do
  install -m 0755 "target/release/$b" "$STAGE/bin/$b"
  if [ "$STRIP" = "1" ] && command -v strip >/dev/null 2>&1; then
    strip "$STAGE/bin/$b"
  fi
done
install -m 0644 packaging/systemd/tunnello-broker.service "$STAGE/packaging/systemd/"
install -m 0644 packaging/systemd/tunnello-client.service "$STAGE/packaging/systemd/"
install -m 0644 packaging/systemd/tunnello-acme.service "$STAGE/packaging/systemd/"
install -m 0644 packaging/systemd/tunnello-acme.timer "$STAGE/packaging/systemd/"
install -m 0644 packaging/config/broker.env.example "$STAGE/packaging/config/"
install -m 0644 packaging/config/client.env.example "$STAGE/packaging/config/"
install -m 0644 packaging/config/acme.env.example "$STAGE/packaging/config/"
install -m 0755 packaging/acme-export-cert.sh "$STAGE/packaging/"
install -m 0755 scripts/install.sh "$STAGE/scripts/"
install -m 0755 scripts/uninstall.sh "$STAGE/scripts/"
install -m 0755 scripts/doctor.sh "$STAGE/scripts/"
install -m 0755 scripts/ci-arm64.sh "$STAGE/scripts/"
install -m 0644 docs/install.md "$STAGE/docs/"
install -m 0644 docs/dashboard.md "$STAGE/docs/"
install -m 0644 docs/token-quota.md "$STAGE/docs/"
install -m 0644 docs/observability.md "$STAGE/docs/"
install -m 0644 docs/custom-domain.md "$STAGE/docs/"
install -m 0644 docs/quic-benchmark.md "$STAGE/docs/"
install -m 0644 docs/abuse.md "$STAGE/docs/"
install -m 0644 docs/arm64.md "$STAGE/docs/"
install -m 0644 docs/resource-budget.md "$STAGE/docs/"
install -m 0644 docs/portal.md "$STAGE/docs/"
install -m 0644 docs/getting-started.md "$STAGE/docs/"
install -m 0644 docs/getting-started.en.md "$STAGE/docs/"
install -m 0644 docs/faq.md "$STAGE/docs/"
install -m 0644 docs/faq.en.md "$STAGE/docs/"
install -m 0644 docs/security-plain.md "$STAGE/docs/"
install -m 0644 docs/security-plain.en.md "$STAGE/docs/"
install -m 0644 docs/udp.md "$STAGE/docs/"
install -m 0644 docs/udp.en.md "$STAGE/docs/"
install -m 0644 README.md "$STAGE/"
install -m 0644 LICENSE "$STAGE/"

# Public-core guard (Wave 5): the staged tree is what ships, so a
# strong commercial marker anywhere in it blocks packaging. Generic
# prose words do not trip it; see the script header.
sh scripts/check-public-snapshot.sh "$STAGE" \
  || die "commercial marker in staged public package; refusing to package"

# MANIFEST: identity + per-file SHA-256 (MANIFEST itself excluded).
{
  echo "name=tunnello"
  echo "version=$VERSION"
  echo "cargo_version=$CARGO_VERSION"
  echo "target=$TARGET"
  echo "include_echo=$INCLUDE_ECHO"
  echo "binaries=${BINARIES[*]}"
  echo "[files]"
  (cd "$STAGE" && find . -type f ! -name MANIFEST | LC_ALL=C sort | while IFS= read -r f; do
     printf '%s  %s\n' "$(sha256sum "$f" | awk '{print $1}')" "${f#./}"
   done)
} >"$STAGE/MANIFEST"
chmod 0644 "$STAGE/MANIFEST"

# Deterministic tarball: sorted names, zero owners, fixed mtime, gzip -n.
TARBALL="$OUT_DIR/$PKG_NAME.tar.gz"
EPOCH="${SOURCE_DATE_EPOCH:-0}"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$EPOCH" \
    -cf - -C "$STAGE_PARENT" "$PKG_NAME" | gzip -n >"$TARBALL.tmp"
mv -f "$TARBALL.tmp" "$TARBALL"

# Installer scripts are release assets too, so a user can verify the
# installer itself against SHA256SUMS before running it.
install -m 0755 scripts/install.sh "$OUT_DIR/install.sh"
install -m 0755 scripts/uninstall.sh "$OUT_DIR/uninstall.sh"

(cd "$OUT_DIR" && sha256sum "$PKG_NAME.tar.gz" install.sh uninstall.sh >SHA256SUMS)
(cd "$OUT_DIR" && sha256sum "$PKG_NAME.tar.gz" >"$PKG_NAME.tar.gz.sha256")

# Drop stale signatures from a reused out-dir first: a leftover
# .minisig/.minisig2 from an earlier run must never ride along with
# fresh checksums (install.sh refuses unverifiable signatures).
rm -f "$OUT_DIR/SHA256SUMS.minisig" "$OUT_DIR/SHA256SUMS.minisig2" \
      "$OUT_DIR/$PKG_NAME.tar.gz.sha256.minisig" \
      "$OUT_DIR/$PKG_NAME.tar.gz.sha256.minisig2"

SIGNED=0
SIGNED2=0
if [ -n "${TUNNELLO_MINISIGN_SECRET_KEY:-}" ]; then
  # Sign both checksum files: install.sh prefers <tarball>.sha256 and
  # falls back to SHA256SUMS, and either must be verifiable.
  minisign -S -s "$TUNNELLO_MINISIGN_SECRET_KEY" \
    -m "$OUT_DIR/SHA256SUMS" -x "$OUT_DIR/SHA256SUMS.minisig" \
    || die "minisign Ed25519 signing of SHA256SUMS failed"
  minisign -S -s "$TUNNELLO_MINISIGN_SECRET_KEY" \
    -m "$OUT_DIR/$PKG_NAME.tar.gz.sha256" \
    -x "$OUT_DIR/$PKG_NAME.tar.gz.sha256.minisig" \
    || die "minisign Ed25519 signing of .sha256 file failed"
  SIGNED=1
  if [ -n "${TUNNELLO_MINISIGN2_SECRET_KEY:-}" ]; then
    minisign -S -s "$TUNNELLO_MINISIGN2_SECRET_KEY" \
      -m "$OUT_DIR/SHA256SUMS" -x "$OUT_DIR/SHA256SUMS.minisig2" \
      || die "minisign SLH-DSA signing of SHA256SUMS failed (SLH-DSA needs minisign >= 2.0)"
    minisign -S -s "$TUNNELLO_MINISIGN2_SECRET_KEY" \
      -m "$OUT_DIR/$PKG_NAME.tar.gz.sha256" \
      -x "$OUT_DIR/$PKG_NAME.tar.gz.sha256.minisig2" \
      || die "minisign SLH-DSA signing of .sha256 file failed (SLH-DSA needs minisign >= 2.0)"
    SIGNED2=1
  fi
else
  echo "package.sh: WARNING: package is UNSIGNED (no TUNNELLO_MINISIGN_SECRET_KEY)." >&2
  echo "package.sh: signing is BLOCKED on the operator creating a minisign key offline; see docs/install.md." >&2
fi

SIZE="$(stat -c %s "$TARBALL")"
SHA="$(sha256sum "$TARBALL" | awk '{print $1}')"
echo "package: $PKG_NAME"
echo "tarball=$TARBALL"
echo "tarball_size_bytes=$SIZE"
echo "tarball_sha256=$SHA"
echo "sha256sums=$OUT_DIR/SHA256SUMS"
echo "signed=$SIGNED"
echo "signed2=$SIGNED2"
echo "include_echo=$INCLUDE_ECHO"
