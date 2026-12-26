#!/usr/bin/env bash
# Tunnello installer — one command, checksum-first.
#
# Safety contract (docs/install.md):
#   * The tarball SHA-256 is verified against SHA256SUMS / <tarball>.sha256
#     BEFORE extraction and before running any code from the package.
#     A wrong or missing checksum refuses the install and writes nothing
#     to the prefix (the prefix directory is not even created).
#   * With a minisign public key (--minisign-pubkey or
#     TUNNELLO_MINISIGN_PUBKEY) the SHA256SUMS signature is verified
#     before the checksum is trusted. --require-signature refuses when
#     the key, signature, or minisign tool is missing. Production
#     signing is BLOCKED until the operator creates a key offline;
#     this script never generates one.
#   * Dual-sign (lab.8): the Ed25519 `.minisig` leg is mandatory; the
#     SLH-DSA post-quantum `.minisig2` leg (minisign >= 2.0) is
#     optional to publish but fail-closed to consume — a configured
#     SLH-DSA pubkey makes `.minisig2` mandatory (missing or
#     unverifiable, including a minisign too old for SLH-DSA, refuses:
#     no silent downgrade), a present `.minisig2` with no SLH-DSA
#     pubkey configured refuses (an unverifiable signature is never
#     ignored), and the SLH-DSA leg never stands alone without the
#     Ed25519 leg. Algorithm prefixes are pinned (Ed25519 pubkey RW /
#     signature R[UW]; SLH-DSA U0) so swapped legs refuse.
#   * Tarball entries with absolute paths, "..", symlinks, hardlinks,
#     or device/fifo nodes are refused. MANIFEST per-file hashes are
#     re-verified after extraction, before the `current` symlink moves;
#     files not listed in MANIFEST, MANIFEST paths that are absolute or
#     contain "..", and MANIFEST listing itself are also refused.
#   * An https:// source can never redirect down to http
#     (--proto/--proto-redir pinned to https). Plain http is loopback
#     staging only (or explicit --allow-insecure-http) and may redirect
#     within http/https by design; the checksum/signature gate above is
#     what protects the content on that path (see docs/install.md).
#   * Upgrade installs the new version beside the old, swaps `current`
#     atomically (rename), keeps the old as `previous` for rollback,
#     and never overwrites an existing config or data file. Config
#     files are mode 600.
#   * A --prefix install is a self-contained sandbox: no root, no
#     systemd, no users created, nothing written outside the prefix.
#     Systemd units are copied only with explicit --install-systemd.
set -euo pipefail

# ------------------------------------------------------------------ defaults
TARBALL_SRC=""
URL=""
VERSION=""
REPO="${TUNNELLO_REPO:-}"
TARGET=""
CHECKSUM_SRC=""
SIGNATURE_SRC=""
SIGNATURE2_SRC=""
MINISIGN_PUBKEY="${TUNNELLO_MINISIGN_PUBKEY:-}"
MINISIGN2_PUBKEY="${TUNNELLO_MINISIGN2_PUBKEY:-}"
REQUIRE_SIGNATURE=0
REQUIRE_SIGNATURE2=0
PREFIX=""
PREFIX_GIVEN=0
CONFIG_DIR=""
DATA_DIR=""
ACME_DATA_DIR=""
CERT_DIR=""
INSTALL_SYSTEMD=0
SYSTEMD_DIR=""
CREATE_USERS=-1   # -1 = auto (root + system install), 0 = no, 1 = yes
PATH_LINKS=-1     # -1 = auto (system install), 0 = no
ALLOW_INSECURE_HTTP=0
FORCE=0
DOCTOR_ONLY=0

usage() {
  cat <<'EOF'
Usage: install.sh (--tarball <file|file://|https://> | --url <https://> |
                   --version <v> --repo <owner/repo>) [options]
       install.sh --doctor [--prefix <dir>] [dir options]

Source (exactly one):
  --tarball <src>     local file, file:// URL, or https:// URL
  --url <url>         https:// tarball URL (http:// only for loopback)
  --version <v>       GitHub release version; needs --repo or TUNNELLO_REPO
  --repo <owner/repo> GitHub repository for --version
  --target <triple>   target triple for --version (default: this host)
  --checksum <src>    SHA256SUMS or .sha256 file/URL
                      (default: <tarball>.sha256, then sibling SHA256SUMS)
  --signature <src>   Ed25519 minisign signature of the checksum file
                      (default: <checksum>.minisig / SHA256SUMS.minisig)
  --signature2 <src>  SLH-DSA minisign signature of the checksum file
                      (default: <checksum>.minisig2 / SHA256SUMS.minisig2)
  --minisign-pubkey <file|key>  Ed25519 public key (RW...); verify the
                      .minisig leg before trusting checksums
                      (or env TUNNELLO_MINISIGN_PUBKEY)
  --minisign2-pubkey <file|key> SLH-DSA public key (U0..., minisign
                      >= 2.0); when set, the .minisig2 leg is mandatory
                      (or env TUNNELLO_MINISIGN2_PUBKEY)
  --require-signature refuse to install without a verified Ed25519
                      signature
  --require-signature2 refuse unless BOTH legs verify (implies
                      --require-signature; needs --minisign2-pubkey)
  --allow-insecure-http  allow http:// for non-loopback (not recommended)

Destination:
  --prefix <dir>      sandbox prefix: everything under <dir>
                      (default system layout: /opt/tunnello,
                       config /etc/tunnello, data /var/lib/tunnello)
  --config-dir <dir>  config directory (default depends on prefix)
  --data-dir <dir>    broker data directory
  --acme-data-dir <dir>  ACME state directory
  --cert-dir <dir>    exported cert directory
  --install-systemd [dir]  copy units to dir (default /etc/systemd/system);
                      explicit opt-in, never done for a sandbox install
                      unless a sandbox dir is given
  --create-users / --no-create-users
                      system users tunnello + tunnello-acme
                      (default: create on root system install only)
  --no-path-links     do not link /usr/local/bin/tunnello-* (system install)
  --force             reinstall even if this version is already installed
  --doctor            only run post-install checks, install nothing
  -h, --help          this help
EOF
}

die() { echo "install.sh: error: $*" >&2; exit 1; }
note() { echo "install.sh: $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --tarball) TARBALL_SRC="${2:?--tarball needs a value}"; shift 2 ;;
    --url) URL="${2:?--url needs a value}"; shift 2 ;;
    --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
    --repo) REPO="${2:?--repo needs a value}"; shift 2 ;;
    --target) TARGET="${2:?--target needs a value}"; shift 2 ;;
    --checksum) CHECKSUM_SRC="${2:?--checksum needs a value}"; shift 2 ;;
    --signature) SIGNATURE_SRC="${2:?--signature needs a value}"; shift 2 ;;
    --signature2) SIGNATURE2_SRC="${2:?--signature2 needs a value}"; shift 2 ;;
    --minisign-pubkey) MINISIGN_PUBKEY="${2:?--minisign-pubkey needs a value}"; shift 2 ;;
    --minisign2-pubkey) MINISIGN2_PUBKEY="${2:?--minisign2-pubkey needs a value}"; shift 2 ;;
    --require-signature) REQUIRE_SIGNATURE=1; shift ;;
    --require-signature2) REQUIRE_SIGNATURE2=1; REQUIRE_SIGNATURE=1; shift ;;
    --allow-insecure-http) ALLOW_INSECURE_HTTP=1; shift ;;
    --prefix) PREFIX="${2:?--prefix needs a value}"; PREFIX_GIVEN=1; shift 2 ;;
    --config-dir) CONFIG_DIR="${2:?--config-dir needs a value}"; shift 2 ;;
    --data-dir) DATA_DIR="${2:?--data-dir needs a value}"; shift 2 ;;
    --acme-data-dir) ACME_DATA_DIR="${2:?--acme-data-dir needs a value}"; shift 2 ;;
    --cert-dir) CERT_DIR="${2:?--cert-dir needs a value}"; shift 2 ;;
    --install-systemd)
      INSTALL_SYSTEMD=1
      if [ $# -ge 2 ] && [ "${2#-}" = "$2" ]; then SYSTEMD_DIR="$2"; shift 2; else shift; fi
      ;;
    --create-users) CREATE_USERS=1; shift ;;
    --no-create-users) CREATE_USERS=0; shift ;;
    --no-path-links) PATH_LINKS=0; shift ;;
    --force) FORCE=1; shift ;;
    --doctor) DOCTOR_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "install.sh: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# ------------------------------------------------------------- layout resolve
# Marker file written by a previous install records the layout so that
# --doctor / uninstall / rollback find the same directories.
resolve_layout() {
  if [ "$PREFIX_GIVEN" = "1" ]; then
    [ -n "$PREFIX" ] || die "--prefix must not be empty"
    case "$PREFIX" in /*) ;; *) PREFIX="$PWD/$PREFIX" ;; esac
    CONFIG_DIR="${CONFIG_DIR:-$PREFIX/etc/tunnello}"
    DATA_DIR="${DATA_DIR:-$PREFIX/var/lib/tunnello}"
    ACME_DATA_DIR="${ACME_DATA_DIR:-$PREFIX/var/lib/tunnello-acme}"
    CERT_DIR="${CERT_DIR:-$PREFIX/var/lib/tunnello-certs}"
  else
    PREFIX="/opt/tunnello"
    CONFIG_DIR="${CONFIG_DIR:-/etc/tunnello}"
    DATA_DIR="${DATA_DIR:-/var/lib/tunnello}"
    ACME_DATA_DIR="${ACME_DATA_DIR:-/var/lib/tunnello-acme}"
    CERT_DIR="${CERT_DIR:-/var/lib/tunnello-certs}"
  fi
  # A recorded layout (marker) fills in anything not given explicitly,
  # so --doctor against an existing prefix checks the real directories.
  local marker="$PREFIX/.tunnello-install"
  if [ -f "$marker" ]; then
    local k v
    while IFS='=' read -r k v; do
      case "$k" in
        config_dir) [ -z "${CONFIG_DIR_WAS_GIVEN:-}" ] && CONFIG_DIR="$v" ;;
        data_dir) [ -z "${DATA_DIR_WAS_GIVEN:-}" ] && DATA_DIR="$v" ;;
        acme_data_dir) [ -z "${ACME_DATA_DIR_WAS_GIVEN:-}" ] && ACME_DATA_DIR="$v" ;;
        cert_dir) [ -z "${CERT_DIR_WAS_GIVEN:-}" ] && CERT_DIR="$v" ;;
      esac
    done <"$marker"
  fi
}
[ -n "$CONFIG_DIR" ] && CONFIG_DIR_WAS_GIVEN=1
[ -n "$DATA_DIR" ] && DATA_DIR_WAS_GIVEN=1
[ -n "$ACME_DATA_DIR" ] && ACME_DATA_DIR_WAS_GIVEN=1
[ -n "$CERT_DIR" ] && CERT_DIR_WAS_GIVEN=1
resolve_layout

refuse_dangerous_prefix() {
  local p
  p="$(realpath -m "$PREFIX")"
  case "$p" in
    /|/usr|/usr/local|/etc|/var|/var/lib|/opt|/home|/root|"$HOME")
      die "refusing dangerous prefix: $p" ;;
  esac
  [ -n "$p" ] || die "refusing empty prefix"
}

# --------------------------------------------------------------------- doctor
DOCTOR_FAIL=0
doctor_ok()   { echo "doctor: ok: $*"; }
doctor_warn() { echo "doctor: WARN: $*"; }
doctor_fail() { echo "doctor: FAIL: $*"; DOCTOR_FAIL=1; }

run_doctor() {
  DOCTOR_FAIL=0
  local current="$PREFIX/current"
  if [ -L "$current" ] && [ -d "$current" ]; then
    doctor_ok "current -> $(readlink "$current")"
  else
    doctor_fail "current symlink missing or dangling: $current"
    echo "doctor: RESULT FAIL"
    return 1
  fi
  local b out rc
  for b in tunnello-broker tunnello-client tunnello-acme; do
    if [ -x "$current/bin/$b" ]; then
      out="$("$current/bin/$b" --help 2>&1)" && rc=0 || rc=$?
      # tunnello-acme --help prints usage and exits 2 by design.
      if [ "$b" = "tunnello-acme" ]; then
        if [ "$rc" = "2" ] && printf '%s' "$out" | grep -q 'tunnello-acme'; then
          doctor_ok "$b --help (usage, exit 2 by design)"
        else
          doctor_fail "$b --help exit=$rc, expected usage with exit 2"
        fi
      elif [ "$rc" = "0" ]; then
        doctor_ok "$b --help exit 0"
      else
        doctor_fail "$b --help exit=$rc, expected 0"
      fi
    else
      doctor_fail "binary missing/not executable: $current/bin/$b"
    fi
  done
  if [ -e "$current/bin/tunnello-echo" ]; then
    if [ -x "$current/bin/tunnello-echo" ] && "$current/bin/tunnello-echo" --help >/dev/null 2>&1; then
      doctor_ok "tunnello-echo --help exit 0 (test package)"
    else
      doctor_fail "tunnello-echo present but --help failed"
    fi
  fi
  local name f mode
  for name in broker client acme; do
    f="$CONFIG_DIR/$name.env"
    if [ -f "$f" ]; then
      mode="$(stat -c %a "$f")"
      if [ "$mode" = "600" ]; then
        doctor_ok "config $f mode 600"
      else
        doctor_fail "config $f mode $mode, expected 600"
      fi
      if grep -Eq 'tnl_[A-Za-z0-9_-]{20,}' "$f"; then
        doctor_fail "config $f appears to contain a raw token; tokens belong in a 600 token file, never in env config"
      fi
      if grep -q 'example\.invalid' "$f"; then
        doctor_warn "config $f still contains example.invalid; edit before starting services"
      fi
    else
      doctor_fail "config missing: $f"
    fi
    [ -f "$CONFIG_DIR/$name.env.example" ] \
      || doctor_warn "config example missing: $CONFIG_DIR/$name.env.example"
  done
  local unit directive
  for unit in tunnello-broker.service tunnello-client.service \
              tunnello-acme.service tunnello-acme.timer; do
    if [ -f "$current/packaging/systemd/$unit" ]; then
      doctor_ok "unit present: $unit"
    else
      doctor_fail "unit missing: $current/packaging/systemd/$unit"
    fi
  done
  for directive in 'User=tunnello' 'ProtectSystem=strict' 'ProtectHome=yes' \
                   'PrivateTmp=yes' 'NoNewPrivileges=yes' \
                   'CapabilityBoundingSet=CAP_NET_BIND_SERVICE' \
                   'AmbientCapabilities=CAP_NET_BIND_SERVICE' \
                   'ProtectKernelTunables=yes' 'ProtectKernelModules=yes' \
                   'ProtectControlGroups=yes' \
                   'RestrictAddressFamilies=' 'SystemCallFilter=@system-service' \
                   'ReadWritePaths=/var/lib/tunnello' 'Restart=on-failure' \
                   'LimitNOFILE='; do
    if grep -qxF "$directive" "$current/packaging/systemd/tunnello-broker.service" 2>/dev/null \
       || grep -qF "$directive" "$current/packaging/systemd/tunnello-broker.service" 2>/dev/null; then
      :
    else
      doctor_fail "broker unit missing hardening directive: $directive"
    fi
  done
  [ "$DOCTOR_FAIL" = "0" ] && doctor_ok "broker unit hardening directives present"
  if command -v systemd-analyze >/dev/null 2>&1; then
    # Advisory in a sandbox: unit paths/users describe the system layout,
    # so verify can legitimately complain there. Never a hard failure
    # for a --prefix install; reported verbatim either way.
    local verify_out
    if verify_out="$(systemd-analyze verify \
        "$current/packaging/systemd/tunnello-broker.service" \
        "$current/packaging/systemd/tunnello-client.service" \
        "$current/packaging/systemd/tunnello-acme.service" \
        "$current/packaging/systemd/tunnello-acme.timer" 2>&1)"; then
      doctor_ok "systemd-analyze verify clean"
    else
      doctor_warn "systemd-analyze verify reported (advisory in sandbox): $(printf '%s' "$verify_out" | head -n 3 | tr '\n' ';')"
    fi
  else
    doctor_warn "systemd-analyze not available; unit verify skipped"
  fi
  local d
  for d in "$DATA_DIR" "$ACME_DATA_DIR" "$CERT_DIR"; do
    if [ -d "$d" ]; then
      doctor_ok "data dir present: $d (mode $(stat -c %a "$d"))"
    else
      doctor_fail "data dir missing: $d"
    fi
  done
  if [ ! -f "$CERT_DIR/fullchain.pem" ] || [ ! -f "$CERT_DIR/privkey.pem" ]; then
    doctor_warn "no exported cert pair in $CERT_DIR yet (ACME issuance not done)"
  fi
  if [ "$DOCTOR_FAIL" = "0" ]; then
    echo "doctor: RESULT PASS"
    return 0
  fi
  echo "doctor: RESULT FAIL"
  return 1
}

if [ "$DOCTOR_ONLY" = "1" ]; then
  refuse_dangerous_prefix
  run_doctor
  exit $?
fi

# --------------------------------------------------------------- source fetch
SOURCES=0
[ -n "$TARBALL_SRC" ] && SOURCES=$((SOURCES + 1))
[ -n "$URL" ] && SOURCES=$((SOURCES + 1))
[ -n "$VERSION" ] && SOURCES=$((SOURCES + 1))
[ "$SOURCES" = "1" ] || die "give exactly one of --tarball, --url, --version (see --help)"
refuse_dangerous_prefix

host_target() {
  case "$(uname -m)" in
    x86_64) echo "x86_64-unknown-linux-gnu" ;;
    aarch64|arm64) echo "aarch64-unknown-linux-gnu" ;;
    *) die "unsupported host arch $(uname -m); pass --target explicitly" ;;
  esac
}

if [ -n "$VERSION" ]; then
  [ -n "$REPO" ] || die "--version needs --repo <owner/repo> or TUNNELLO_REPO (no repository is hard-coded)"
  case "$VERSION" in *[!0-9A-Za-z._+-]*|*..*) die "invalid version: $VERSION" ;; esac
  TARGET="${TARGET:-$(host_target)}"
  URL="https://github.com/$REPO/releases/download/v$VERSION/tunnello-$VERSION-$TARGET.tar.gz"
  note "release URL: $URL"
fi
if [ -n "$URL" ]; then
  TARBALL_SRC="$URL"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/tunnello-install.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

is_url() { case "$1" in http://*|https://*|file://*) return 0 ;; *) return 1 ;; esac; }

check_http_allowed() { # url
  case "$1" in
    https://*|file://*) ;;
    http://127.0.0.1*|http://localhost*|http://\[::1\]*) ;;
    http://*)
      if [ "$ALLOW_INSECURE_HTTP" = "1" ]; then
        note "WARNING: plain http download allowed by --allow-insecure-http: $1"
      else
        die "refusing plain http for non-loopback URL (use https, or --allow-insecure-http if you accept the risk): $1"
      fi
      ;;
    *) die "unsupported URL scheme: $1" ;;
  esac
}

# curl_fetch <url> <dst> <max-time>: the only curl call site.
# SL-1: an https:// URL is pinned to https for the request AND every
# redirect (--proto-redir '=https'), so an https origin cannot bounce
# the download down to plain http past check_http_allowed. A plain
# http:// URL reaches here only for loopback staging or explicit
# --allow-insecure-http; it may redirect within http/https (staging
# servers do), which is the documented trade-off — content is still
# gated by the mandatory checksum/signature verification.
curl_fetch() {
  local src="$1" dst="$2" max_time="$3"
  case "$src" in
    https://*)
      curl -fsSL --proto '=https' --proto-redir '=https' \
        --max-time "$max_time" -o "$dst" "$src"
      ;;
    http://*)
      curl -fsSL --proto '=http,https' --proto-redir '=http,https' \
        --max-time "$max_time" -o "$dst" "$src"
      ;;
    *) return 1 ;;
  esac
}

# fetch <src> <dst>: local path copy, file:// copy, http(s) via curl.
fetch() {
  local src="$1" dst="$2"
  case "$src" in
    file://*)
      local path="${src#file://}"
      case "$path" in localhost/*) path="/${path#localhost/}" ;; esac
      [ -f "$path" ] || die "file not found: $path"
      cp "$path" "$dst"
      ;;
    http://*|https://*)
      check_http_allowed "$src"
      command -v curl >/dev/null 2>&1 || die "curl is required for URL installs"
      curl_fetch "$src" "$dst" 600 \
        || die "download failed: $src"
      ;;
    *)
      [ -f "$src" ] || die "file not found: $src"
      cp "$src" "$dst"
      ;;
  esac
}

# try_fetch <src> <dst>: like fetch but returns nonzero instead of dying
# (for probing default checksum/signature locations).
try_fetch() {
  local src="$1" dst="$2"
  case "$src" in
    file://*)
      local path="${src#file://}"
      case "$path" in localhost/*) path="/${path#localhost/}" ;; esac
      [ -f "$path" ] && cp "$path" "$dst"
      ;;
    http://*|https://*)
      check_http_allowed "$src"
      curl_fetch "$src" "$dst" 120 2>/dev/null
      ;;
    *)
      [ -f "$src" ] && cp "$src" "$dst"
      ;;
  esac
}

TARBALL_NAME="$(basename "${TARBALL_SRC%%\?*}")"
case "$TARBALL_NAME" in
  *.tar.gz) ;;
  *) die "tarball name must end in .tar.gz: $TARBALL_NAME" ;;
esac
fetch "$TARBALL_SRC" "$WORK/$TARBALL_NAME"
note "fetched $TARBALL_NAME ($(stat -c %s "$WORK/$TARBALL_NAME") bytes); verifying before extraction"

# ------------------------------------------------------- checksum (mandatory)
# Default locations, in order: <tarball>.sha256, sibling SHA256SUMS.
CHECKSUM_FILE="$WORK/checksum.txt"
CHECKSUM_KIND=""
if [ -n "$CHECKSUM_SRC" ]; then
  fetch "$CHECKSUM_SRC" "$CHECKSUM_FILE" \
    || die "cannot fetch checksum: $CHECKSUM_SRC"
  CHECKSUM_KIND="explicit"
else
  if try_fetch "${TARBALL_SRC}.sha256" "$CHECKSUM_FILE"; then
    CHECKSUM_KIND="sha256-file"
    CHECKSUM_SRC="${TARBALL_SRC}.sha256"
  else
    local_sums=""
    case "$TARBALL_SRC" in
      */*) local_sums="${TARBALL_SRC%/*}/SHA256SUMS" ;;
      *) local_sums="SHA256SUMS" ;;
    esac
    if try_fetch "$local_sums" "$CHECKSUM_FILE"; then
      CHECKSUM_KIND="sha256sums"
      CHECKSUM_SRC="$local_sums"
    fi
  fi
fi
if [ -z "$CHECKSUM_KIND" ]; then
  die "no checksum found for $TARBALL_NAME (tried ${TARBALL_SRC}.sha256 and sibling SHA256SUMS); refusing to install unverified code. Nothing was written to $PREFIX."
fi

# ------------------------------------------- signature (before trusting sums)
# Dual-sign (lab.8): Ed25519 `.minisig` mandatory leg + SLH-DSA
# `.minisig2` optional leg, fail-closed both ways (see header).
pubkey_b64() { # <pubkey-file|raw-key> -> base64 key line
  if [ -f "$1" ]; then sed -n '2p' "$1" | tr -d ' \r'; else printf '%s' "$1"; fi
}
sig_b64() { sed -n '2p' "$1" | tr -d ' \r'; } # <signature-file>
verify_minisig() { # <pubkey-file|raw-key> <sig-file> <label>
  if [ -f "$1" ]; then
    minisign -V -p "$1" -m "$CHECKSUM_FILE" -x "$2" >/dev/null
  else
    minisign -V -P "$1" -m "$CHECKSUM_FILE" -x "$2" >/dev/null
  fi || die "minisign $3 signature verification FAILED for checksum file (wrong key, tampered checksum/signature, or minisign too old for the algorithm); refusing. Nothing was written to $PREFIX."
}

if [ -n "$SIGNATURE_SRC" ] && [ -z "$MINISIGN_PUBKEY" ]; then
  die "--signature given but no Ed25519 public key (--minisign-pubkey / TUNNELLO_MINISIGN_PUBKEY) to verify it with; refusing to ignore an unverifiable signature. Nothing was written to $PREFIX."
fi
if [ -n "$SIGNATURE2_SRC" ] && [ -z "$MINISIGN2_PUBKEY" ]; then
  die "--signature2 given but no SLH-DSA public key (--minisign2-pubkey / TUNNELLO_MINISIGN2_PUBKEY) to verify it with; refusing to ignore an unverifiable signature. Nothing was written to $PREFIX."
fi
if [ -n "$MINISIGN2_PUBKEY" ] && [ -z "$MINISIGN_PUBKEY" ]; then
  die "SLH-DSA public key configured without the Ed25519 public key; the Ed25519 leg is mandatory and SLH-DSA never stands alone. Nothing was written to $PREFIX."
fi
if [ "$REQUIRE_SIGNATURE" = "1" ] && [ -z "$MINISIGN_PUBKEY" ]; then
  die "--require-signature given but no minisign public key (--minisign-pubkey / TUNNELLO_MINISIGN_PUBKEY); refusing. Production signing is BLOCKED until the operator creates a key offline. Nothing was written to $PREFIX."
fi
if [ "$REQUIRE_SIGNATURE2" = "1" ] && [ -z "$MINISIGN2_PUBKEY" ]; then
  die "--require-signature2 given but no SLH-DSA public key (--minisign2-pubkey / TUNNELLO_MINISIGN2_PUBKEY); refusing. Nothing was written to $PREFIX."
fi
if [ -n "$MINISIGN_PUBKEY" ]; then
  command -v minisign >/dev/null 2>&1 \
    || die "minisign public key given but minisign tool is not installed; refusing to skip signature verification. Nothing was written to $PREFIX."
  case "$(pubkey_b64 "$MINISIGN_PUBKEY")" in
    RW*) ;;
    *) die "Ed25519 public key expected for --minisign-pubkey (base64 RW...); refusing a wrong-algorithm key. Nothing was written to $PREFIX." ;;
  esac
  SIG_FILE="$WORK/checksum.minisig"
  if [ -n "$SIGNATURE_SRC" ]; then
    fetch "$SIGNATURE_SRC" "$SIG_FILE" || die "cannot fetch signature: $SIGNATURE_SRC"
  else
    # SHA256SUMS.minisig next to the checksum source; for a .sha256
    # checksum the signature covers that file (<checksum>.minisig).
    if ! try_fetch "${CHECKSUM_SRC}.minisig" "$SIG_FILE"; then
      die "no Ed25519 signature found at ${CHECKSUM_SRC}.minisig; refusing. Nothing was written to $PREFIX."
    fi
  fi
  case "$(sig_b64 "$SIG_FILE")" in
    R[UW]*) ;;
    *) die "signature at ${SIGNATURE_SRC:-${CHECKSUM_SRC}.minisig} is not an Ed25519 minisign signature (base64 R[UW]...); refusing. Nothing was written to $PREFIX." ;;
  esac
  verify_minisig "$MINISIGN_PUBKEY" "$SIG_FILE" "Ed25519"
  note "minisign Ed25519 signature verified"
  # SLH-DSA leg: probe the default location next to the checksum
  # source (one extra request on https; a 404 means Ed25519-only).
  SIG2_FILE="$WORK/checksum.minisig2"
  HAVE_SIG2=0
  if [ -n "$SIGNATURE2_SRC" ]; then
    fetch "$SIGNATURE2_SRC" "$SIG2_FILE" || die "cannot fetch signature2: $SIGNATURE2_SRC"
    HAVE_SIG2=1
  elif try_fetch "${CHECKSUM_SRC}.minisig2" "$SIG2_FILE"; then
    HAVE_SIG2=1
  fi
  if [ -n "$MINISIGN2_PUBKEY" ]; then
    case "$(pubkey_b64 "$MINISIGN2_PUBKEY")" in
      U0*) ;;
      *) die "SLH-DSA public key expected for --minisign2-pubkey (base64 U0..., minisign >= 2.0); refusing a wrong-algorithm key. Nothing was written to $PREFIX." ;;
    esac
    if [ "$HAVE_SIG2" != "1" ]; then
      die "SLH-DSA public key configured but no .minisig2 signature found at ${CHECKSUM_SRC}.minisig2; refusing to downgrade to Ed25519-only. Nothing was written to $PREFIX."
    fi
    case "$(sig_b64 "$SIG2_FILE")" in
      U0*) ;;
      *) die "signature2 at ${SIGNATURE2_SRC:-${CHECKSUM_SRC}.minisig2} is not an SLH-DSA minisign signature (base64 U0...); refusing. Nothing was written to $PREFIX." ;;
    esac
    verify_minisig "$MINISIGN2_PUBKEY" "$SIG2_FILE" "SLH-DSA"
    note "minisign SLH-DSA signature verified (dual-sign)"
  elif [ "$HAVE_SIG2" = "1" ]; then
    die "package carries an SLH-DSA signature (.minisig2) but no SLH-DSA public key is configured (--minisign2-pubkey / TUNNELLO_MINISIGN2_PUBKEY); refusing to ignore an unverifiable signature. Nothing was written to $PREFIX."
  fi
elif [ "$REQUIRE_SIGNATURE" = "1" ]; then
  die "--require-signature given but signature verification did not run; refusing"
else
  note "WARNING: no minisign public key configured; checksum is verified but its origin is not authenticated (signing BLOCK: operator key offline, see docs/install.md)"
fi

# Expected hash: line for our tarball in SHA256SUMS, or the single
# hash in a .sha256 file (with or without a filename).
EXPECTED_SHA="$(
  awk -v name="$TARBALL_NAME" '
    {
      hash = $1; file = $2
      sub(/^\*/, "", file)
      n = split(file, parts, "/"); base = parts[n]
      if (base == name && hash ~ /^[0-9a-fA-F]{64}$/) { print tolower(hash); exit }
    }' "$CHECKSUM_FILE"
)"
if [ -z "$EXPECTED_SHA" ]; then
  # Bare-hash .sha256 file with no filename column.
  EXPECTED_SHA="$(awk 'NF == 1 && $1 ~ /^[0-9a-fA-F]{64}$/ { print tolower($1); exit }' "$CHECKSUM_FILE")"
fi
[ -n "$EXPECTED_SHA" ] \
  || die "checksum file $CHECKSUM_SRC has no SHA-256 entry for $TARBALL_NAME; refusing. Nothing was written to $PREFIX."
ACTUAL_SHA="$(sha256sum "$WORK/$TARBALL_NAME" | awk '{print $1}')"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  die "SHA-256 mismatch for $TARBALL_NAME: expected $EXPECTED_SHA, got $ACTUAL_SHA; refusing to extract or run anything. Nothing was written to $PREFIX."
fi
note "sha256 verified: $ACTUAL_SHA"

# ------------------------------------------------- tarball structure safety
# Reject absolute paths, "..", and any non-regular entry (symlink,
# hardlink, device, fifo) before extraction.
tar -tzf "$WORK/$TARBALL_NAME" >"$WORK/entries.txt" \
  || die "tarball is not a readable .tar.gz"
while IFS= read -r entry; do
  case "$entry" in
    /*|*../*|../*|*/..|..)
      die "refusing tarball with unsafe path entry: $entry" ;;
  esac
done <"$WORK/entries.txt"
# Verbose listing: first char is the entry type (d=dir, -=file).
if tar -tvzf "$WORK/$TARBALL_NAME" | awk '$1 !~ /^[d-]/ { bad=1 } END { exit bad }'; then
  :
else
  die "refusing tarball containing symlink/hardlink/device/fifo entries"
fi
TOP_DIRS="$(awk -F/ 'NF > 1 { print $1 }' "$WORK/entries.txt" | sort -u)"
[ "$(printf '%s\n' "$TOP_DIRS" | wc -l)" = "1" ] \
  || die "tarball must contain exactly one top-level directory"
TOP_DIR="$(printf '%s' "$TOP_DIRS" | head -n1)"
case "$TOP_DIR" in
  tunnello-*) ;;
  *) die "unexpected top-level directory in tarball: $TOP_DIR" ;;
esac

mkdir -p "$WORK/extract"
tar -xzf "$WORK/$TARBALL_NAME" -C "$WORK/extract" --no-same-owner --no-same-permissions \
  || die "tarball extraction failed"
PKG_DIR="$WORK/extract/$TOP_DIR"
[ -f "$PKG_DIR/MANIFEST" ] || die "package has no MANIFEST; refusing"
PKG_VERSION="$(sed -n 's/^version=//p' "$PKG_DIR/MANIFEST" | head -n1)"
PKG_TARGET="$(sed -n 's/^target=//p' "$PKG_DIR/MANIFEST" | head -n1)"
[ -n "$PKG_VERSION" ] || die "MANIFEST has no version; refusing"
case "$PKG_VERSION" in
  *[!0-9A-Za-z._+-]*|*..*) die "MANIFEST version is invalid: $PKG_VERSION" ;;
esac
for b in tunnello-broker tunnello-client tunnello-acme; do
  [ -f "$PKG_DIR/bin/$b" ] || die "package is missing bin/$b; refusing"
done
# Re-verify every MANIFEST file hash before anything is installed/run.
# SL-3: the [files] list must be exactly the extracted file set (plus
# MANIFEST itself, which must not list itself) — an unlisted extra file
# is refused, as is any listed path that is absolute or contains ".."
# (checked before sha256sum -c ever sees it). Malformed lines and
# duplicate entries are refused too.
awk '/^\[files\]$/ { in_files=1; next }
     in_files {
       if (NF != 2) bad=1
       else if ($1 !~ /^[0-9a-f]{64}$/) bad=1
       else print $2
     }
     END { exit bad }' "$PKG_DIR/MANIFEST" >"$WORK/manifest-listed.txt" \
  || die "MANIFEST [files] section is malformed; refusing"
[ -s "$WORK/manifest-listed.txt" ] \
  || die "MANIFEST [files] section is empty; refusing"
while IFS= read -r listed; do
  case "$listed" in
    /*|*../*|../*|*/..|..)
      die "MANIFEST lists an unsafe path (absolute or ..): $listed; refusing" ;;
    MANIFEST)
      die "MANIFEST lists itself; refusing" ;;
    ./*|*//*|*\\*)
      die "MANIFEST lists a non-canonical path: $listed; refusing" ;;
  esac
done <"$WORK/manifest-listed.txt"
if [ -n "$(LC_ALL=C sort "$WORK/manifest-listed.txt" | uniq -d)" ]; then
  die "MANIFEST lists a file more than once; refusing"
fi
# Non-regular extracted entries (symlink/device/fifo) were already
# refused at the tar listing; check again on disk as defence in depth.
if [ -n "$(cd "$PKG_DIR" && find . ! -type f ! -type d -print -quit)" ]; then
  die "package contains a non-regular file entry; refusing"
fi
{ cat "$WORK/manifest-listed.txt"; echo "MANIFEST"; } | LC_ALL=C sort \
  >"$WORK/manifest-expected.txt"
(cd "$PKG_DIR" && find . -type f | sed 's|^\./||' | LC_ALL=C sort) \
  >"$WORK/manifest-actual.txt"
if ! cmp -s "$WORK/manifest-expected.txt" "$WORK/manifest-actual.txt"; then
  die "package file set does not match MANIFEST (extra or missing files: $(diff "$WORK/manifest-expected.txt" "$WORK/manifest-actual.txt" | head -n 5 | tr '\n' ' ')); refusing"
fi
(
  cd "$PKG_DIR"
  awk '/^\[files\]$/ { in_files=1; next } in_files && NF == 2 { print $1 "  " $2 }' MANIFEST \
    | sha256sum -c --quiet -
) || die "MANIFEST per-file hash verification failed; refusing"
note "package manifest verified: version=$PKG_VERSION target=${PKG_TARGET:-unknown}"

# ------------------------------------------------------------------- install
# Everything above wrote only to a temp dir. The prefix is touched
# only from here on, after checksum + structure + manifest checks.
VERSION_DIR="$PREFIX/versions/$PKG_VERSION"
CURRENT_LINK="$PREFIX/current"
PREVIOUS_LINK="$PREFIX/previous"
OLD_VERSION=""
if [ -L "$CURRENT_LINK" ]; then
  OLD_VERSION="$(basename "$(readlink "$CURRENT_LINK")")"
fi
if [ "$OLD_VERSION" = "$PKG_VERSION" ] && [ "$FORCE" = "0" ] && [ -d "$VERSION_DIR" ]; then
  note "version $PKG_VERSION already installed and current; nothing to do (use --force to reinstall)"
  run_doctor
  exit $?
fi

mkdir -p "$PREFIX/versions" "$PREFIX/bin"
STAGING="$PREFIX/.staging.$$"
rm -rf "$STAGING"
mkdir -p "$STAGING"
cp -a "$PKG_DIR/." "$STAGING/"
chmod 0755 "$STAGING/bin/"* "$STAGING/scripts/"*.sh "$STAGING/packaging/acme-export-cert.sh"
if [ -d "$VERSION_DIR" ]; then
  # Same version reinstalled with --force: swap the directory aside,
  # move the new one in, then drop the old copy.
  mv "$VERSION_DIR" "$PREFIX/.old.$$"
  mv "$STAGING" "$VERSION_DIR"
  rm -rf "$PREFIX/.old.$$"
else
  mv "$STAGING" "$VERSION_DIR"
fi

# Atomic symlink swap: build a temp symlink, rename over the target.
swap_link() { # target linkpath
  local tmp="$2.tmp.$$"
  rm -f "$tmp"
  ln -s "$1" "$tmp"
  mv -Tf "$tmp" "$2"
}
if [ -n "$OLD_VERSION" ] && [ "$OLD_VERSION" != "$PKG_VERSION" ] \
   && [ -d "$PREFIX/versions/$OLD_VERSION" ]; then
  swap_link "versions/$OLD_VERSION" "$PREVIOUS_LINK"
fi
swap_link "versions/$PKG_VERSION" "$CURRENT_LINK"
for b in tunnello-broker tunnello-client tunnello-acme tunnello-echo; do
  if [ -e "$VERSION_DIR/bin/$b" ]; then
    swap_link "../current/bin/$b" "$PREFIX/bin/$b"
  elif [ -L "$PREFIX/bin/$b" ]; then
    rm -f "$PREFIX/bin/$b"
  fi
done
note "installed version $PKG_VERSION at $VERSION_DIR (current -> versions/$PKG_VERSION${OLD_VERSION:+, previous=$OLD_VERSION})"

# Config: examples always refreshed; live config created once (600)
# and never overwritten on upgrade. Existing config mode is tightened
# to 600 if it drifted (reported, not silent).
mkdir -p "$CONFIG_DIR"
for name in broker client acme; do
  install -m 0644 "$VERSION_DIR/packaging/config/$name.env.example" \
    "$CONFIG_DIR/$name.env.example"
  if [ -f "$CONFIG_DIR/$name.env" ]; then
    mode="$(stat -c %a "$CONFIG_DIR/$name.env")"
    if [ "$mode" != "600" ]; then
      chmod 600 "$CONFIG_DIR/$name.env"
      note "config $CONFIG_DIR/$name.env kept (mode tightened $mode -> 600)"
    else
      note "config $CONFIG_DIR/$name.env kept unchanged (mode 600)"
    fi
  else
    install -m 0600 "$VERSION_DIR/packaging/config/$name.env.example" \
      "$CONFIG_DIR/$name.env"
    note "config $CONFIG_DIR/$name.env created from example (mode 600); edit before starting services"
  fi
done

# Data directories: created if missing, contents never touched.
mkdir -p "$DATA_DIR" "$ACME_DATA_DIR" "$CERT_DIR"
chmod 700 "$DATA_DIR" "$ACME_DATA_DIR" 2>/dev/null || true
chmod 750 "$CERT_DIR" 2>/dev/null || true

# Record layout for doctor/uninstall/rollback.
{
  echo "prefix=$PREFIX"
  echo "config_dir=$CONFIG_DIR"
  echo "data_dir=$DATA_DIR"
  echo "acme_data_dir=$ACME_DATA_DIR"
  echo "cert_dir=$CERT_DIR"
  echo "version=$PKG_VERSION"
} >"$PREFIX/.tunnello-install"
chmod 644 "$PREFIX/.tunnello-install"

# ------------------------------------------------- system-only extras (opt-in)
IS_SYSTEM=0
[ "$PREFIX_GIVEN" = "0" ] && IS_SYSTEM=1
if [ "$CREATE_USERS" = "-1" ]; then
  if [ "$IS_SYSTEM" = "1" ] && [ "$(id -u)" = "0" ]; then CREATE_USERS=1; else CREATE_USERS=0; fi
fi
if [ "$CREATE_USERS" = "1" ]; then
  [ "$(id -u)" = "0" ] || die "--create-users needs root"
  for u in tunnello tunnello-acme; do
    if ! id "$u" >/dev/null 2>&1; then
      home="/var/lib/$u"
      useradd --system --home-dir "$home" --shell /usr/sbin/nologin "$u" \
        || die "useradd $u failed"
      note "created system user $u"
    fi
  done
  chown tunnello:tunnello "$DATA_DIR"
  chown tunnello-acme:tunnello-acme "$ACME_DATA_DIR"
  # Cert export dir: ACME writes, broker group reads, nobody else.
  chown tunnello-acme:tunnello "$CERT_DIR"
  chmod 2750 "$CERT_DIR"
  mkdir -p /etc/tunnello-acme
  chown root:tunnello-acme /etc/tunnello-acme
  chmod 750 /etc/tunnello-acme
  chown root:tunnello "$CONFIG_DIR" 2>/dev/null || true
  chmod 750 "$CONFIG_DIR" 2>/dev/null || true
fi

if [ "$PATH_LINKS" = "-1" ]; then
  if [ "$IS_SYSTEM" = "1" ]; then PATH_LINKS=1; else PATH_LINKS=0; fi
fi
if [ "$PATH_LINKS" = "1" ] && [ "$IS_SYSTEM" = "1" ]; then
  for b in tunnello-broker tunnello-client tunnello-acme; do
    ln -sfn "$PREFIX/current/bin/$b" "/usr/local/bin/$b"
  done
  note "linked /usr/local/bin/tunnello-{broker,client,acme} -> $PREFIX/current/bin/"
fi

if [ "$INSTALL_SYSTEMD" = "1" ]; then
  SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
  if [ "$SYSTEMD_DIR" = "/etc/systemd/system" ] && [ "$(id -u)" != "0" ]; then
    die "installing units to /etc/systemd/system needs root (or pass a sandbox dir)"
  fi
  mkdir -p "$SYSTEMD_DIR"
  for unit in tunnello-broker.service tunnello-client.service \
              tunnello-acme.service tunnello-acme.timer; do
    install -m 0644 "$VERSION_DIR/packaging/systemd/$unit" "$SYSTEMD_DIR/$unit"
  done
  note "systemd units copied to $SYSTEMD_DIR (not enabled or started)"
  if [ "$SYSTEMD_DIR" = "/etc/systemd/system" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || note "WARNING: systemctl daemon-reload failed"
    note "enable explicitly when config is ready: systemctl enable --now tunnello-broker tunnello-acme.timer"
  fi
fi

note "running post-install doctor"
run_doctor
