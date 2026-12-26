#!/usr/bin/env bash
# Tunnello packaging staging test — 13 checks, sandbox only.
#
# Runs entirely in a temp directory: packages release binaries
# (broker+client+acme+echo), installs from a loopback http server and
# from file:// into a sandbox prefix, drives a real HTTP tunnel over
# WSS loopback with the installed binaries, upgrades, rolls back,
# uninstalls, and verifies checksum/signature refusals write nothing.
# No real systemd, no root, no writes outside the temp work dir
# (except the cargo build under the repo target/ via package.sh).
#
# Execution order note: check 11 (rollback) runs before check 10
# (uninstall) because uninstall removes the versions rollback needs;
# the final table is printed in numeric order 1..13. Check 13 covers
# the QC Wave 2 SL-1/SL-3/SL-5 regressions (https redirect downgrade,
# MANIFEST extra/unsafe entries, build-lock timeout).
# Exit code is nonzero if any check FAILs. Tokens are never printed
# and token/store files are deleted during cleanup.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Background helpers must not inherit caller fds: when this script
# runs under `flock <lockfile>`, a leaked server holding the lock fd
# would keep the cargo lock after the script exits (Wave 6 QC).
# Call only inside a subshell, before exec.
close_inherited_fds() {
  local n
  for n in $(seq 3 64); do eval "exec ${n}>&-" 2>/dev/null || true; done
}

KEEP_WORK=0
SKIP_PACKAGE_BUILD=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep-work) KEEP_WORK=1; shift ;;
    --skip-package-build) SKIP_PACKAGE_BUILD=1; shift ;;
    -h|--help)
      echo "Usage: scripts/test-packaging.sh [--keep-work] [--skip-package-build]"
      echo "  --keep-work          keep the temp work dir (evidence) after the run"
      echo "  --skip-package-build package existing target/release binaries"
      exit 0 ;;
    *) echo "test-packaging.sh: unknown option: $1" >&2; exit 2 ;;
  esac
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/tunnello-packaging-test.XXXXXX")"
DIST="$WORK/dist"
DIST2="$WORK/dist2"
PREFIX="$WORK/prefix"
LOG="$WORK/test-packaging.log"
mkdir -p "$DIST" "$DIST2"
PIDS=()
declare -A RESULT=()
declare -A DETAIL=()

log() { echo "$*" | tee -a "$LOG"; }

kill_procs() {
  local pid
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && wait "$pid" 2>/dev/null || true
  done
  PIDS=()
}

cleanup() {
  kill_procs
  # Secrets never survive the test, even with --keep-work.
  rm -f "$WORK/token.txt" "$WORK/store.json" "$WORK/tls-ca-key.pem" "$WORK/tls-key.pem" \
        "$PREFIX/var/lib/tunnello/tokens.json" \
        "$PREFIX"/var/lib/tunnello/tokens.json.slug-freeze.json 2>/dev/null || true
  if [ "$KEEP_WORK" = "1" ]; then
    echo "test-packaging: work dir kept at $WORK" >&2
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

record() { # number PASS|FAIL detail
  RESULT[$1]="$2"
  DETAIL[$1]="$3"
  log "check $1: $2 — $3"
}

free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}
port_open() {
  python3 - "$1" <<'PY'
import socket, sys
s = socket.socket(); s.settimeout(2)
sys.exit(0 if s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)
PY
}
now_s() { python3 -c 'import time; print(f"{time.time():.3f}")'; }
elapsed() { python3 -c "print(f'{$2 - $1:.2f}')"; }

VERSION=""
TARGET=""
TARBALL=""
INSTALL_SECS=""
UPGRADE_SECS=""

# --------------------------------------------------------------- check 1
check1() {
  local args=(--out-dir "$DIST" --include-echo)
  [ "$SKIP_PACKAGE_BUILD" = "1" ] && args+=(--skip-build)
  if ! bash scripts/package.sh "${args[@]}" >"$WORK/package.log" 2>&1; then
    record 1 FAIL "package.sh failed; see package.log"
    tail -n 20 "$WORK/package.log" | tee -a "$LOG"
    return 1
  fi
  TARBALL="$(sed -n 's/^tarball=//p' "$WORK/package.log" | head -n1)"
  local size sha
  size="$(sed -n 's/^tarball_size_bytes=//p' "$WORK/package.log" | head -n1)"
  sha="$(sed -n 's/^tarball_sha256=//p' "$WORK/package.log" | head -n1)"
  VERSION="$(basename "$TARBALL" | sed -E 's/^tunnello-([0-9][^-]*)-.*/\1/')"
  TARGET="$(basename "$TARBALL" | sed -E 's/^tunnello-[0-9][^-]*-(.*)\.tar\.gz/\1/')"
  if [ -f "$TARBALL" ] && [ -f "$DIST/SHA256SUMS" ] \
     && [ -f "$TARBALL.sha256" ] && [ -n "$size" ] && [ -n "$sha" ]; then
    # Near-miss (Track B): MANIFEST must not hash/list itself — assert
    # it explicitly so a regression points here, not at install time.
    local top manifest
    top="$(basename "$TARBALL" .tar.gz)"
    manifest="$(tar -xzOf "$TARBALL" "$top/MANIFEST" 2>/dev/null)"
    if [ -z "$manifest" ]; then
      record 1 FAIL "tarball has no readable $top/MANIFEST"
      return 1
    fi
    if printf '%s\n' "$manifest" | grep -qE '^[0-9a-f]{64}  MANIFEST$'; then
      record 1 FAIL "MANIFEST lists itself in [files] (self-hash near-miss regression)"
      return 1
    fi
    # SL-W3-4 + QC Wave 4 G7: operator material must ship in the
    # package — doctor script + dashboard/token-quota/observability
    # docs (Wave 3) and custom-domain/quic-benchmark docs (Wave 4),
    # both as tarball entries and as MANIFEST-hashed files.
    local listing required
    listing="$(tar -tzf "$TARBALL")"
    for required in scripts/doctor.sh scripts/ci-arm64.sh docs/dashboard.md \
                    docs/token-quota.md docs/observability.md \
                    docs/custom-domain.md docs/quic-benchmark.md docs/abuse.md \
                    docs/arm64.md docs/resource-budget.md docs/portal.md \
                    docs/getting-started.md docs/getting-started.en.md \
                    docs/faq.md docs/faq.en.md \
                    docs/security-plain.md docs/security-plain.en.md; do
      if ! printf '%s\n' "$listing" | grep -qxF "$top/$required"; then
        record 1 FAIL "tarball is missing required file $required (SL-W3-4/G7)"
        return 1
      fi
      if ! printf '%s\n' "$manifest" | grep -qE "^[0-9a-f]{64}  ${required}$"; then
        record 1 FAIL "MANIFEST does not hash required file $required (SL-W3-4/G7)"
        return 1
      fi
    done
    record 1 PASS "tarball $(basename "$TARBALL") size=${size}B sha256=$sha + SHA256SUMS + .sha256; MANIFEST does not list itself; doctor.sh + Wave 3/4 docs present and hashed"
    return 0
  fi
  record 1 FAIL "tarball/SHA256SUMS/.sha256 incomplete in $DIST"
  return 1
}

# --------------------------------------------------------------- check 2
check2() {
  if (cd "$DIST" && sha256sum -c SHA256SUMS >>"$LOG" 2>&1) \
     && (cd "$DIST" && sha256sum -c "$(basename "$TARBALL").sha256" >>"$LOG" 2>&1); then
    record 2 PASS "sha256sum -c SHA256SUMS and .sha256 both OK"
    return 0
  fi
  record 2 FAIL "checksum verification of the fresh package failed"
  return 1
}

# --------------------------------------------------------------- check 3
check3() {
  local bad="$WORK/bad-checksum"
  mkdir -p "$bad"
  cp "$TARBALL" "$bad/"
  printf '%064d  %s\n' 0 "$(basename "$TARBALL")" >"$bad/$(basename "$TARBALL").sha256"
  if bash scripts/install.sh --tarball "$bad/$(basename "$TARBALL")" \
       --prefix "$WORK/prefix-bad" >"$WORK/check3.log" 2>&1; then
    record 3 FAIL "install with wrong checksum unexpectedly succeeded"
    return 1
  fi
  if [ -e "$WORK/prefix-bad" ]; then
    record 3 FAIL "wrong checksum refused but prefix was created/written"
    return 1
  fi
  record 3 PASS "wrong checksum refused, prefix not created ($(grep -o 'SHA-256 mismatch[^;]*' "$WORK/check3.log" | head -n1))"
  return 0
}

# --------------------------------------------------------------- check 4
check4() {
  local alone="$WORK/no-checksum"
  mkdir -p "$alone"
  cp "$TARBALL" "$alone/"
  if bash scripts/install.sh --tarball "$alone/$(basename "$TARBALL")" \
       --prefix "$WORK/prefix-nochecksum" >"$WORK/check4.log" 2>&1; then
    record 4 FAIL "install without checksum unexpectedly succeeded"
    return 1
  fi
  if [ -e "$WORK/prefix-nochecksum" ]; then
    record 4 FAIL "missing checksum refused but prefix was created/written"
    return 1
  fi
  record 4 PASS "missing checksum refused, prefix not created"
  return 0
}

# --------------------------------------------------------------- check 5
check5() {
  local port
  port="$(free_port)"
  (close_inherited_fds; cd "$DIST" && exec python3 -m http.server "$port" \
     --bind 127.0.0.1 >"$WORK/http-server.log" 2>&1) &
  PIDS+=($!)
  local i
  for i in $(seq 1 50); do port_open "$port" && break; sleep 0.2; done
  local t0 t1
  t0="$(now_s)"
  if ! bash scripts/install.sh \
       --url "http://127.0.0.1:$port/$(basename "$TARBALL")" \
       --prefix "$PREFIX" \
       --install-systemd "$WORK/systemd-sandbox" \
       >"$WORK/check5-install.log" 2>&1; then
    record 5 FAIL "install from loopback http failed; see check5-install.log"
    tail -n 20 "$WORK/check5-install.log" | tee -a "$LOG"
    kill_procs
    return 1
  fi
  t1="$(now_s)"
  INSTALL_SECS="$(elapsed "$t0" "$t1")"
  kill_procs
  if [ -x "$PREFIX/bin/tunnello-broker" ] \
     && [ "$(readlink "$PREFIX/current")" = "versions/$VERSION" ] \
     && [ -f "$WORK/systemd-sandbox/tunnello-broker.service" ]; then
    record 5 PASS "installed $VERSION from http://127.0.0.1 loopback into sandbox prefix in ${INSTALL_SECS}s (units copied to sandbox systemd dir only)"
    return 0
  fi
  record 5 FAIL "install reported success but prefix layout is wrong"
  return 1
}

# --------------------------------------------------------------- check 6
check6() {
  if bash scripts/install.sh --doctor --prefix "$PREFIX" >"$WORK/check6-doctor.log" 2>&1 \
     && grep -q 'doctor: RESULT PASS' "$WORK/check6-doctor.log"; then
    local warns
    warns="$(grep -c 'doctor: WARN' "$WORK/check6-doctor.log" || true)"
    record 6 PASS "doctor PASS after install (${warns} advisory WARN: example config / no cert yet / systemd-analyze sandbox)"
    return 0
  fi
  record 6 FAIL "doctor failed after install; see check6-doctor.log"
  cat "$WORK/check6-doctor.log" | tee -a "$LOG"
  return 1
}

# --------------------------------------------------------------- check 7
UPGRADE_VERSION=""
check7() {
  local cfg="$PREFIX/etc/tunnello/broker.env"
  local mode
  mode="$(stat -c %a "$cfg")"
  if [ "$mode" != "600" ]; then
    record 7 FAIL "installed config mode $mode, expected 600"
    return 1
  fi
  echo "# operator-marker-keep-me" >>"$cfg"
  mkdir -p "$PREFIX/var/lib/tunnello"
  echo "data-marker-keep-me" >"$PREFIX/var/lib/tunnello/operator-data.txt"

  UPGRADE_VERSION="${VERSION%.*}.$((${VERSION##*.} + 1))"
  if ! bash scripts/package.sh --skip-build --include-echo \
       --version "$UPGRADE_VERSION" --out-dir "$DIST2" \
       >"$WORK/package2.log" 2>&1; then
    record 7 FAIL "packaging upgrade version $UPGRADE_VERSION failed"
    tail -n 20 "$WORK/package2.log" | tee -a "$LOG"
    return 1
  fi
  local tarball2
  tarball2="$(sed -n 's/^tarball=//p' "$WORK/package2.log" | head -n1)"
  local t0 t1
  t0="$(now_s)"
  if ! bash scripts/install.sh --tarball "file://$tarball2" \
       --prefix "$PREFIX" >"$WORK/check7-upgrade.log" 2>&1; then
    record 7 FAIL "upgrade install via file:// failed; see check7-upgrade.log"
    tail -n 20 "$WORK/check7-upgrade.log" | tee -a "$LOG"
    return 1
  fi
  t1="$(now_s)"
  UPGRADE_SECS="$(elapsed "$t0" "$t1")"
  if [ "$(readlink "$PREFIX/current")" = "versions/$UPGRADE_VERSION" ] \
     && [ "$(readlink "$PREFIX/previous")" = "versions/$VERSION" ] \
     && grep -q 'operator-marker-keep-me' "$cfg" \
     && [ "$(stat -c %a "$cfg")" = "600" ] \
     && grep -q 'data-marker-keep-me' "$PREFIX/var/lib/tunnello/operator-data.txt" \
     && [ -f "$PREFIX/etc/tunnello/broker.env.example" ]; then
    record 7 PASS "config mode 600; upgrade $VERSION -> $UPGRADE_VERSION via file:// in ${UPGRADE_SECS}s kept edited config + data, previous=$VERSION recorded"
    return 0
  fi
  record 7 FAIL "upgrade lost config/data or symlink state is wrong"
  return 1
}

# --------------------------------------------------------------- check 8
check8() {
  local unit="$PREFIX/current/packaging/systemd/tunnello-broker.service"
  local missing=0 directive
  for directive in 'User=tunnello' 'ProtectSystem=strict' 'ProtectHome=yes' \
                   'PrivateTmp=yes' 'NoNewPrivileges=yes' \
                   'CapabilityBoundingSet=CAP_NET_BIND_SERVICE' \
                   'AmbientCapabilities=CAP_NET_BIND_SERVICE' \
                   'ProtectKernelTunables=yes' 'ProtectKernelModules=yes' \
                   'ProtectControlGroups=yes' \
                   'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX' \
                   'SystemCallFilter=@system-service' \
                   'ReadWritePaths=/var/lib/tunnello' \
                   'StateDirectory=tunnello' 'Restart=on-failure' \
                   'LimitNOFILE=65536'; do
    if ! grep -qxF "$directive" "$unit"; then
      log "check 8: missing directive: $directive"
      missing=1
    fi
  done
  # ACME unit separation + client credential handling.
  grep -qxF 'User=tunnello-acme' "$PREFIX/current/packaging/systemd/tunnello-acme.service" || missing=1
  grep -q '^LoadCredential=client.token:' "$PREFIX/current/packaging/systemd/tunnello-client.service" || missing=1
  grep -q '^OnUnitActiveSec=' "$PREFIX/current/packaging/systemd/tunnello-acme.timer" || missing=1
  # Cert-export hook actually works: pair in (600) -> export (640).
  local src="$WORK/acme-state/current" dst="$WORK/cert-export"
  mkdir -p "$src" "$dst"
  echo "FAKE-CERT-FOR-EXPORT-TEST" >"$src/fullchain.pem"
  echo "FAKE-KEY-FOR-EXPORT-TEST" >"$src/privkey.pem"
  chmod 600 "$src/fullchain.pem" "$src/privkey.pem"
  if ! TUNNELLO_CERT_PATH="$src/fullchain.pem" TUNNELLO_KEY_PATH="$src/privkey.pem" \
       TUNNELLO_CERT_EXPORT_DIR="$dst" \
       "$PREFIX/current/packaging/acme-export-cert.sh" >>"$LOG" 2>&1; then
    record 8 FAIL "acme-export-cert.sh failed"
    return 1
  fi
  if [ "$(stat -c %a "$dst/fullchain.pem")" != "640" ] \
     || [ "$(stat -c %a "$dst/privkey.pem")" != "640" ]; then
    record 8 FAIL "exported cert pair mode is not 640"
    return 1
  fi
  local analyze="systemd-analyze not run"
  if command -v systemd-analyze >/dev/null 2>&1; then
    if systemd-analyze verify "$PREFIX/current/packaging/systemd/"*.service \
         "$PREFIX/current/packaging/systemd/"*.timer >"$WORK/systemd-analyze.log" 2>&1; then
      analyze="systemd-analyze verify clean"
    else
      analyze="systemd-analyze verify advisory (sandbox paths/users): $(head -n1 "$WORK/systemd-analyze.log")"
    fi
    # Near-miss (Track B): a misspelled directive must FAIL this check,
    # not hide in the advisory log. Sandbox path/user complaints are
    # expected; unknown keys / parse failures are not.
    if grep -qE 'Unknown key|Unknown lvalue|Failed to parse' \
         "$WORK/systemd-analyze.log"; then
      record 8 FAIL "systemd-analyze reports unknown/parse error: $(grep -E 'Unknown key|Unknown lvalue|Failed to parse' "$WORK/systemd-analyze.log" | head -n1)"
      return 1
    fi
  fi
  if [ "$missing" = "0" ]; then
    record 8 PASS "broker/client/acme units carry all hardening directives; cert export 600->640 works; $analyze"
    return 0
  fi
  record 8 FAIL "unit hardening directives missing (see log)"
  return 1
}

# ---------------------------------------------------- tunnel drive (9 + 11)
# Real WSS loopback: openssl self-signed cert (SAN localhost/127.0.0.1),
# broker with TLS, client with --ca-file, echo origin, HTTP GET through
# the tunnel Host, wrong token must get 401. Binaries come from the
# installed prefix ($PREFIX/bin), never from target/.
SLUG="packtest1"
drive_tunnel() { # label
  local label="$1"
  local bin="$PREFIX/bin"
  local echo_http echo_tcp ws_port http_port
  echo_http="$(free_port)"; echo_tcp="$(free_port)"
  ws_port="$(free_port)"; http_port="$(free_port)"
  local cert="$WORK/tls-cert.pem" key="$WORK/tls-key.pem" ca="$WORK/tls-ca.pem"
  if [ ! -f "$cert" ]; then
    # Proper CA + leaf: rustls refuses a CA cert used as end-entity,
    # so the broker presents a leaf signed by a throwaway test CA and
    # the client trusts that CA via --ca-file (real verification).
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
      -keyout "$WORK/tls-ca-key.pem" -out "$ca" -subj "/CN=tunnello-packaging-test-ca" \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      >"$WORK/openssl.log" 2>&1 || { log "drive($label): openssl CA failed"; return 1; }
    openssl req -newkey rsa:2048 -nodes \
      -keyout "$key" -out "$WORK/tls.csr" -subj "/CN=localhost" \
      >>"$WORK/openssl.log" 2>&1 || { log "drive($label): openssl CSR failed"; return 1; }
    printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n' \
      >"$WORK/tls-ext.cnf"
    openssl x509 -req -in "$WORK/tls.csr" -CA "$ca" -CAkey "$WORK/tls-ca-key.pem" \
      -CAcreateserial -days 1 -out "$cert" -extfile "$WORK/tls-ext.cnf" \
      >>"$WORK/openssl.log" 2>&1 || { log "drive($label): openssl leaf failed"; return 1; }
    chmod 600 "$key" "$WORK/tls-ca-key.pem"
  fi
  umask 077
  if [ ! -f "$WORK/token.txt" ]; then
    "$bin/tunnello-broker" token create --store "$WORK/store.json" \
      --slug "$SLUG" --scope http,tcp >"$WORK/token.txt" 2>"$WORK/token-create.log" \
      || { log "drive($label): token create failed"; return 1; }
    chmod 600 "$WORK/token.txt"
  fi
  (close_inherited_fds; exec "$bin/tunnello-echo" --http "127.0.0.1:$echo_http" \
     --tcp "127.0.0.1:$echo_tcp" >"$WORK/echo-$label.log" 2>&1) &
  PIDS+=($!)
  (close_inherited_fds; exec "$bin/tunnello-broker" serve --store "$WORK/store.json" \
     --ws-bind "127.0.0.1:$ws_port" --http-bind "127.0.0.1:$http_port" \
     --base-domain localhost --tls-cert "$cert" --tls-key "$key" \
     >"$WORK/broker-$label.log" 2>&1) &
  PIDS+=($!)
  local i
  for i in $(seq 1 50); do
    port_open "$ws_port" && port_open "$http_port" && break
    sleep 0.2
  done
  port_open "$ws_port" || { log "drive($label): broker WSS port did not open"; return 1; }
  (close_inherited_fds; exec "$bin/tunnello-client" --server "wss://localhost:$ws_port" \
     --ca-file "$ca" \
     --http-target "127.0.0.1:$echo_http" --tcp-target "127.0.0.1:$echo_tcp" \
     --token-file "$WORK/token.txt" >"$WORK/client-$label.log" 2>&1) &
  PIDS+=($!)
  for i in $(seq 1 50); do
    grep -q "connected slug=$SLUG " "$WORK/client-$label.log" 2>/dev/null && break
    sleep 0.2
  done
  if ! grep -q "connected slug=$SLUG " "$WORK/client-$label.log"; then
    log "drive($label): client did not connect over WSS; client log:"
    cat "$WORK/client-$label.log" | tee -a "$LOG"
    kill_procs
    return 1
  fi
  local body status wrong
  body="$(curl -sS --max-time 10 -H "Host: $SLUG.localhost" \
    "http://127.0.0.1:$http_port/packaging?x=1" 2>>"$LOG")" || body=""
  wrong="tnl_$(printf 'A%.0s' $(seq 1 43))"
  status="$(curl -skS -o /dev/null -w '%{http_code}' --max-time 5 \
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Sec-WebSocket-Version: 13' \
    -H "Authorization: Bearer $wrong" \
    "https://127.0.0.1:$ws_port/" 2>>"$LOG" || true)"
  kill_procs
  log "drive($label): GET body=$body"
  log "drive($label): wrong-token WSS upgrade HTTP status=$status"
  if printf '%s' "$body" | grep -q '"method":"GET"' \
     && printf '%s' "$body" | grep -q '/packaging?x=1' \
     && [ "$status" = "401" ]; then
    return 0
  fi
  return 1
}

check9() {
  if drive_tunnel "v$UPGRADE_VERSION"; then
    record 9 PASS "installed binaries: real HTTP GET through WSS loopback tunnel (slug=$SLUG), wrong token 401"
    return 0
  fi
  record 9 FAIL "WSS loopback tunnel drive failed on upgraded version"
  return 1
}

# -------------------------------------------------------------- check 11
check11() {
  if ! bash scripts/uninstall.sh --rollback --prefix "$PREFIX" \
       >"$WORK/check11-rollback.log" 2>&1; then
    record 11 FAIL "rollback command failed; see check11-rollback.log"
    tail -n 20 "$WORK/check11-rollback.log" | tee -a "$LOG"
    return 1
  fi
  if [ "$(readlink "$PREFIX/current")" != "versions/$VERSION" ]; then
    record 11 FAIL "after rollback current=$(readlink "$PREFIX/current"), expected versions/$VERSION"
    return 1
  fi
  if ! grep -q 'doctor: RESULT PASS' "$WORK/check11-rollback.log"; then
    record 11 FAIL "doctor after rollback did not PASS"
    return 1
  fi
  if drive_tunnel "rollback-v$VERSION"; then
    record 11 PASS "rollback $UPGRADE_VERSION -> $VERSION: doctor PASS and WSS tunnel works again on rolled-back binaries"
    return 0
  fi
  record 11 FAIL "tunnel drive failed after rollback"
  return 1
}

# -------------------------------------------------------------- check 10
check10() {
  # Dangerous paths refused.
  if bash scripts/uninstall.sh --prefix / --yes >"$WORK/check10-danger.log" 2>&1; then
    record 10 FAIL "uninstall --prefix / was not refused"
    return 1
  fi
  if ! bash scripts/uninstall.sh --prefix "$PREFIX" \
       --systemd-dir "$WORK/systemd-sandbox" \
       >"$WORK/check10-uninstall.log" 2>&1; then
    record 10 FAIL "uninstall failed; see check10-uninstall.log"
    tail -n 20 "$WORK/check10-uninstall.log" | tee -a "$LOG"
    return 1
  fi
  local kept=1
  [ -f "$PREFIX/etc/tunnello/broker.env" ] || kept=0
  grep -q 'operator-marker-keep-me' "$PREFIX/etc/tunnello/broker.env" 2>/dev/null || kept=0
  grep -q 'data-marker-keep-me' "$PREFIX/var/lib/tunnello/operator-data.txt" 2>/dev/null || kept=0
  if [ -e "$PREFIX/bin/tunnello-broker" ] || [ -e "$PREFIX/current" ] \
     || [ -d "$PREFIX/versions" ] \
     || [ -e "$WORK/systemd-sandbox/tunnello-broker.service" ]; then
    record 10 FAIL "uninstall left binaries/current/versions/units behind"
    return 1
  fi
  if [ "$kept" != "1" ]; then
    record 10 FAIL "uninstall did not keep config/data by default"
    return 1
  fi
  # Purge (marker already removed by uninstall, hence --force).
  if ! bash scripts/uninstall.sh --prefix "$PREFIX" --purge --yes --force \
       >"$WORK/check10-purge.log" 2>&1; then
    record 10 FAIL "purge failed; see check10-purge.log"
    tail -n 20 "$WORK/check10-purge.log" | tee -a "$LOG"
    return 1
  fi
  if [ -e "$PREFIX/etc/tunnello" ] || [ -e "$PREFIX/var/lib/tunnello" ]; then
    record 10 FAIL "purge left config/data behind"
    return 1
  fi
  record 10 PASS "uninstall removed binaries/versions/units, kept config+data by default, --purge deleted them, --prefix / refused"
  return 0
}

# -------------------------------------------------------------- check 12
check12() {
  if bash scripts/install.sh --tarball "$TARBALL" --require-signature \
       --prefix "$WORK/prefix-sig" >"$WORK/check12.log" 2>&1; then
    record 12 FAIL "--require-signature without key/signature unexpectedly installed"
    return 1
  fi
  if [ -e "$WORK/prefix-sig" ]; then
    record 12 FAIL "--require-signature refused but prefix was created/written"
    return 1
  fi
  local extra="minisign tool absent on this host, positive verify sub-check skipped (signing BLOCK)"
  if command -v minisign >/dev/null 2>&1; then
    # One-time test key inside the sandbox only; deleted with the work dir.
    local kdir="$WORK/minisign-test"
    mkdir -p "$kdir"
    if minisign -G -p "$kdir/test.pub" -s "$kdir/test.key" -W >>"$LOG" 2>&1 \
       && cp "$DIST/SHA256SUMS" "$kdir/SHA256SUMS" \
       && minisign -S -s "$kdir/test.key" -m "$kdir/SHA256SUMS" \
            -x "$kdir/SHA256SUMS.minisig" >>"$LOG" 2>&1; then
      if bash scripts/install.sh --tarball "$TARBALL" \
           --checksum "$kdir/SHA256SUMS" --signature "$kdir/SHA256SUMS.minisig" \
           --minisign-pubkey "$kdir/test.pub" --require-signature \
           --prefix "$WORK/prefix-sig-ok" >"$WORK/check12-ok.log" 2>&1 \
         && [ -x "$WORK/prefix-sig-ok/bin/tunnello-broker" ]; then
        extra="minisign hook verified with one-time sandbox test key (deleted after run)"
      else
        record 12 FAIL "minisign positive verify path failed; see check12-ok.log"
        return 1
      fi
    else
      record 12 FAIL "minisign test-key setup failed"
      return 1
    fi
  fi
  record 12 PASS "--require-signature without key/signature refused, prefix not created; $extra"
  return 0
}

# -------------------------------------------------------------- check 13
# QC Wave 2 regressions SL-1 / SL-3 / SL-5.
check13() {
  local fail=""
  local top
  top="$(basename "$TARBALL" .tar.gz)"

  # SL-1 (static): every curl call site pins redirect protocols, and
  # the https branch pins --proto-redir '=https'.
  local curl_lines redir_lines
  curl_lines="$(grep -cE '^[[:space:]]*curl -' scripts/install.sh)"
  redir_lines="$(grep -cE '^[[:space:]]*curl .*--proto-redir' scripts/install.sh)"
  if [ "$curl_lines" != "$redir_lines" ] || [ "$curl_lines" = "0" ]; then
    fail="$fail SL-1: $curl_lines curl call sites but $redir_lines with --proto-redir;"
  fi
  grep -qF -- "--proto '=https' --proto-redir '=https'" scripts/install.sh \
    || fail="$fail SL-1: https proto/proto-redir pin missing in install.sh;"

  # SL-1 (behavioural): an https origin redirecting down to http must
  # be refused by curl's protocol pin, before anything is written.
  # Throwaway CA in the sandbox; SSL_CERT_FILE trusts it for this one
  # install subprocess only. The http side would serve dummy bytes, so
  # a pass here can only come from the redirect being blocked (the log
  # must say so), not from a later checksum failure.
  local tlsdir="$WORK/check13-tls" https_port http_port
  mkdir -p "$tlsdir"
  https_port="$(free_port)"; http_port="$(free_port)"
  if openssl req -x509 -newkey rsa:2048 -keyout "$tlsdir/key.pem" \
       -out "$tlsdir/cert.pem" -days 1 -nodes -subj /CN=127.0.0.1 \
       -addext subjectAltName=IP:127.0.0.1 >>"$LOG" 2>&1; then
    python3 - "$https_port" "$http_port" "$tlsdir/cert.pem" "$tlsdir/key.pem" <<'PY' &
import http.server, os, ssl, sys, threading, time
try: os.closerange(3, 4096)
except OSError: pass
https_port, http_port, cert, key = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.server.server_port == https_port:
            self.send_response(302)
            self.send_header('Location', f'http://127.0.0.1:{http_port}{self.path}')
            self.end_headers()
        else:
            self.send_response(200); self.end_headers(); self.wfile.write(b'dummy')
    def log_message(self, *a): pass
plain = http.server.HTTPServer(('127.0.0.1', http_port), H)
secure = http.server.HTTPServer(('127.0.0.1', https_port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
secure.socket = ctx.wrap_socket(secure.socket, server_side=True)
threading.Thread(target=plain.serve_forever, daemon=True).start()
threading.Thread(target=secure.serve_forever, daemon=True).start()
time.sleep(60)
PY
    PIDS+=($!)
    local i
    for i in $(seq 1 50); do port_open "$https_port" && break; sleep 0.2; done
    if SSL_CERT_FILE="$tlsdir/cert.pem" bash scripts/install.sh \
         --url "https://127.0.0.1:$https_port/$(basename "$TARBALL")" \
         --prefix "$WORK/prefix-downgrade" >"$WORK/check13-downgrade.log" 2>&1; then
      fail="$fail SL-1: https->http redirect install unexpectedly succeeded;"
    elif [ -e "$WORK/prefix-downgrade" ]; then
      fail="$fail SL-1: downgrade refused but prefix was created;"
    elif ! grep -q 'disabled (in redirect)' "$WORK/check13-downgrade.log"; then
      fail="$fail SL-1: downgrade refused but not by proto-redir pin (see check13-downgrade.log);"
    fi
    kill_procs
  else
    fail="$fail SL-1: could not create throwaway TLS cert with openssl;"
  fi

  # SL-3: repacked tarballs with a valid outer checksum must still be
  # refused when (a) a file is not listed in MANIFEST, (b) MANIFEST
  # lists a ".." path, (c) MANIFEST lists an absolute path.
  local case_name vdir
  for case_name in extra dotdot absolute; do
    vdir="$WORK/variant-$case_name"
    mkdir -p "$vdir/extract"
    tar -xzf "$TARBALL" -C "$vdir/extract"
    case "$case_name" in
      extra)    echo "unlisted" >"$vdir/extract/$top/EXTRA-UNLISTED.txt" ;;
      dotdot)   printf '%064d  ../evil.txt\n' 0 >>"$vdir/extract/$top/MANIFEST" ;;
      absolute) printf '%064d  /etc/passwd\n' 0 >>"$vdir/extract/$top/MANIFEST" ;;
    esac
    (cd "$vdir/extract" && tar -czf "$vdir/$(basename "$TARBALL")" "$top")
    (cd "$vdir" && sha256sum "$(basename "$TARBALL")" >"$(basename "$TARBALL").sha256")
    if bash scripts/install.sh --tarball "$vdir/$(basename "$TARBALL")" \
         --prefix "$WORK/prefix-variant-$case_name" \
         >"$WORK/check13-$case_name.log" 2>&1; then
      fail="$fail SL-3: $case_name variant unexpectedly installed;"
    elif [ -e "$WORK/prefix-variant-$case_name" ]; then
      fail="$fail SL-3: $case_name refused but prefix was created;"
    elif ! grep -q 'MANIFEST' "$WORK/check13-$case_name.log"; then
      fail="$fail SL-3: $case_name refused but not by MANIFEST check (see check13-$case_name.log);"
    fi
  done

  # SL-5: with the build lock held, package.sh must fail within its
  # bounded wait with a clear lock error, not hang.
  python3 - "$WORK/lock-ready" <<'PY' &
import fcntl, os, sys, time
try: os.closerange(3, 4096)
except OSError: pass
f = open('/tmp/tunnello-build.lock', 'a')
fcntl.flock(f, fcntl.LOCK_EX)
open(sys.argv[1], 'w').write('ready')
time.sleep(60)
PY
  local lock_pid=$! waited=0
  while [ ! -e "$WORK/lock-ready" ] && [ "$waited" -lt 10 ]; do
    sleep 0.2; waited=$((waited + 1))
  done
  local t0 t1 lock_secs
  t0="$(now_s)"
  if TUNNELLO_BUILD_LOCK_WAIT_SECS=2 timeout 30 bash scripts/package.sh \
       --include-echo --out-dir "$WORK/dist-lock" \
       >"$WORK/check13-lock.log" 2>&1; then
    fail="$fail SL-5: package.sh succeeded while build lock held;"
  fi
  t1="$(now_s)"
  lock_secs="$(elapsed "$t0" "$t1")"
  kill "$lock_pid" 2>/dev/null || true
  wait "$lock_pid" 2>/dev/null || true
  if ! grep -q 'could not acquire build lock' "$WORK/check13-lock.log"; then
    fail="$fail SL-5: no clear build-lock error (see check13-lock.log);"
  fi
  if ! awk -v s="$lock_secs" 'BEGIN { exit !(s < 20) }'; then
    fail="$fail SL-5: lock wait took ${lock_secs}s, expected bounded ~2s;"
  fi

  if [ -n "$fail" ]; then
    record 13 FAIL "QC Wave 2 regressions:$fail"
    return 1
  fi
  record 13 PASS "SL-1 https->http redirect refused by proto-redir pin (prefix not created); SL-3 extra-file/../absolute MANIFEST variants refused; SL-5 build-lock timeout error in ${lock_secs}s"
  return 0
}

# -------------------------------------------------------------------- run
log "test-packaging: work=$WORK load=$(cat /proc/loadavg)"
check1 || true
if [ "${RESULT[1]:-FAIL}" = "PASS" ]; then
  check2 || true
  check3 || true
  check4 || true
  check5 || true
  if [ "${RESULT[5]:-FAIL}" = "PASS" ]; then
    check6 || true
    check7 || true
    check8 || true
    if [ "${RESULT[7]:-FAIL}" = "PASS" ]; then
      check9 || true
      check11 || true
    else
      record 9 FAIL "skipped: upgrade (check 7) failed"
      record 11 FAIL "skipped: upgrade (check 7) failed"
    fi
    check10 || true
  else
    for n in 6 7 8 9 10 11; do record "$n" FAIL "skipped: install (check 5) failed"; done
  fi
  check12 || true
  check13 || true
else
  for n in 2 3 4 5 6 7 8 9 10 11 12 13; do record "$n" FAIL "skipped: package (check 1) failed"; done
fi

PASS_COUNT=0
FAIL_COUNT=0
echo
echo "================ test-packaging results ================"
for n in 1 2 3 4 5 6 7 8 9 10 11 12 13; do
  printf 'check %-2s %-4s %s\n' "$n" "${RESULT[$n]:-FAIL}" "${DETAIL[$n]:-not run}"
  if [ "${RESULT[$n]:-FAIL}" = "PASS" ]; then
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
done
echo "========================================================="
echo "total: $PASS_COUNT PASS / $FAIL_COUNT FAIL (of 13)"
[ -n "$INSTALL_SECS" ] && echo "install_time_seconds=$INSTALL_SECS"
[ -n "$UPGRADE_SECS" ] && echo "upgrade_time_seconds=$UPGRADE_SECS"
echo "work_dir=$WORK"
if [ "$FAIL_COUNT" -gt 0 ]; then
  exit 1
fi
exit 0
