#!/usr/bin/env bash
# Tunnello Wave 1 playbook: Launch -> Doctor -> Drive -> Evidence -> Cleanup.
#
# Builds nothing if release (preferred) or debug binaries already exist;
# otherwise builds the workspace binaries once. Everything runs on
# loopback with plain ws:// (dev only, no TLS) and a temporary token file
# with mode 600. Evidence (logs + summary) is kept in a temp directory
# whose path is printed; the token/store are deleted by Cleanup.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WORK="$(mktemp -d /tmp/tunnello-playbook.XXXXXX)"
EVIDENCE="$WORK/evidence"
mkdir -p "$EVIDENCE"
LOG="$EVIDENCE/playbook.log"
PIDS=()
SLUG="playbook1"
HOSTNAME_TUNNEL="${SLUG}.localhost"
CLEANED=0

log() { echo "$*" | tee -a "$LOG"; }
fail() { log "FAIL: $*"; exit 1; }

free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

port_open() { # port -> 0 if something accepts on 127.0.0.1:port
  python3 - "$1" <<'PY'
import socket, sys
s = socket.socket(); s.settimeout(2)
sys.exit(0 if s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)
PY
}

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

cleanup_trap() {
  if [ "$CLEANED" -eq 0 ]; then
    kill_procs
    rm -f "$WORK/token.txt" "$WORK/store.json"
    echo "evidence kept at: $EVIDENCE" >&2
  fi
}
trap cleanup_trap EXIT

# ------------------------------------------------------------------ Launch
step_launch() {
  log "== Launch =="
  local bin_dir="${TUNNELLO_BIN_DIR:-}"
  if [ -z "$bin_dir" ]; then
    if [ -x target/release/tunnello-broker ] && [ -x target/release/tunnello-client ] \
       && [ -x target/release/tunnello-echo ]; then
      bin_dir="$ROOT/target/release"
    elif [ -x target/debug/tunnello-broker ] && [ -x target/debug/tunnello-client ] \
       && [ -x target/debug/tunnello-echo ]; then
      bin_dir="$ROOT/target/debug"
    else
      log "no binaries found; building workspace binaries (CARGO_BUILD_JOBS=2, nice -n 10)"
      timeout 900 nice -n 10 env CARGO_BUILD_JOBS=2 cargo build --workspace --bins \
        >>"$EVIDENCE/build.log" 2>&1 || fail "cargo build failed; see $EVIDENCE/build.log"
      bin_dir="$ROOT/target/debug"
    fi
  fi
  log "binaries: $bin_dir"

  ECHO_HTTP_PORT="$(free_port)"; ECHO_TCP_PORT="$(free_port)"
  BROKER_WS_PORT="$(free_port)"; BROKER_HTTP_PORT="$(free_port)"
  log "ports: echo_http=$ECHO_HTTP_PORT echo_tcp=$ECHO_TCP_PORT broker_ws=$BROKER_WS_PORT broker_http=$BROKER_HTTP_PORT"

  umask 077
  "$bin_dir/tunnello-broker" token create --store "$WORK/store.json" \
    --slug "$SLUG" --scope http,tcp >"$WORK/token.txt" 2>"$EVIDENCE/token-create.log" \
    || fail "token create failed"
  chmod 600 "$WORK/token.txt"
  [ "$(stat -c %a "$WORK/token.txt")" = "600" ] || fail "token file is not mode 600"
  log "token created (file mode 600, value never printed)"

  "$bin_dir/tunnello-echo" --http "127.0.0.1:$ECHO_HTTP_PORT" \
    --tcp "127.0.0.1:$ECHO_TCP_PORT" >"$EVIDENCE/echo.log" 2>&1 &
  PIDS+=($!)

  "$bin_dir/tunnello-broker" serve --store "$WORK/store.json" \
    --ws-bind "127.0.0.1:$BROKER_WS_PORT" --http-bind "127.0.0.1:$BROKER_HTTP_PORT" \
    --base-domain localhost >"$EVIDENCE/broker.log" 2>&1 &
  PIDS+=($!)

  # Wait for broker listeners before starting the client.
  local i
  for i in $(seq 1 50); do
    port_open "$BROKER_WS_PORT" && port_open "$BROKER_HTTP_PORT" && break
    sleep 0.2
  done
  port_open "$BROKER_WS_PORT" || fail "broker WS port did not open; see $EVIDENCE/broker.log"

  "$bin_dir/tunnello-client" --server "ws://127.0.0.1:$BROKER_WS_PORT" \
    --http-target "127.0.0.1:$ECHO_HTTP_PORT" --tcp-target "127.0.0.1:$ECHO_TCP_PORT" \
    --token-file "$WORK/token.txt" >"$EVIDENCE/client.log" 2>&1 &
  PIDS+=($!)

  for i in $(seq 1 50); do
    grep -q "connected slug=$SLUG " "$EVIDENCE/client.log" 2>/dev/null && break
    sleep 0.2
  done
  grep -q "connected slug=$SLUG " "$EVIDENCE/client.log" \
    || fail "client did not connect; see $EVIDENCE/client.log"
  TCP_PORT="$(sed -n 's/.*tcp_port=\([0-9]*\).*/\1/p' "$EVIDENCE/client.log" | head -n1)"
  [ -n "$TCP_PORT" ] || fail "could not parse tcp_port from client log"
  log "client connected: slug=$SLUG hostname=$HOSTNAME_TUNNEL tcp_port=$TCP_PORT"
  log "Launch PASS"
}

# ------------------------------------------------------------------ Doctor
step_doctor() {
  log "== Doctor =="
  local name port
  for pair in "echo_http:$ECHO_HTTP_PORT" "echo_tcp:$ECHO_TCP_PORT" \
              "broker_ws:$BROKER_WS_PORT" "broker_http:$BROKER_HTTP_PORT" \
              "tunnel_tcp:$TCP_PORT"; do
    name="${pair%%:*}"; port="${pair##*:}"
    port_open "$port" || fail "doctor: $name port $port not listening"
    log "doctor: $name port $port listening"
  done

  [ "$(stat -c %a "$WORK/token.txt")" = "600" ] || fail "doctor: token file mode is not 600"
  log "doctor: token file mode 600"

  grep -q "connected slug=$SLUG " "$EVIDENCE/client.log" \
    || fail "doctor: client not connected per log"
  log "doctor: client connected (slug=$SLUG)"

  # Wrong (well-formed but never issued) token must get HTTP 401 on upgrade.
  local wrong="tnl_$(printf 'A%.0s' $(seq 1 43))"
  local status
  status="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 \
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Sec-WebSocket-Version: 13' \
    -H "Authorization: Bearer $wrong" \
    "http://127.0.0.1:$BROKER_WS_PORT/" || true)"
  [ "$status" = "401" ] || fail "doctor: wrong token got HTTP $status, expected 401"
  log "doctor: wrong token rejected with HTTP 401"
  # Wave 3 observability doctor: thresholds + identity-leak fixtures.
  bash "$ROOT/scripts/doctor.sh" --self-test >>"$EVIDENCE/doctor-selftest.log" 2>&1 \
    || fail "doctor: scripts/doctor.sh --self-test failed; see $EVIDENCE/doctor-selftest.log"
  log "doctor: observability doctor self-test PASS"
  log "Doctor PASS"
}

# ------------------------------------------------------------------- Drive
step_drive() {
  log "== Drive =="
  local body
  body="$(curl -sS --max-time 10 -H "Host: $HOSTNAME_TUNNEL" \
    "http://127.0.0.1:$BROKER_HTTP_PORT/playbook?x=1")" \
    || fail "drive: curl GET through tunnel failed"
  echo "$body" >"$EVIDENCE/drive-http-get.json"
  echo "$body" | grep -q '"method":"GET"' || fail "drive: GET echo body unexpected: $body"
  echo "$body" | grep -q '/playbook?x=1' || fail "drive: GET path not echoed: $body"
  log "drive: HTTP GET through tunnel OK"

  body="$(curl -sS --max-time 10 -H "Host: $HOSTNAME_TUNNEL" \
    -d 'hello-playbook' "http://127.0.0.1:$BROKER_HTTP_PORT/submit")" \
    || fail "drive: curl POST through tunnel failed"
  echo "$body" >"$EVIDENCE/drive-http-post.json"
  echo "$body" | grep -q 'hello-playbook' || fail "drive: POST body not echoed: $body"
  log "drive: HTTP POST through tunnel OK"

  local tcp_out
  tcp_out="$(printf 'hello-tcp\n' | timeout 10 nc -w 5 127.0.0.1 "$TCP_PORT")" \
    || fail "drive: nc TCP echo through tunnel failed"
  echo "$tcp_out" >"$EVIDENCE/drive-tcp.txt"
  [ "$tcp_out" = "hello-tcp" ] || fail "drive: TCP echo mismatch: '$tcp_out'"
  log "drive: TCP echo through tunnel (nc) OK"
  log "Drive PASS"
}

# ---------------------------------------------------------------- Evidence
step_evidence() {
  log "== Evidence =="
  {
    echo "date: $(date -Is)"
    echo "slug: $SLUG"
    echo "hostname: $HOSTNAME_TUNNEL"
    echo "ports: echo_http=$ECHO_HTTP_PORT echo_tcp=$ECHO_TCP_PORT broker_ws=$BROKER_WS_PORT broker_http=$BROKER_HTTP_PORT tunnel_tcp=$TCP_PORT"
    echo "load: $(cat /proc/loadavg)"
    echo "note: plain ws:// loopback dev only (no TLS); token value never recorded"
  } >"$EVIDENCE/summary.txt"
  ls -la "$EVIDENCE" | tee -a "$LOG"
  log "evidence directory: $EVIDENCE"
  log "Evidence PASS"
}

# ----------------------------------------------------------------- Cleanup
step_cleanup() {
  log "== Cleanup =="
  kill_procs
  rm -f "$WORK/token.txt" "$WORK/store.json"
  [ ! -e "$WORK/token.txt" ] || fail "cleanup: token file still exists"
  log "cleanup: processes stopped, token + store deleted"

  local i pair name port
  for pair in "echo_http:$ECHO_HTTP_PORT" "echo_tcp:$ECHO_TCP_PORT" \
              "broker_ws:$BROKER_WS_PORT" "broker_http:$BROKER_HTTP_PORT" \
              "tunnel_tcp:$TCP_PORT"; do
    name="${pair%%:*}"; port="${pair##*:}"
    for i in $(seq 1 25); do
      port_open "$port" || break
      sleep 0.2
    done
    if port_open "$port"; then
      fail "cleanup: $name port $port still open"
    fi
    log "cleanup: $name port $port closed"
  done
  CLEANED=1
  log "Cleanup PASS"
  log "PLAYBOOK PASS (all 5 steps). Evidence: $EVIDENCE"
}

step_launch
step_doctor
step_drive
step_evidence
step_cleanup
