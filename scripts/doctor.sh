#!/usr/bin/env bash
# Tunnello extended doctor (Wave 3 observability).
#
# Read-only checks an operator can run on the host: disk headroom,
# clock synchronisation, token-store file mode, serving-certificate
# expiry and aggregate quota headroom. Output contains counts, days
# and percents only -- never a slug, token, hostname, address or file
# content -- so it is safe to paste into a support thread.
#
# The quota input is an identity-free JSON file the broker/dashboard
# integration writes, e.g. [{"used_bytes": 85, "limit_bytes": 100}].
# Extra fields in that file are ignored and never printed.
#
# Exit code: 0 = no FAIL (warnings allowed), 1 = at least one FAIL.
# With --strict, warnings also exit 1.
set -uo pipefail

DATA_DIR=""
STORE_FILE=""
CERT_FILE=""
QUOTA_FILE=""
DISK_PATH="."
STRICT=0
SELF_TEST=0
FAIL=0
WARN=0

usage() {
  cat <<'EOF'
Usage: scripts/doctor.sh [options]
  --data-dir <dir>     data directory (disk check target; store default)
  --store <file>       token store file (existence + mode 600)
  --cert <file>        serving certificate PEM (expiry; subject never printed)
  --quota-file <file>  identity-free quota JSON [{used_bytes, limit_bytes}]
  --disk-path <dir>    path for the disk-space check (default: data dir or .)
  --strict             warnings also exit 1
  --self-test          run built-in fixture checks and exit
  -h, --help           this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --data-dir) DATA_DIR="${2:?--data-dir needs a value}"; shift 2 ;;
    --store) STORE_FILE="${2:?--store needs a value}"; shift 2 ;;
    --cert) CERT_FILE="${2:?--cert needs a value}"; shift 2 ;;
    --quota-file) QUOTA_FILE="${2:?--quota-file needs a value}"; shift 2 ;;
    --disk-path) DISK_PATH="${2:?--disk-path needs a value}"; shift 2 ;;
    --strict) STRICT=1; shift ;;
    --self-test) SELF_TEST=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "doctor: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

pass() { echo "[PASS] $1: $2"; }
warn() { echo "[WARN] $1: $2"; WARN=1; }
fail() { echo "[FAIL] $1: $2"; FAIL=1; }

check_disk() {
  local path="$1" line total_kb free_kb
  line="$(df -Pk "$path" 2>/dev/null | tail -n 1)" || line=""
  if [ -z "$line" ]; then
    warn disk "could not probe free space"
    return
  fi
  total_kb="$(printf '%s' "$line" | awk '{print $2}')"
  free_kb="$(printf '%s' "$line" | awk '{print $4}')"
  # Absolute floor is tunable for small deployments (and the self-test,
  # whose temp dir may sit on a tiny tmpfs): MiB, default 512.
  local min_free_mib="${TUNNELLO_DOCTOR_MIN_FREE_MIB:-512}"
  python3 - "$free_kb" "$total_kb" "$min_free_mib" <<'PY'
import sys
free_kb, total_kb = int(sys.argv[1]), int(sys.argv[2])
min_free_kb = int(sys.argv[3]) * 1024
free_mib = free_kb // 1024
ratio = (free_kb / total_kb) if total_kb else 0.0
detail = f"{free_mib} MiB free ({ratio * 100:.0f}% of {total_kb // 1024} MiB)"
if ratio < 0.10 or free_kb < min_free_kb:
    print(f"[FAIL] disk: {detail}")
    sys.exit(1)
if ratio < 0.20:
    print(f"[WARN] disk: {detail}")
    sys.exit(2)
print(f"[PASS] disk: {detail}")
PY
  case $? in
    1) FAIL=1 ;;
    2) WARN=1 ;;
  esac
}

check_clock() {
  if command -v timedatectl >/dev/null 2>&1; then
    local synced
    synced="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
    case "$synced" in
      yes) pass clock "time synchronisation reported active" ;;
      no) warn clock "time synchronisation not active; token expiry and certificate checks depend on the clock" ;;
      *) warn clock "could not determine time synchronisation state" ;;
    esac
  else
    warn clock "timedatectl not available; clock synchronisation unknown"
  fi
}

check_store() {
  local file="$1"
  if [ ! -f "$file" ]; then
    fail store "token store file missing"
    return
  fi
  local mode
  mode="$(stat -c %a "$file" 2>/dev/null || echo unknown)"
  if [ "$mode" = "600" ]; then
    pass store "token store present, mode 600 (content never read)"
  else
    fail store "token store mode $mode, expected 600"
  fi
}

check_cert() {
  local file="$1"
  if [ ! -f "$file" ]; then
    fail cert "certificate file missing"
    return
  fi
  if ! command -v openssl >/dev/null 2>&1; then
    warn cert "openssl not available; expiry not checked"
    return
  fi
  local enddate end_epoch now_epoch days
  # Only the end date is read; subject/SAN (hostnames) are never printed.
  enddate="$(openssl x509 -noout -enddate -in "$file" 2>/dev/null | cut -d= -f2-)" || enddate=""
  if [ -z "$enddate" ]; then
    fail cert "could not parse certificate expiry"
    return
  fi
  end_epoch="$(date -d "$enddate" +%s 2>/dev/null || true)"
  if [ -z "$end_epoch" ]; then
    warn cert "could not convert certificate expiry date"
    return
  fi
  now_epoch="$(date +%s)"
  days=$(( (end_epoch - now_epoch) / 86400 ))
  if [ "$end_epoch" -le "$now_epoch" ]; then
    fail cert "certificate expired"
  elif [ "$days" -lt 3 ]; then
    fail cert "certificate expires in $days day(s); renewal is critical (under 3 day(s) left)"
  elif [ "$days" -lt 14 ]; then
    fail cert "certificate expires in $days day(s); renewal is overdue"
  elif [ "$days" -lt 45 ]; then
    warn cert "certificate expires in $days day(s); renewal should be scheduled"
  else
    pass cert "certificate valid for $days more day(s)"
  fi
}

check_quota() {
  local file="$1"
  if [ ! -f "$file" ]; then
    fail quota "quota file missing"
    return
  fi
  # Aggregate only: extra fields (identity included) are ignored and
  # never printed. Thresholds match tunnello-obs doctor: warn >= 80%,
  # exhausted >= 100%, a stored zero limit is invalid configuration.
  python3 - "$file" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        entries = json.load(fh)
    if not isinstance(entries, list):
        raise ValueError("top level is not a list")
    ok = warning = exhausted = invalid = 0
    worst = 0.0
    for entry in entries:
        used = entry.get("used_bytes")
        limit = entry.get("limit_bytes")
        if not isinstance(used, int) or used < 0:
            raise ValueError("used_bytes must be a non-negative integer")
        if limit is None:
            ok += 1
        elif not isinstance(limit, int) or limit < 0:
            raise ValueError("limit_bytes must be null or a non-negative integer")
        elif limit == 0:
            invalid += 1
        else:
            ratio = used / limit
            worst = max(worst, ratio)
            if ratio >= 1.0:
                exhausted += 1
            elif ratio >= 0.80:
                warning += 1
            else:
                ok += 1
except Exception as exc:  # message carries no file content
    print(f"[FAIL] quota: could not parse quota file ({type(exc).__name__})")
    sys.exit(1)
if invalid:
    print(f"[FAIL] quota: {invalid} account(s) have an invalid zero quota limit")
    sys.exit(1)
if warning or exhausted:
    print(f"[WARN] quota: {warning + exhausted} account(s) at/above 80% of quota "
          f"({exhausted} exhausted); worst usage {worst * 100:.0f}%")
    sys.exit(2)
print(f"[PASS] quota: {ok} account(s) within quota; worst usage {worst * 100:.0f}%")
PY
  case $? in
    1) FAIL=1 ;;
    2) WARN=1 ;;
  esac
}

run_checks() {
  local disk_path="$DISK_PATH"
  if [ "$disk_path" = "." ] && [ -n "$DATA_DIR" ]; then
    disk_path="$DATA_DIR"
  fi
  check_disk "$disk_path"
  check_clock
  if [ -n "$STORE_FILE" ]; then
    check_store "$STORE_FILE"
  elif [ -n "$DATA_DIR" ]; then
    warn store "no --store given; store file not checked"
  else
    warn store "no --store/--data-dir given; store not checked"
  fi
  if [ -n "$CERT_FILE" ]; then
    check_cert "$CERT_FILE"
  else
    warn cert "no --cert given; certificate expiry not checked"
  fi
  if [ -n "$QUOTA_FILE" ]; then
    check_quota "$QUOTA_FILE"
  else
    warn quota "no --quota-file given; quota headroom not checked"
  fi
  if [ "$FAIL" = "1" ]; then
    echo "doctor: UNHEALTHY (see FAIL above)"
    return 1
  fi
  echo "doctor: healthy"
  if [ "$STRICT" = "1" ] && [ "$WARN" = "1" ]; then
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------
# Self-test: fixtures in a temp dir; asserts thresholds, exit codes and
# that identity planted in inputs never reaches the output.
# ---------------------------------------------------------------------
self_test() {
  local tmp out rc failures=0
  # Fixtures live on a possibly tiny tmpfs; the absolute disk floor is
  # exercised separately below with an explicit huge override.
  export TUNNELLO_DOCTOR_MIN_FREE_MIB=0
  tmp="$(mktemp -d /tmp/tunnello-doctor-selftest.XXXXXX)"
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" EXIT

  expect() { # name, condition-result(0/1)
    if [ "$2" = "0" ]; then
      echo "self-test PASS: $1"
    else
      echo "self-test FAIL: $1"
      failures=$((failures + 1))
    fi
  }

  # Quota: 79% ok, 80% warn, 100% exhausted; planted identity ignored.
  printf '%s' '[{"used_bytes":79,"limit_bytes":100,"slug":"planted-slug","token":"tnl_plantedsecret"}]' >"$tmp/quota-ok.json"
  out="$(bash "$0" --quota-file "$tmp/quota-ok.json" --disk-path "$tmp" 2>&1)"; rc=$?
  [ "$rc" = "0" ] && printf '%s' "$out" | grep -q '\[PASS\] quota'; expect "quota 79% passes" $?
  printf '%s' "$out" | grep -q 'planted'; [ $? -ne 0 ]; expect "quota output has no planted identity" $?

  printf '%s' '[{"used_bytes":80,"limit_bytes":100},{"used_bytes":100,"limit_bytes":100}]' >"$tmp/quota-warn.json"
  out="$(bash "$0" --quota-file "$tmp/quota-warn.json" --disk-path "$tmp" 2>&1)"; rc=$?
  [ "$rc" = "0" ] && printf '%s' "$out" | grep -q '\[WARN\] quota: 2 account(s).*1 exhausted'; expect "quota 80%/100% warns, exit 0" $?
  out="$(bash "$0" --strict --quota-file "$tmp/quota-warn.json" --disk-path "$tmp" 2>&1)"; rc=$?
  [ "$rc" = "1" ]; expect "strict mode fails on quota warning" $?

  printf '%s' '[{"used_bytes":0,"limit_bytes":0}]' >"$tmp/quota-zero.json"
  out="$(bash "$0" --quota-file "$tmp/quota-zero.json" --disk-path "$tmp" 2>&1)"; rc=$?
  [ "$rc" = "1" ] && printf '%s' "$out" | grep -q '\[FAIL\] quota'; expect "zero quota limit fails" $?

  printf '%s' 'not json' >"$tmp/quota-bad.json"
  out="$(bash "$0" --quota-file "$tmp/quota-bad.json" --disk-path "$tmp" 2>&1)"; rc=$?
  [ "$rc" = "1" ]; expect "unparseable quota file fails closed" $?

  # Store mode.
  : >"$tmp/store.json"; chmod 600 "$tmp/store.json"
  out="$(bash "$0" --store "$tmp/store.json" --disk-path "$tmp" 2>&1)"; rc=$?
  [ "$rc" = "0" ] && printf '%s' "$out" | grep -q '\[PASS\] store'; expect "store mode 600 passes" $?
  chmod 644 "$tmp/store.json"
  out="$(bash "$0" --store "$tmp/store.json" --disk-path "$tmp" 2>&1)"; rc=$?
  [ "$rc" = "1" ] && printf '%s' "$out" | grep -q '\[FAIL\] store'; expect "store mode 644 fails" $?

  # Certificate expiry (short-lived self-signed fixture, name never printed).
  if command -v openssl >/dev/null 2>&1; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 3 \
      -keyout "$tmp/key.pem" -out "$tmp/cert.pem" \
      -subj "/CN=planted-hostname.invalid" >/dev/null 2>&1
    out="$(bash "$0" --cert "$tmp/cert.pem" --disk-path "$tmp" 2>&1)"; rc=$?
    [ "$rc" = "1" ] && printf '%s' "$out" | grep -q '\[FAIL\] cert'; expect "cert expiring in 3 days fails" $?
    printf '%s' "$out" | grep -q 'planted-hostname'; [ $? -ne 0 ]; expect "cert output has no hostname" $?
    openssl req -x509 -newkey rsa:2048 -nodes -days 90 \
      -keyout "$tmp/key2.pem" -out "$tmp/cert2.pem" \
      -subj "/CN=planted-hostname.invalid" >/dev/null 2>&1
    out="$(bash "$0" --cert "$tmp/cert2.pem" --disk-path "$tmp" 2>&1)"; rc=$?
    [ "$rc" = "0" ] && printf '%s' "$out" | grep -q '\[PASS\] cert'; expect "cert valid 90 days passes" $?
  else
    echo "self-test SKIP: openssl not available for cert fixtures"
  fi

  out="$(TUNNELLO_DOCTOR_MIN_FREE_MIB=999999999 bash "$0" --disk-path "$tmp" 2>&1)"; rc=$?
  [ "$rc" = "1" ] && printf '%s' "$out" | grep -q '\[FAIL\] disk'; expect "disk absolute floor fails" $?

  if [ "$failures" = "0" ]; then
    echo "doctor self-test: ALL PASS"
    return 0
  fi
  echo "doctor self-test: $failures FAIL"
  return 1
}

if [ "$SELF_TEST" = "1" ]; then
  self_test
  exit $?
fi

run_checks
exit $?
