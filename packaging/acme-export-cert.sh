#!/usr/bin/env bash
# Tunnello ACME reload hook: export the issued cert pair for the broker.
#
# Why this exists: tunnello-acme keeps its state dir 0700 and the
# cert/key 0600 (its own user only). The broker runs as a different
# user and must read the pair, but must never see the DNS token or the
# ACME account credentials, and file modes must not be loosened
# silently. So the hook (running as tunnello-acme, after the atomic
# generation swap) copies ONLY fullchain.pem + privkey.pem into a
# dedicated export directory:
#   /var/lib/tunnello-certs  owner tunnello-acme, group tunnello, 2750
#   fullchain.pem/privkey.pem  mode 640 (group tunnello read-only)
# The broker unit mounts that directory read-only. The copy is atomic
# per file (temp file + rename in the same directory), NOT atomic as a
# pair: a crash between the two renames can leave a mismatched
# cert/key pair in the export directory. A running broker keeps the
# old pair in memory; restarting it in that state fails closed (the
# mismatched pair will not load) instead of serving a wrong cert.
# Re-run this hook (or `tunnello-acme ensure`) to export a matching
# pair before restarting. See docs/install.md / docs/acme.md.
#
# Environment (set by tunnello-acme when it runs the hook):
#   TUNNELLO_CERT_PATH / TUNNELLO_KEY_PATH  paths of the new pair
# Optional operator environment:
#   TUNNELLO_CERT_EXPORT_DIR   default /var/lib/tunnello-certs
#   TUNNELLO_BROKER_RELOAD=1   also `systemctl reload
#                              tunnello-broker.service` after both
#                              renames: SIGHUP (unit ExecReload) makes
#                              the broker hot-reload the pair now and
#                              ack generation in its log/metrics
#                              (lab.14; needs a narrow permission for
#                              the ACME user). Without it the broker
#                              still picks the pair up by file poll
#                              (lab.13, default 30 s, two polls).
#   TUNNELLO_BROKER_RELOAD_ACK_URL
#                              opt-in ack verification (lab.15):
#                              loopback metrics URL, e.g.
#                              http://127.0.0.1:<admin-port>/metrics
#                              (requires TUNNELLO_BROKER_RELOAD=1).
#                              The hook scrapes the
#                              tunnello_cert_generation gauge BEFORE
#                              exporting, requests the reload, then
#                              waits for the gauge to increase: only
#                              then does it exit 0. Timeout, a failed
#                              reload request, or an unreadable
#                              baseline all exit nonzero -- the hook
#                              never claims the new pair is serving
#                              without the generation moving. Metrics
#                              on a loopback peer need no session;
#                              there is no metrics token, so the URL
#                              host must be loopback (127.0.0.1,
#                              [::1] or localhost). The URL itself is
#                              never logged.
#   TUNNELLO_BROKER_RELOAD_ACK_TIMEOUT_SECS
#                              ack wait budget, integer 1..20,
#                              default 10. Capped at 20 because
#                              tunnello-acme kills the hook after
#                              30 s (fixed CommandHook timeout).
#   TUNNELLO_BROKER_RELOAD_ACK_INTERVAL_SECS
#                              delay between metrics scrapes,
#                              default 1 (fractional allowed).
#   TUNNELLO_BROKER_RESTART=1  also `systemctl try-restart
#                              tunnello-broker.service` (brief tunnel
#                              interruption; only needed when reload
#                              is unavailable, e.g. an old unit without
#                              ExecReload). Ack verification covers
#                              the reload only, not the restart.
set -euo pipefail

CERT_SRC="${TUNNELLO_CERT_PATH:-}"
KEY_SRC="${TUNNELLO_KEY_PATH:-}"
EXPORT_DIR="${TUNNELLO_CERT_EXPORT_DIR:-/var/lib/tunnello-certs}"
ACK_URL="${TUNNELLO_BROKER_RELOAD_ACK_URL:-}"
ACK_TIMEOUT="${TUNNELLO_BROKER_RELOAD_ACK_TIMEOUT_SECS:-10}"
ACK_INTERVAL="${TUNNELLO_BROKER_RELOAD_ACK_INTERVAL_SECS:-1}"

# --- ack configuration is validated before anything is exported, so
# a misconfiguration fails closed instead of half-applying.
if [ -n "$ACK_URL" ]; then
  if [ "${TUNNELLO_BROKER_RELOAD:-0}" != "1" ]; then
    echo "acme-export-cert: TUNNELLO_BROKER_RELOAD_ACK_URL is set but TUNNELLO_BROKER_RELOAD is not 1; refusing" >&2
    exit 1
  fi
  # Loopback host only: /metrics needs no session from a loopback
  # peer and has no token auth, so a non-loopback URL could only
  # fail (401) or turn the hook into a request cannon. Userinfo in
  # the URL is rejected by anchoring the host right after ://.
  if ! [[ "$ACK_URL" =~ ^https?://(127\.0\.0\.1|\[::1\]|localhost)(:[0-9]{1,5})?(/[^[:space:]]*)?$ ]]; then
    echo "acme-export-cert: TUNNELLO_BROKER_RELOAD_ACK_URL must be an http(s) loopback URL (127.0.0.1, [::1] or localhost); refusing" >&2
    exit 1
  fi
  if ! [[ "$ACK_TIMEOUT" =~ ^[0-9]+$ ]] \
     || [ "$((10#$ACK_TIMEOUT))" -lt 1 ] || [ "$((10#$ACK_TIMEOUT))" -gt 20 ]; then
    echo "acme-export-cert: TUNNELLO_BROKER_RELOAD_ACK_TIMEOUT_SECS must be an integer in 1..20; refusing" >&2
    exit 1
  fi
  ACK_TIMEOUT="$((10#$ACK_TIMEOUT))"
  if ! [[ "$ACK_INTERVAL" =~ ^[0-9]+([.][0-9]+)?$ ]] \
     || ! awk -v v="$ACK_INTERVAL" 'BEGIN { exit !(v > 0 && v <= 5) }'; then
    echo "acme-export-cert: TUNNELLO_BROKER_RELOAD_ACK_INTERVAL_SECS must be a number in (0, 5]; refusing" >&2
    exit 1
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "acme-export-cert: ack verification needs curl in PATH; refusing" >&2
    exit 1
  fi
fi

# scrape_metrics: sets GEN / RELOADS_OK / RELOADS_FAILED from the
# Prometheus exposition. Returns nonzero on transport failure or if
# any of the three series is missing/non-integer (e.g. broker has no
# TLS slot, so the generation gauge is absent). The response body
# and the URL are never printed. The scrape body is capped at
# 1 MiB (--max-filesize) so a bogus local server cannot make the
# hook buffer an unbounded response; over-cap fails closed.
GEN="" RELOADS_OK="" RELOADS_FAILED=""
scrape_metrics() {
  local body parsed
  body="$(curl -q -fsS --proto '=http,https' --max-time 2 --max-filesize 1048576 -- "$ACK_URL" 2>/dev/null)" || return 1
  parsed="$(printf '%s\n' "$body" | awk '
    $1 == "tunnello_cert_generation" { gen = $2 }
    $1 == "tunnello_cert_reloads_total{result=\"ok\"}" { ok = $2 }
    $1 == "tunnello_cert_reloads_total{result=\"failed\"}" { failed = $2 }
    END {
      if (gen == "" || ok == "" || failed == "") exit 1
      printf "%s %s %s", gen, ok, failed
    }')" || return 1
  read -r GEN RELOADS_OK RELOADS_FAILED <<<"$parsed"
  [[ "$GEN" =~ ^[0-9]+$ && "$RELOADS_OK" =~ ^[0-9]+$ && "$RELOADS_FAILED" =~ ^[0-9]+$ ]]
}

if [ -z "$CERT_SRC" ] || [ -z "$KEY_SRC" ]; then
  echo "acme-export-cert: TUNNELLO_CERT_PATH/TUNNELLO_KEY_PATH not set; refusing" >&2
  exit 1
fi
for f in "$CERT_SRC" "$KEY_SRC"; do
  if [ ! -f "$f" ]; then
    echo "acme-export-cert: source not a regular file: $f" >&2
    exit 1
  fi
done

# Baseline BEFORE the export renames: the 30 s file poll could swap
# the new pair in before the SIGHUP lands, and that swap must still
# count as the ack. A failed baseline does not block the export or
# the reload (renewal must not stall on a metrics outage), but the
# hook then exits nonzero as UNVERIFIED instead of claiming success.
BASE_GEN="" BASE_FAILED=""
if [ -n "$ACK_URL" ]; then
  if scrape_metrics; then
    BASE_GEN="$GEN"
    BASE_FAILED="$RELOADS_FAILED"
  else
    echo "acme-export-cert: WARNING baseline metrics scrape failed; will export + reload but the ack cannot be verified" >&2
  fi
fi

mkdir -p "$EXPORT_DIR"

export_one() { # src dst-name
  local src="$1" name="$2" tmp
  tmp="$(mktemp "$EXPORT_DIR/.${name}.tmp.XXXXXX")"
  # shellcheck disable=SC2064
  trap "rm -f '$tmp'" RETURN
  cat "$src" >"$tmp"
  chmod 640 "$tmp"
  mv -f "$tmp" "$EXPORT_DIR/$name"
  trap - RETURN
}

export_one "$CERT_SRC" fullchain.pem
export_one "$KEY_SRC" privkey.pem
echo "acme-export-cert: exported fullchain.pem + privkey.pem (640) to $EXPORT_DIR"

if [ "${TUNNELLO_BROKER_RELOAD:-0}" = "1" ]; then
  if ! systemctl reload tunnello-broker.service; then
    echo "acme-export-cert: ERROR systemctl reload tunnello-broker.service failed; broker was NOT asked to load the exported pair (file poll may still pick it up)" >&2
    exit 1
  fi
  if [ -z "$ACK_URL" ]; then
    echo "acme-export-cert: tunnello-broker.service reload (SIGHUP) requested; ack NOT verified (set TUNNELLO_BROKER_RELOAD_ACK_URL to verify) -- check the broker log for the generation ack"
  elif [ -z "$BASE_GEN" ]; then
    echo "acme-export-cert: ERROR reload requested but ack UNVERIFIED (no baseline generation); check the broker log/metrics before treating the new pair as serving" >&2
    exit 1
  else
    deadline=$((SECONDS + ACK_TIMEOUT))
    last_gen="$BASE_GEN" last_failed="$BASE_FAILED" scrape_fails=0
    while :; do
      if scrape_metrics; then
        last_gen="$GEN" last_failed="$RELOADS_FAILED"
        if [ "$GEN" -lt "$BASE_GEN" ]; then
          # Generation went backwards: the broker restarted and its
          # counters reset. Re-baseline and keep waiting for a swap
          # in the new process; a restart that already loaded the
          # exported pair at startup produces no further increase
          # and will time out as unverified (check the ack log).
          echo "acme-export-cert: generation decreased ($BASE_GEN -> $GEN); broker restart suspected, re-baselining ack wait" >&2
          BASE_GEN="$GEN" BASE_FAILED="$RELOADS_FAILED"
        elif [ "$GEN" -gt "$BASE_GEN" ]; then
          echo "acme-export-cert: reload ack verified: tunnello_cert_generation $BASE_GEN -> $GEN (new pair serving)"
          if [ "$RELOADS_FAILED" -gt "$BASE_FAILED" ]; then
            echo "acme-export-cert: WARNING tunnello_cert_reloads_total{result=\"failed\"} also increased ($BASE_FAILED -> $RELOADS_FAILED); another slot may have rejected its candidate -- check the broker ack log" >&2
          fi
          break
        fi
      else
        scrape_fails=$((scrape_fails + 1))
      fi
      if [ "$SECONDS" -ge "$deadline" ]; then
        echo "acme-export-cert: ERROR reload ack timeout after ${ACK_TIMEOUT}s: tunnello_cert_generation stayed $BASE_GEN -> $last_gen, failed counter $BASE_FAILED -> $last_failed, $scrape_fails scrape failure(s); the new pair is NOT confirmed serving (candidate rejected, pair unchanged/already serving, or SIGHUP not processed -- check the broker ack log)" >&2
        exit 1
      fi
      sleep "$ACK_INTERVAL"
    done
  fi
fi

if [ "${TUNNELLO_BROKER_RESTART:-0}" = "1" ]; then
  if ! systemctl try-restart tunnello-broker.service; then
    echo "acme-export-cert: ERROR systemctl try-restart tunnello-broker.service failed" >&2
    exit 1
  fi
  echo "acme-export-cert: tunnello-broker.service restart requested"
fi
