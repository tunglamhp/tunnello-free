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
#   TUNNELLO_BROKER_RESTART=1  also `systemctl try-restart
#                              tunnello-broker.service` (brief tunnel
#                              interruption; only needed when reload
#                              is unavailable, e.g. an old unit without
#                              ExecReload)
set -euo pipefail

CERT_SRC="${TUNNELLO_CERT_PATH:-}"
KEY_SRC="${TUNNELLO_KEY_PATH:-}"
EXPORT_DIR="${TUNNELLO_CERT_EXPORT_DIR:-/var/lib/tunnello-certs}"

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
  systemctl reload tunnello-broker.service
  echo "acme-export-cert: tunnello-broker.service reload (SIGHUP) requested; check the broker log for the generation ack"
fi

if [ "${TUNNELLO_BROKER_RESTART:-0}" = "1" ]; then
  systemctl try-restart tunnello-broker.service
  echo "acme-export-cert: tunnello-broker.service restart requested"
fi
