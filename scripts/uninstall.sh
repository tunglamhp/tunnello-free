#!/usr/bin/env bash
# Tunnello uninstaller / rollback.
#
# Default: remove binaries, version directories, and symlinks; KEEP
# config and data (paths printed). --purge additionally deletes config
# and data. --rollback swaps `current` back to the `previous` version
# and runs the doctor; it deletes nothing.
#
# Safety: refuses empty/dangerous prefixes (/, /usr, /etc, ...), refuses
# a prefix with no .tunnello-install marker unless --force, and only
# ever deletes inside the resolved prefix/config/data directories.
# Systemd units are touched only with explicit --systemd-dir (or, on a
# root system uninstall, the real /etc/systemd/system).
set -euo pipefail

PREFIX=""
PREFIX_GIVEN=0
CONFIG_DIR=""
DATA_DIR=""
ACME_DATA_DIR=""
CERT_DIR=""
PURGE=0
ROLLBACK=0
SYSTEMD_DIR=""
SYSTEMD_GIVEN=0
ASSUME_YES=0
FORCE=0

usage() {
  cat <<'EOF'
Usage: uninstall.sh [--prefix <dir>] [--purge] [--yes]
       uninstall.sh --rollback [--prefix <dir>]

  --prefix <dir>      sandbox prefix (default: system layout /opt/tunnello)
  --config-dir <dir>  config directory override
  --data-dir <dir>    broker data directory override
  --acme-data-dir <dir>  ACME state directory override
  --cert-dir <dir>    exported cert directory override
  --purge             also delete config and data (default: keep both)
  --rollback          swap current <-> previous version, run doctor,
                      delete nothing
  --systemd-dir <dir> also remove tunnello units from this directory
                      (systemctl stop/disable only for the real
                      /etc/systemd/system as root)
  --yes               do not ask for confirmation (required for --purge
                      in non-interactive use)
  --force             operate even without a .tunnello-install marker
  -h, --help          this help
EOF
}

die() { echo "uninstall.sh: error: $*" >&2; exit 1; }
note() { echo "uninstall.sh: $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) PREFIX="${2:?--prefix needs a value}"; PREFIX_GIVEN=1; shift 2 ;;
    --config-dir) CONFIG_DIR="${2:?--config-dir needs a value}"; shift 2 ;;
    --data-dir) DATA_DIR="${2:?--data-dir needs a value}"; shift 2 ;;
    --acme-data-dir) ACME_DATA_DIR="${2:?--acme-data-dir needs a value}"; shift 2 ;;
    --cert-dir) CERT_DIR="${2:?--cert-dir needs a value}"; shift 2 ;;
    --purge) PURGE=1; shift ;;
    --rollback) ROLLBACK=1; shift ;;
    --systemd-dir) SYSTEMD_DIR="${2:?--systemd-dir needs a value}"; SYSTEMD_GIVEN=1; shift 2 ;;
    --yes) ASSUME_YES=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "uninstall.sh: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -n "$CONFIG_DIR" ] && CONFIG_DIR_WAS_GIVEN=1
[ -n "$DATA_DIR" ] && DATA_DIR_WAS_GIVEN=1
[ -n "$ACME_DATA_DIR" ] && ACME_DATA_DIR_WAS_GIVEN=1
[ -n "$CERT_DIR" ] && CERT_DIR_WAS_GIVEN=1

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

# Recorded layout wins over defaults (explicit flags win over marker).
MARKER="$PREFIX/.tunnello-install"
if [ -f "$MARKER" ]; then
  while IFS='=' read -r k v; do
    case "$k" in
      config_dir) [ -z "${CONFIG_DIR_WAS_GIVEN:-}" ] && CONFIG_DIR="$v" ;;
      data_dir) [ -z "${DATA_DIR_WAS_GIVEN:-}" ] && DATA_DIR="$v" ;;
      acme_data_dir) [ -z "${ACME_DATA_DIR_WAS_GIVEN:-}" ] && ACME_DATA_DIR="$v" ;;
      cert_dir) [ -z "${CERT_DIR_WAS_GIVEN:-}" ] && CERT_DIR="$v" ;;
    esac
  done <"$MARKER"
fi

refuse_dangerous() { # path label
  local p
  [ -n "$1" ] || die "refusing empty $2 path"
  p="$(realpath -m "$1")"
  case "$p" in
    /|/usr|/usr/local|/usr/local/bin|/etc|/var|/var/lib|/opt|/home|/root|"$HOME")
      die "refusing dangerous $2 path: $p" ;;
  esac
}
refuse_dangerous "$PREFIX" prefix
refuse_dangerous "$CONFIG_DIR" config-dir
refuse_dangerous "$DATA_DIR" data-dir
refuse_dangerous "$ACME_DATA_DIR" acme-data-dir
refuse_dangerous "$CERT_DIR" cert-dir

if [ ! -f "$MARKER" ] && [ "$FORCE" = "0" ]; then
  die "no .tunnello-install marker in $PREFIX; refusing to guess (use --force only if you are sure this is a Tunnello prefix)"
fi

swap_link() { # target linkpath
  local tmp="$2.tmp.$$"
  rm -f "$tmp"
  ln -s "$1" "$tmp"
  mv -Tf "$tmp" "$2"
}

# ------------------------------------------------------------------ rollback
if [ "$ROLLBACK" = "1" ]; then
  [ -L "$PREFIX/current" ] || die "no current symlink in $PREFIX; nothing to roll back"
  [ -L "$PREFIX/previous" ] || die "no previous version recorded in $PREFIX; rollback impossible"
  CUR="$(basename "$(readlink "$PREFIX/current")")"
  PREV="$(basename "$(readlink "$PREFIX/previous")")"
  [ -d "$PREFIX/versions/$PREV" ] || die "previous version directory missing: $PREFIX/versions/$PREV"
  swap_link "versions/$PREV" "$PREFIX/current"
  swap_link "versions/$CUR" "$PREFIX/previous"
  note "rolled back: current $CUR -> $PREV (previous now $CUR; roll forward by running --rollback again)"
  # Doctor from the rolled-back version's own installer.
  if [ -x "$PREFIX/current/scripts/install.sh" ]; then
    "$PREFIX/current/scripts/install.sh" --doctor --prefix "$PREFIX" \
      --config-dir "$CONFIG_DIR" --data-dir "$DATA_DIR" \
      --acme-data-dir "$ACME_DATA_DIR" --cert-dir "$CERT_DIR"
  else
    die "rolled-back version has no scripts/install.sh for doctor"
  fi
  exit $?
fi

# ----------------------------------------------------------------- uninstall
if [ "$PURGE" = "1" ] && [ "$ASSUME_YES" = "0" ]; then
  if [ -t 0 ]; then
    printf 'uninstall.sh: --purge will DELETE config (%s) and data (%s, %s, %s). Type yes to continue: ' \
      "$CONFIG_DIR" "$DATA_DIR" "$ACME_DATA_DIR" "$CERT_DIR"
    read -r answer
    [ "$answer" = "yes" ] || die "purge not confirmed; nothing deleted"
  else
    die "--purge in non-interactive use requires --yes; nothing deleted"
  fi
fi

# Systemd: explicit dir, or real system dir on a root system uninstall.
if [ "$SYSTEMD_GIVEN" = "0" ] && [ "$PREFIX_GIVEN" = "0" ] && [ "$(id -u)" = "0" ]; then
  SYSTEMD_DIR="/etc/systemd/system"
  SYSTEMD_GIVEN=1
fi
if [ "$SYSTEMD_GIVEN" = "1" ]; then
  refuse_dangerous_systemd() {
    case "$(realpath -m "$1")" in
      /|/etc|/usr|/var) die "refusing dangerous systemd dir: $1" ;;
    esac
  }
  refuse_dangerous_systemd "$SYSTEMD_DIR"
  if [ "$SYSTEMD_DIR" = "/etc/systemd/system" ] && [ "$(id -u)" = "0" ] \
     && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now tunnello-broker.service tunnello-client.service \
      tunnello-acme.timer tunnello-acme.service 2>/dev/null || true
    note "systemd services disabled/stopped (best effort)"
  fi
  for unit in tunnello-broker.service tunnello-client.service \
              tunnello-acme.service tunnello-acme.timer; do
    rm -f "$SYSTEMD_DIR/$unit"
  done
  note "systemd units removed from $SYSTEMD_DIR"
  if [ "$SYSTEMD_DIR" = "/etc/systemd/system" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
  fi
fi

# /usr/local/bin links (system layout only, and only if they point here).
if [ "$PREFIX_GIVEN" = "0" ]; then
  for b in tunnello-broker tunnello-client tunnello-acme; do
    link="/usr/local/bin/$b"
    if [ -L "$link" ]; then
      case "$(readlink "$link")" in
        "$PREFIX"/*) rm -f "$link"; note "removed $link" ;;
      esac
    fi
  done
fi

# Binaries + versions + symlinks inside the prefix.
for b in tunnello-broker tunnello-client tunnello-acme tunnello-echo; do
  [ -L "$PREFIX/bin/$b" ] && rm -f "$PREFIX/bin/$b"
done
rmdir "$PREFIX/bin" 2>/dev/null || true
rm -f "$PREFIX/current" "$PREFIX/previous"
rm -rf "$PREFIX/versions" "$PREFIX"/.staging.* "$PREFIX"/.old.*
rm -f "$MARKER"
note "binaries and version directories removed from $PREFIX"

if [ "$PURGE" = "1" ]; then
  rm -rf "$CONFIG_DIR" "$DATA_DIR" "$ACME_DATA_DIR" "$CERT_DIR"
  note "purged config $CONFIG_DIR"
  note "purged data $DATA_DIR, $ACME_DATA_DIR, $CERT_DIR"
  # Remove now-empty parent scaffolding inside the prefix, then the
  # prefix itself if nothing else remains.
  rmdir "$PREFIX/etc" "$PREFIX/var/lib" "$PREFIX/var" 2>/dev/null || true
  if rmdir "$PREFIX" 2>/dev/null; then
    note "prefix $PREFIX removed"
  else
    note "prefix $PREFIX kept (not empty; inspect manually)"
  fi
else
  note "kept config: $CONFIG_DIR"
  note "kept data:   $DATA_DIR"
  note "kept ACME state: $ACME_DATA_DIR"
  note "kept exported certs: $CERT_DIR"
  note "delete them with: uninstall.sh --prefix $PREFIX --purge --yes (marker already removed; add --force)"
fi
note "uninstall complete"
