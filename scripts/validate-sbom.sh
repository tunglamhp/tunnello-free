#!/usr/bin/env bash
# Validate SBOMs with the OFFICIAL validators (lab.8 Lane B):
#   * CycloneDX: cyclonedx-cli from the CycloneDX project
#     (github.com/CycloneDX/cyclonedx-cli), pinned version + SHA-256.
#   * SPDX: spdx-tools (pyspdxtools) from the SPDX project
#     (github.com/spdx/tools-python, PyPI spdx-tools), installed into
#     a local venv from scripts/spdx-tools-requirements.txt: every
#     transitive pip dependency exact-version pinned with SHA-256
#     hashes, installed with --require-hashes --only-binary=:all:,
#     and the resulting package set verified against the pins
#     exactly, pip included (lab.9 pinned the transitive deps;
#     lab.10 closes the lab.9 residual: pip itself is no longer
#     taken from the host Python's ensurepip. The venv is created
#     --without-pip and bootstrapped from a pinned, SHA-256-verified
#     pip wheel run via PYTHONPATH; that same pip then installs the
#     pinned set, itself included, from PyPI. --only-binary means
#     no sdist is ever built, so no unpinned build backend
#     (setuptools/wheel via build isolation) runs either; on a
#     platform/Python with no wheel for a pin this fails closed
#     instead of building. What remains unpinned, stated not
#     hidden: the host python3 interpreter and curl/wget.)
#
# This gate exists because the lab.7 SPDX SBOM was never run through
# an official validator and was in fact invalid (no DESCRIBES
# relationship); the generator is fixed in scripts/generate-sbom.py
# and this script keeps it that way. Structural match against
# Cargo.lock is checked separately by scripts/check-deterministic.py.
#
# Usage: scripts/validate-sbom.sh [sbom-dir] [--tools-dir <dir>]
#   sbom-dir defaults to dist/sbom, tools cache to target/sbom-tools.
# Exit 0 = both validators PASS, 1 = validation failed, 2 = usage/IO.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SBOM_DIR="dist/sbom"
TOOLS_DIR="$ROOT/target/sbom-tools"

CYCLONEDX_CLI_VERSION="0.33.1"
# SHA-256 of cyclonedx-linux-x64 from the v0.33.1 GitHub release
# (downloaded and hashed in lab.8, 2026-12-26). Bump together.
CYCLONEDX_CLI_SHA256="bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746"
SPDX_TOOLS_VERSION="0.8.5"
SPDX_REQUIREMENTS="$ROOT/scripts/spdx-tools-requirements.txt"
# pip bootstrap pin (lab.10): version + SHA-256 of the py3-none-any
# wheel on PyPI (files.pythonhosted.org, fetched and hashed
# 2026-12-27). Must match the pip== pin + one of its hashes in
# spdx-tools-requirements.txt; check-deterministic.py cross-checks
# the two so they cannot drift apart. Bump all three together.
PIP_BOOTSTRAP_VERSION="26.3.1"
PIP_BOOTSTRAP_SHA256="5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb"
PIP_BOOTSTRAP_URL="https://files.pythonhosted.org/packages/81/58/267b69da183283de67d6f1567dca30b7725f556a5a96451a096e426097e4/pip-$PIP_BOOTSTRAP_VERSION-py3-none-any.whl"

while [ $# -gt 0 ]; do
  case "$1" in
    --tools-dir) TOOLS_DIR="${2:?--tools-dir needs a value}"; shift 2 ;;
    -h|--help) sed -n '2,31p' "$0"; exit 0 ;;
    -*) echo "validate-sbom: unknown option: $1" >&2; exit 2 ;;
    *) SBOM_DIR="$1"; shift ;;
  esac
done

die() { echo "validate-sbom: error: $*" >&2; exit 2; }
log() { echo "validate-sbom: $*"; }
# download_pinned <url> <sha256> <dest>: fetch, verify, move into
# place; any mismatch deletes the download and refuses to use it.
download_pinned() {
  local url="$1" sha="$2" dest="$3" tmp="$3.download"
  log "downloading $url"
  if command -v curl >/dev/null; then
    curl -fsSL --max-time 300 -o "$tmp" "$url" || die "download failed: $url"
  elif command -v wget >/dev/null; then
    wget -q -O "$tmp" "$url" || die "download failed: $url"
  else
    die "neither curl nor wget available to download $url"
  fi
  echo "$sha  $tmp" | sha256sum -c - >/dev/null \
    || { rm -f "$tmp"; die "SHA-256 mismatch for $url; refusing to use it"; }
  mv "$tmp" "$dest"
}

CDX_FILE="$SBOM_DIR/sbom.cyclonedx.json"
SPDX_FILE="$SBOM_DIR/sbom.spdx.json"
[ -f "$CDX_FILE" ] || die "missing $CDX_FILE (run scripts/generate-sbom.py first)"
[ -f "$SPDX_FILE" ] || die "missing $SPDX_FILE (run scripts/generate-sbom.py first)"
mkdir -p "$TOOLS_DIR"

# --- CycloneDX CLI (pinned + checksum-verified download) -----------
CDX_BIN="$TOOLS_DIR/cyclonedx-$CYCLONEDX_CLI_VERSION"
if [ ! -x "$CDX_BIN" ]; then
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) asset="cyclonedx-linux-x64" ;;
    Linux-aarch64|Linux-arm64) asset="cyclonedx-linux-arm64" ;;
    *) die "no pinned cyclonedx-cli asset for $(uname -s)-$(uname -m); install cyclonedx-cli $CYCLONEDX_CLI_VERSION manually" ;;
  esac
  if [ "$asset" != "cyclonedx-linux-x64" ]; then
    die "SHA-256 pin only recorded for cyclonedx-linux-x64; refusing unverified download of $asset"
  fi
  url="https://github.com/CycloneDX/cyclonedx-cli/releases/download/v$CYCLONEDX_CLI_VERSION/$asset"
  download_pinned "$url" "$CYCLONEDX_CLI_SHA256" "$CDX_BIN"
  chmod +x "$CDX_BIN"
fi
log "cyclonedx-cli: $("$CDX_BIN" --version)"

# --- SPDX tools (pinned + hashed transitive deps, local venv) -------
[ -f "$SPDX_REQUIREMENTS" ] || die "missing $SPDX_REQUIREMENTS"
# Venv is keyed by the requirements hash: changing a pin can never
# silently reuse a venv built from the old pins.
REQ_HASH="$(sha256sum "$SPDX_REQUIREMENTS" | cut -c1-12)"
VENV="$TOOLS_DIR/venv-spdx-$SPDX_TOOLS_VERSION-$REQ_HASH"
if [ ! -x "$VENV/bin/pyspdxtools" ]; then
  command -v python3 >/dev/null || die "python3 not found (needed for spdx-tools)"
  # spdx-tools needs >=3.10, xmltodict/uritools >=3.11; fail with a
  # clear message instead of a resolver error on old interpreters.
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
    || die "python3 >= 3.11 required for spdx-tools validator (found $(python3 --version 2>&1))"
  PIP_WHEEL="$TOOLS_DIR/pip-$PIP_BOOTSTRAP_VERSION-py3-none-any.whl"
  if [ ! -f "$PIP_WHEEL" ]; then
    download_pinned "$PIP_BOOTSTRAP_URL" "$PIP_BOOTSTRAP_SHA256" "$PIP_WHEEL"
  else
    # Cached wheel is re-verified every run: a poisoned cache dir
    # must not smuggle a different bootstrap pip past the pin.
    echo "$PIP_BOOTSTRAP_SHA256  $PIP_WHEEL" | sha256sum -c - >/dev/null \
      || die "cached pip bootstrap wheel SHA-256 mismatch; delete $PIP_WHEEL and re-run"
  fi
  log "installing spdx-tools==$SPDX_TOOLS_VERSION + pinned deps (pip $PIP_BOOTSTRAP_VERSION bootstrap wheel, --require-hashes --only-binary=:all:) into $VENV"
  # --without-pip: the host ensurepip pip never runs. A leftover
  # half-built venv from a failed run is removed first so the
  # package set below is exactly what this install produced.
  case "$VENV" in */venv-spdx-*) ;; *) die "refusing to remove unexpected venv path: $VENV" ;; esac
  rm -rf "$VENV"
  python3 -m venv --without-pip "$VENV" || die "python3 -m venv --without-pip failed"
  # Run the pinned pip straight from its verified wheel. Caller
  # PYTHONPATH/PIP_* config must not leak in: PYTHONPATH is set to
  # exactly the wheel, pip config file is /dev/null, index pinned.
  env -u PIP_INDEX_URL -u PIP_EXTRA_INDEX_URL -u PIP_TRUSTED_HOST \
    PYTHONPATH="$PIP_WHEEL" PYTHONNOUSERSITE=1 PIP_CONFIG_FILE=/dev/null \
    "$VENV/bin/python" -m pip install -q --disable-pip-version-check \
    --no-cache-dir --index-url https://pypi.org/simple \
    --only-binary=:all: --require-hashes -r "$SPDX_REQUIREMENTS" \
    || die "pip install --require-hashes failed (pin/hash mismatch?)"
fi
# Verify the venv really is the pinned set (guards a poisoned or
# stale cache dir): freeze must equal the requirements pins exactly.
if ! "$VENV/bin/python" - "$SPDX_REQUIREMENTS" <<'PYEOF'
import importlib.metadata
import re
import sys

pins = {}
for line in open(sys.argv[1]):
    m = re.match(r"^([A-Za-z0-9_.-]+)==([^\s\\]+)", line)
    if m:
        pins[re.sub(r"[-_.]+", "-", m.group(1)).lower()] = m.group(2)
installed = {}
for dist in importlib.metadata.distributions():
    name = re.sub(r"[-_.]+", "-", dist.metadata["Name"]).lower()
    # No exceptions (lab.10): pip is a pinned package like the rest,
    # and setuptools/wheel must be absent -- the venv is created
    # --without-pip and only wheels are installed, so anything
    # extra here means the cache/venv was tampered with or stale.
    installed[name] = dist.version
if installed != pins:
    print(f"validate-sbom: venv package set != pins: "
          f"installed={sorted(installed.items())} "
          f"pins={sorted(pins.items())}", file=sys.stderr)
    sys.exit(1)
print(f"validate-sbom: spdx-tools venv matches {len(pins)} pinned "
      f"packages exactly")
PYEOF
then
  die "spdx-tools venv does not match pinned requirements; delete $VENV and re-run"
fi
log "spdx-tools: $("$VENV/bin/pip" show spdx-tools | sed -n 's/^Version: //p') (pip $("$VENV/bin/pip" --version | sed -n 's/^pip \([^ ]*\).*/\1/p'))"

# --- validate (truncate failure output: cyclonedx-cli dumps the
#     whole document on schema errors) -------------------------------
fail=0
log "validating $CDX_FILE (CycloneDX 1.5, official cyclonedx-cli)"
if out="$("$CDX_BIN" validate --input-file "$CDX_FILE" \
      --input-format json --input-version v1_5 --fail-on-errors 2>&1)"; then
  echo "$out"
  log "CycloneDX validator: PASS"
else
  printf '%s\n' "$out" | head -c 4000 >&2 || true  # head may SIGPIPE
  log "CycloneDX validator: FAIL"
  fail=1
fi

log "validating $SPDX_FILE (SPDX 2.3, official spdx-tools/pyspdxtools)"
if out="$("$VENV/bin/pyspdxtools" --infile "$SPDX_FILE" 2>&1)"; then
  [ -n "$out" ] && echo "$out"
  log "SPDX validator: PASS"
else
  printf '%s\n' "$out" | head -c 4000 >&2 || true  # head may SIGPIPE
  log "SPDX validator: FAIL"
  fail=1
fi

[ "$fail" -eq 0 ] || exit 1
log "OK: both SBOMs pass their official validators"
