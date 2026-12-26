#!/usr/bin/env bash
# Validate SBOMs with the OFFICIAL validators (lab.8 Lane B):
#   * CycloneDX: cyclonedx-cli from the CycloneDX project
#     (github.com/CycloneDX/cyclonedx-cli), pinned version + SHA-256.
#   * SPDX: spdx-tools (pyspdxtools) from the SPDX project
#     (github.com/spdx/tools-python, PyPI spdx-tools), installed into
#     a local venv from scripts/spdx-tools-requirements.txt: every
#     transitive pip dependency exact-version pinned with SHA-256
#     hashes, installed with --require-hashes, and the resulting
#     freeze verified against the pins (lab.9; lab.8 pinned only
#     spdx-tools itself). pip itself comes from the host Python's
#     ensurepip and remains unpinned -- stated, not hidden.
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

while [ $# -gt 0 ]; do
  case "$1" in
    --tools-dir) TOOLS_DIR="${2:?--tools-dir needs a value}"; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    -*) echo "validate-sbom: unknown option: $1" >&2; exit 2 ;;
    *) SBOM_DIR="$1"; shift ;;
  esac
done

die() { echo "validate-sbom: error: $*" >&2; exit 2; }
log() { echo "validate-sbom: $*"; }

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
  log "downloading cyclonedx-cli $CYCLONEDX_CLI_VERSION from $url"
  tmp="$TOOLS_DIR/.cyclonedx-download"
  if command -v curl >/dev/null; then
    curl -fsSL --max-time 300 -o "$tmp" "$url" || die "download failed: $url"
  elif command -v wget >/dev/null; then
    wget -q -O "$tmp" "$url" || die "download failed: $url"
  else
    die "neither curl nor wget available to download cyclonedx-cli"
  fi
  echo "$CYCLONEDX_CLI_SHA256  $tmp" | sha256sum -c - >/dev/null \
    || { rm -f "$tmp"; die "cyclonedx-cli SHA-256 mismatch; refusing to run it"; }
  chmod +x "$tmp"
  mv "$tmp" "$CDX_BIN"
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
  log "installing spdx-tools==$SPDX_TOOLS_VERSION (pinned transitive deps, --require-hashes) into $VENV"
  python3 -m venv "$VENV" || die "python3 -m venv failed"
  "$VENV/bin/pip" install -q --disable-pip-version-check \
    --require-hashes -r "$SPDX_REQUIREMENTS" \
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
    if name in ("pip", "setuptools", "wheel"):
        continue  # ensurepip bootstrap, not part of the pinned set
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
log "spdx-tools: $("$VENV/bin/pip" show spdx-tools | sed -n 's/^Version: //p')"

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
