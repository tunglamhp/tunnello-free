#!/usr/bin/env bash
# Tunnello Wave 1 loopback benchmark (QC-08..QC-10).
# Usage: bash scripts/bench.sh [output-json]   (default /tmp/tunnello-bench.json)
# Refuses to measure when load1 >= 6 (numbers would not be evidence).
# Exit code 3 = a pre-fixed threshold missed; raw JSON is still written.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
OUT="${1:-/tmp/tunnello-bench.json}"

LOAD1="$(awk '{print $1}' /proc/loadavg)"
awk -v l="$LOAD1" 'BEGIN { exit !(l < 6) }' || {
  echo "bench: load1=$LOAD1 >= 6; refusing to measure (rerun when the machine is quieter)" >&2
  exit 1
}
echo "bench: load1=$LOAD1"

timeout 900 nice -n 10 env CARGO_BUILD_JOBS=2 cargo build --release -p tunnello-bench
timeout 900 nice -n 10 ./target/release/tunnello-bench --runs 3 --json "$OUT"
