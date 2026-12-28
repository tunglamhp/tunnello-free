#!/usr/bin/env bash
# Tunnello loopback benchmark (QC-08..QC-10 + lab.14 SQLite prune A/B).
# Usage: bash scripts/bench.sh [output-json]   (default /tmp/tunnello-bench.json)
# Refuses to measure when load1 >= 6 (numbers would not be evidence).
# Exit code 3 = a pre-fixed threshold missed; raw JSON is still written.
#
# Conditions are recorded, not assumed (lab.14 lane C): git revision is
# exported into the JSON, a dirty tree is announced (numbers then
# describe the working tree, not the revision), load1 is printed
# before/after (the binary also records it in JSON), and the whole run
# holds the shared build flock so no lane build can pollute the
# measurement. Same-machine loopback only -- never an Internet claim.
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

export TUNNELLO_BENCH_GIT_REV="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
echo "bench: git_rev=$TUNNELLO_BENCH_GIT_REV"
if [ -n "$(git status --porcelain 2>/dev/null)" ]; then
  echo "bench: WARNING working tree is dirty; numbers describe the tree, not $TUNNELLO_BENCH_GIT_REV" >&2
fi
grep -m1 'model name' /proc/cpuinfo | sed 's/^/bench: /' || true
echo "bench: nproc=$(nproc)"

# One heavy job at a time on the shared host (same lock the lanes use).
exec 9>/tmp/tunnello-build.lock
flock 9

timeout 900 nice -n 10 env CARGO_BUILD_JOBS=2 cargo build --release -p tunnello-bench
timeout 900 nice -n 10 ./target/release/tunnello-bench --runs 3 --json "$OUT"
echo "bench: load1 after=$(awk '{print $1}' /proc/loadavg)"
