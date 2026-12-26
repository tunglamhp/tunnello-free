#!/usr/bin/env bash
# Tunnello ACME lab: local Pebble CA + pebble-challtestsrv mock DNS,
# issuing a wildcard certificate through the real tunnello-acme binary
# (DNS-01, apex + wildcard). No real domain, no real credential, no
# public CA: the Pebble directory runs on loopback with a throwaway
# CA generated in a temp dir, and challtestsrv answers the TXT
# lookups. This is the pre-production proof for docs/acme.md; the
# issued certificate is NOT publicly trusted.
#
# Usage: scripts/pebble-lab.sh [--keep] [--domain <lab-domain>]
#   --keep            keep the lab dir (state, cert, CA) afterwards
#                     (default: kept too, path printed; --clean removes)
#   --clean           remove the lab dir on success
#   --domain <d>      lab base domain (default tunnello-lab.example.com)
# Environment:
#   TUNNELLO_ACME_BIN path to tunnello-acme (default target/release/)
#   PEBBLE_IMAGE / CHALLTESTSRV_IMAGE  container images
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${TUNNELLO_ACME_BIN:-$ROOT/target/release/tunnello-acme}"
PEBBLE_IMAGE="${PEBBLE_IMAGE:-ghcr.io/letsencrypt/pebble:latest}"
CHALLTESTSRV_IMAGE="${CHALLTESTSRV_IMAGE:-ghcr.io/letsencrypt/pebble-challtestsrv:latest}"
DOMAIN="tunnello-lab.example.com"
CLEAN=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) shift ;;
    --clean) CLEAN=1; shift ;;
    --domain) DOMAIN="${2:?--domain needs a value}"; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "pebble-lab: unknown option: $1" >&2; exit 2 ;;
  esac
done

command -v podman >/dev/null || { echo "pebble-lab: podman not found" >&2; exit 1; }
command -v openssl >/dev/null || { echo "pebble-lab: openssl not found" >&2; exit 1; }
[ -x "$BIN" ] || { echo "pebble-lab: $BIN missing (cargo build --release -p tunnello-acme)" >&2; exit 1; }

LAB="$(mktemp -d "${TMPDIR:-/tmp}/tunnello-pebble-lab.XXXXXX")"
chmod 700 "$LAB"
SUFFIX="$$"
PEBBLE_CT="tunnello-pebble-lab-$SUFFIX"
CHALL_CT="tunnello-challtestsrv-lab-$SUFFIX"
cleanup() {
  podman rm -f "$PEBBLE_CT" "$CHALL_CT" >/dev/null 2>&1 || true
  if [ "$CLEAN" = "1" ] && [ "${LAB_OK:-0}" = "1" ]; then
    rm -rf "$LAB"
  fi
}
trap cleanup EXIT

# Throwaway lab CA + Pebble directory leaf (SAN localhost/127.0.0.1).
# The CA PEM is handed to tunnello-acme via --directory-ca-file, which
# the binary only honours for custom (non-Let's-Encrypt) directories.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
  -keyout "$LAB/ca.key" -out "$LAB/ca.pem" \
  -subj "/CN=Tunnello Pebble Lab CA (throwaway)" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -keyout "$LAB/localhost.key" -out "$LAB/localhost.csr" \
  -subj "/CN=localhost" >/dev/null 2>&1
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' >"$LAB/localhost.ext"
openssl x509 -req -in "$LAB/localhost.csr" -CA "$LAB/ca.pem" -CAkey "$LAB/ca.key" \
  -CAcreateserial -days 2 -extfile "$LAB/localhost.ext" \
  -out "$LAB/localhost.pem" >/dev/null 2>&1
chmod 600 "$LAB/ca.key" "$LAB/localhost.key"

cat >"$LAB/pebble-config.json" <<EOF
{"pebble":{
  "listenAddress":"127.0.0.1:14000",
  "managementListenAddress":"127.0.0.1:15000",
  "certificate":"/lab/localhost.pem",
  "privateKey":"/lab/localhost.key",
  "httpPort":5002,
  "tlsPort":5001,
  "ocspResponderURL":"",
  "externalAccountBindingRequired":false
}}
EOF

echo "pebble-lab: lab dir $LAB"
echo "pebble-lab: starting challtestsrv (dns :8053, management :8055)"
podman run -d --name "$CHALL_CT" --network host "$CHALLTESTSRV_IMAGE" \
  -management :8055 -dnsserver :8053 -http01 :5002 -tlsalpn01 :5001 \
  -https01 "" -doh "" >/dev/null
echo "pebble-lab: starting Pebble (directory https://localhost:14000/dir)"
podman run -d --name "$PEBBLE_CT" --network host --userns=keep-id \
  -v "$LAB:/lab:ro,Z" -e PEBBLE_VA_NOSLEEP=1 "$PEBBLE_IMAGE" \
  -config /lab/pebble-config.json -dnsserver 127.0.0.1:8053 -strict >/dev/null

for i in $(seq 1 50); do
  if curl -sk --max-time 2 https://localhost:14000/dir >/dev/null 2>&1; then
    break
  fi
  if [ "$i" = "50" ]; then
    echo "pebble-lab: Pebble directory never came up; container logs:" >&2
    podman logs "$PEBBLE_CT" >&2 || true
    podman logs "$CHALL_CT" >&2 || true
    exit 1
  fi
  sleep 0.2
done
echo "pebble-lab: directory up:"
curl -sk https://localhost:14000/dir
echo

mkdir -p "$LAB/state"
echo "pebble-lab: tunnello-acme ensure (domain $DOMAIN + *.$DOMAIN, DNS-01)"
"$BIN" ensure \
  --domain "$DOMAIN" \
  --provider challtestsrv \
  --challtestsrv-url http://127.0.0.1:8055 \
  --directory https://localhost:14000/dir \
  --directory-ca-file "$LAB/ca.pem" \
  --state-dir "$LAB/state" \
  --propagation-secs 0

CERT="$LAB/state/current/fullchain.pem"
[ -f "$CERT" ] || { echo "pebble-lab: no certificate installed at $CERT" >&2; exit 1; }
echo "pebble-lab: installed certificate:"
openssl x509 -in "$CERT" -noout -subject -issuer -dates \
  -ext subjectAltName 2>/dev/null || openssl x509 -in "$CERT" -noout -subject -issuer -dates
# The leaf must cover apex + wildcard; fail loudly otherwise.
SAN="$(openssl x509 -in "$CERT" -noout -ext subjectAltName 2>/dev/null || true)"
case "$SAN" in
  *"$DOMAIN"*"*.$DOMAIN"*|*"*.$DOMAIN"*"$DOMAIN"*) ;;
  *) echo "pebble-lab: SAN does not cover $DOMAIN + *.$DOMAIN: $SAN" >&2; exit 1 ;;
esac
# Chain must verify against the Pebble issuer root (management API,
# itself behind the lab CA) — proves a real CA chain, not self-signed.
curl -sk --cacert "$LAB/ca.pem" https://localhost:15000/roots/0 -o "$LAB/pebble-root.pem"
# fullchain = leaf + intermediate; verify leaf with the intermediate
# as untrusted chain against the Pebble issuer root.
LAB="$LAB" awk '/BEGIN CERTIFICATE/{n++} {print > (ENVIRON["LAB"] "/chain-" n ".pem")}' "$CERT"
if openssl verify -CAfile "$LAB/pebble-root.pem" -untrusted "$LAB/chain-2.pem" \
     "$LAB/chain-1.pem" >/dev/null 2>&1; then
  echo "pebble-lab: chain verifies against Pebble issuer root"
else
  echo "pebble-lab: chain does NOT verify against Pebble root" >&2
  openssl verify -CAfile "$LAB/pebble-root.pem" -untrusted "$LAB/chain-2.pem" \
    "$LAB/chain-1.pem" >&2 || true
  exit 1
fi

echo "pebble-lab: doctor:"
"$BIN" doctor \
  --domain "$DOMAIN" \
  --provider challtestsrv \
  --challtestsrv-url http://127.0.0.1:8055 \
  --directory https://localhost:14000/dir \
  --directory-ca-file "$LAB/ca.pem" \
  --state-dir "$LAB/state" || true

LAB_OK=1
echo "pebble-lab: PASS wildcard issued for $DOMAIN via local Pebble (lab only, not publicly trusted)"
echo "pebble-lab: lab dir: $LAB"
