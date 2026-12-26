#!/usr/bin/env bash
set -euo pipefail
# Lab-only minisign proof: TEST keypair generated in a temp dir,
# package signed + verified + tamper-rejected + install.sh
# --require-signature exercised, then the TEST secret key is
# destroyed. The official package remains signed=0 until the
# operator creates a real key offline (docs/install.md BLOCK).
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
LAB="$(mktemp -d "${TMPDIR:-/tmp}/tunnello-minisign-lab.XXXXXX")"
mkdir -p "$LAB/bin"; chmod 700 "$LAB"
echo "minisign-lab: lab dir $LAB"
# minisign tool in a throwaway alpine image (not installed on host)
if ! podman image exists localhost/tunnello-minisign-lab:latest; then
  printf 'FROM docker.io/library/alpine:edge\nRUN apk add --no-cache minisign\n' | \
    timeout 300 nice -n 10 podman build -t localhost/tunnello-minisign-lab:latest - >/dev/null
fi
cat >"$LAB/bin/minisign" <<WRAP
#!/usr/bin/env bash
exec podman run --rm --userns=keep-id -v "$LAB:$LAB:Z" \
  localhost/tunnello-minisign-lab:latest minisign "\$@"
WRAP
chmod +x "$LAB/bin/minisign"
export PATH="$LAB/bin:$PATH"
minisign -v
# TEST keypair, no password, generated in lab dir only. Never a release key.
minisign -G -W -f -p "$LAB/TEST-minisign.pub" -s "$LAB/TEST-minisign.key"
chmod 600 "$LAB/TEST-minisign.key"
echo "--- unsigned package (official path today: no operator key)"
timeout 300 nice -n 10 bash scripts/package.sh --skip-build \
  --out-dir "$LAB/dist-unsigned" 2>&1 | tail -n 12
echo "--- LAB-TEST-signed package (throwaway key, version labelled labtest)"
TUNNELLO_MINISIGN_SECRET_KEY="$LAB/TEST-minisign.key" \
  timeout 300 nice -n 10 bash scripts/package.sh --skip-build \
  --version 0.1.0-labtest --out-dir "$LAB/dist-test-signed" 2>&1 | tail -n 8
echo "--- verify signatures + checksums"
cd "$LAB/dist-test-signed"
ls -l
minisign -V -p "$LAB/TEST-minisign.pub" -m "$LAB/dist-test-signed/SHA256SUMS" -x "$LAB/dist-test-signed/SHA256SUMS.minisig"
for f in "$LAB"/dist-test-signed/*.tar.gz.sha256; do
  minisign -V -p "$LAB/TEST-minisign.pub" -m "$f" -x "$f.minisig"
done
sha256sum -c SHA256SUMS
echo "--- tamper test (must FAIL)"
cp SHA256SUMS "$LAB/SHA256SUMS.tampered"
printf 'x' >>"$LAB/SHA256SUMS.tampered"
if minisign -V -p "$LAB/TEST-minisign.pub" -m "$LAB/SHA256SUMS.tampered" \
     -x "$LAB/dist-test-signed/SHA256SUMS.minisig" 2>/dev/null; then
  echo "TAMPER TEST FAILED: tampered file verified"; exit 1
else
  echo "tamper correctly rejected"
fi
echo "--- install.sh --require-signature into lab prefix (TEST pubkey)"
mkdir -p "$LAB/tmp"
cd "$LAB/dist-test-signed"
TMPDIR="$LAB/tmp" timeout 300 nice -n 10 bash install.sh \
  --tarball tunnello-0.1.0-labtest-*.tar.gz --checksum SHA256SUMS \
  --minisign-pubkey "$LAB/TEST-minisign.pub" --require-signature \
  --prefix "$LAB/prefix" 2>&1 | tail -n 5
cd "$ROOT"
echo "--- destroy TEST secret key"
shred -u "$LAB/TEST-minisign.key" 2>/dev/null || rm -f "$LAB/TEST-minisign.key"
ls "$LAB"
echo "MINISIGN-LAB PASS (test key destroyed; official signed=0 unchanged)"
