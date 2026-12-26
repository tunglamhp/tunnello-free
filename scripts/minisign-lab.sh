#!/usr/bin/env bash
set -euo pipefail
# Lab-only minisign proof: TEST keypairs generated in a temp dir,
# package dual-signed (Ed25519 `.minisig` mandatory leg + SLH-DSA
# `.minisig2` optional leg, lab.8) + verified + tamper-rejected on
# both legs + install.sh --require-signature2 exercised, then the
# TEST secret keys are shredded. Needs minisign >= 2.0 (SLH-DSA).
# Lab.9 adds the compatibility leg: the Ed25519 signature of the
# dual-signed package is verified with an OLD minisign (<= 0.12,
# Alpine 3.20 ships 0.11) -- verify + tamper-reject + an install
# through the old tool once the .minisig2 files are absent (the
# pre-lab.8 installer shape), while the current installer with only
# the Ed pubkey pinned must refuse the dual-signed package rather
# than ignore the unverifiable .minisig2.
# The official package remains signed=0 until the operator creates
# real keys offline (docs/install.md BLOCK).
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
# TEST keypairs, no password, generated in lab dir only. Never release
# keys. Ed25519 leg needs -E (minisign 2.x -G defaults to SLH-DSA).
minisign -G -E -W -f -p "$LAB/TEST-minisign.pub" -s "$LAB/TEST-minisign.key"
minisign -G -W -f -p "$LAB/TEST-minisign2.pub" -s "$LAB/TEST-minisign2.key"
chmod 600 "$LAB/TEST-minisign.key" "$LAB/TEST-minisign2.key"
echo "--- unsigned package (official path today: no operator key)"
timeout 300 nice -n 10 bash scripts/package.sh --skip-build \
  --out-dir "$LAB/dist-unsigned" 2>&1 | tail -n 12
echo "--- LAB-TEST dual-signed package (throwaway keys, version labelled labtest)"
TUNNELLO_MINISIGN_SECRET_KEY="$LAB/TEST-minisign.key" \
TUNNELLO_MINISIGN2_SECRET_KEY="$LAB/TEST-minisign2.key" \
  timeout 300 nice -n 10 bash scripts/package.sh --skip-build \
  --version 0.1.0-labtest --out-dir "$LAB/dist-test-signed" 2>&1 | tail -n 9
echo "--- verify signatures + checksums"
cd "$LAB/dist-test-signed"
ls -l
minisign -V -p "$LAB/TEST-minisign.pub" -m "$LAB/dist-test-signed/SHA256SUMS" -x "$LAB/dist-test-signed/SHA256SUMS.minisig"
minisign -V -p "$LAB/TEST-minisign2.pub" -m "$LAB/dist-test-signed/SHA256SUMS" -x "$LAB/dist-test-signed/SHA256SUMS.minisig2"
for f in "$LAB"/dist-test-signed/*.tar.gz.sha256; do
  minisign -V -p "$LAB/TEST-minisign.pub" -m "$f" -x "$f.minisig"
  minisign -V -p "$LAB/TEST-minisign2.pub" -m "$f" -x "$f.minisig2"
done
sha256sum -c SHA256SUMS
echo "--- tamper test (must FAIL)"
cp SHA256SUMS "$LAB/SHA256SUMS.tampered"
printf 'x' >>"$LAB/SHA256SUMS.tampered"
for leg in "TEST-minisign.pub SHA256SUMS.minisig" "TEST-minisign2.pub SHA256SUMS.minisig2"; do
  set -- $leg
  if minisign -V -p "$LAB/$1" -m "$LAB/SHA256SUMS.tampered" \
       -x "$LAB/dist-test-signed/$2" 2>/dev/null; then
    echo "TAMPER TEST FAILED: tampered file verified ($2)"; exit 1
  else
    echo "tamper correctly rejected ($2)"
  fi
done
echo "--- install.sh --require-signature2 into lab prefix (TEST pubkeys)"
mkdir -p "$LAB/tmp"
cd "$LAB/dist-test-signed"
TMPDIR="$LAB/tmp" timeout 300 nice -n 10 bash install.sh \
  --tarball tunnello-0.1.0-labtest-*.tar.gz --checksum SHA256SUMS \
  --minisign-pubkey "$LAB/TEST-minisign.pub" \
  --minisign2-pubkey "$LAB/TEST-minisign2.pub" --require-signature2 \
  --prefix "$LAB/prefix" 2>&1 | tail -n 6
cd "$ROOT"
echo "--- OLD minisign (<=0.12) verifies the Ed25519 leg (lab.9)"
if ! podman image exists localhost/tunnello-minisign-old-lab:latest; then
  printf 'FROM docker.io/library/alpine:3.20\nRUN apk add --no-cache minisign\n' | \
    timeout 300 nice -n 10 podman build -t localhost/tunnello-minisign-old-lab:latest - >/dev/null
fi
cat >"$LAB/bin/minisign-old" <<WRAP
#!/usr/bin/env bash
exec podman run --rm --userns=keep-id -v "$LAB:$LAB:Z" \
  localhost/tunnello-minisign-old-lab:latest minisign "\$@"
WRAP
chmod +x "$LAB/bin/minisign-old"
OLD_VERSION="$("$LAB/bin/minisign-old" -v 2>&1 | head -n 1)"
echo "old minisign: $OLD_VERSION"
OLD_MINOR="$(printf '%s' "$OLD_VERSION" | sed -n 's/^minisign 0\.\([0-9][0-9]*\).*/\1/p')"
if [ -z "$OLD_MINOR" ] || [ "$OLD_MINOR" -gt 12 ]; then
  echo "OLD MINISIGN CHECK FAILED: expected <=0.12, got: $OLD_VERSION"; exit 1
fi
# Ed leg of the dual-signed package, verified by the old tool.
"$LAB/bin/minisign-old" -V -p "$LAB/TEST-minisign.pub" \
  -m "$LAB/dist-test-signed/SHA256SUMS" \
  -x "$LAB/dist-test-signed/SHA256SUMS.minisig"
for f in "$LAB"/dist-test-signed/*.tar.gz.sha256; do
  "$LAB/bin/minisign-old" -V -p "$LAB/TEST-minisign.pub" -m "$f" -x "$f.minisig"
done
echo "old minisign: Ed25519 leg verified"
# Tamper must be rejected by the old tool too.
if "$LAB/bin/minisign-old" -V -p "$LAB/TEST-minisign.pub" \
     -m "$LAB/SHA256SUMS.tampered" \
     -x "$LAB/dist-test-signed/SHA256SUMS.minisig" 2>/dev/null; then
  echo "OLD MINISIGN TAMPER TEST FAILED: tampered file verified"; exit 1
fi
echo "old minisign: tamper correctly rejected"
# The old tool cannot verify the SLH-DSA leg (expected refusal --
# this is why the PQ leg is optional at publish, fail-closed at
# consume only when its pubkey is pinned).
if "$LAB/bin/minisign-old" -V -p "$LAB/TEST-minisign2.pub" \
     -m "$LAB/dist-test-signed/SHA256SUMS" \
     -x "$LAB/dist-test-signed/SHA256SUMS.minisig2" 2>/dev/null; then
  echo "OLD MINISIGN SLH-DSA TEST FAILED: old tool verified PQ leg"; exit 1
fi
echo "old minisign: SLH-DSA leg correctly not verifiable by old tool"
# Current installer + only Ed pubkey + old minisign on PATH must
# REFUSE the dual-signed package (unverifiable .minisig2 present),
# creating no prefix.
mkdir -p "$LAB/bin-old" "$LAB/tmp-old"
ln -sf "$LAB/bin/minisign-old" "$LAB/bin-old/minisign"
cd "$LAB/dist-test-signed"
if TMPDIR="$LAB/tmp-old" PATH="$LAB/bin-old:$PATH" timeout 300 nice -n 10 \
     bash install.sh --tarball tunnello-0.1.0-labtest-*.tar.gz \
     --checksum SHA256SUMS --minisign-pubkey "$LAB/TEST-minisign.pub" \
     --require-signature --prefix "$LAB/prefix-old-dual" >/dev/null 2>&1; then
  echo "OLD-TOOL DUAL INSTALL TEST FAILED: installer ignored .minisig2"; exit 1
fi
[ ! -e "$LAB/prefix-old-dual" ] || { echo "refusal created a prefix"; exit 1; }
echo "current installer + old minisign + Ed-only pin: dual package refused, no prefix"
# Pre-lab.8 shape: same package without .minisig2 files installs
# through the old tool with the Ed pubkey pinned.
mkdir -p "$LAB/dist-old-shape"
cp "$LAB"/dist-test-signed/* "$LAB/dist-old-shape/"
rm -f "$LAB"/dist-old-shape/*.minisig2
cd "$LAB/dist-old-shape"
TMPDIR="$LAB/tmp-old" PATH="$LAB/bin-old:$PATH" timeout 300 nice -n 10 \
  bash install.sh --tarball tunnello-0.1.0-labtest-*.tar.gz \
  --checksum SHA256SUMS --minisign-pubkey "$LAB/TEST-minisign.pub" \
  --require-signature --prefix "$LAB/prefix-old" 2>&1 | tail -n 4
echo "old minisign: Ed-only install of dual-signed payload OK"
cd "$ROOT"
echo "--- destroy TEST secret keys"
shred -u "$LAB/TEST-minisign.key" "$LAB/TEST-minisign2.key" 2>/dev/null \
  || rm -f "$LAB/TEST-minisign.key" "$LAB/TEST-minisign2.key"
ls "$LAB"
echo "MINISIGN-LAB PASS (dual-sign + old-minisign Ed leg; TEST keys shredded; official signed=0 unchanged)"
