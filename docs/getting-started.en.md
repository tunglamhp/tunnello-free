# Getting started with Tunnello in 5 minutes (lab build)

[Tiếng Việt](getting-started.md) · [FAQ](faq.en.md) ·
[Security, plainly](security-plain.en.md)

> **Read this first, 30 seconds:** Tunnello is currently a
> **lab/preview build, `v0.1.0-lab.30` — not officially released, and
> packages are unsigned (`signed=0 signed2=0`)**. ACME certificates have only
> been issued through a local Pebble lab (not publicly trusted); no
> real certificate has been issued and WSS over the real Internet has
> not been verified. Install it only in your own lab; do not put
> important production traffic through it. Every number in this guide
> is tied to evidence in [claim-register.md](claim-register.md).
>
> "5 minutes" is a **design target for the loopback try-out in
> section 1**, not yet measured with real users — if it takes you
> longer, that is a documentation bug; tell us where you got stuck.
> The real VPS path (section 2) takes longer: DNS, certificates and
> service configuration are on you.

## What Tunnello is, in one sentence

You install a **broker** on your own VPS; a small **client** on your
home/office machine dials out to the broker over WSS on port 443, and
the service running on that machine (a local web app, SSH, …) gets a
stable address like `<slug>.<your-domain>`. No inbound router ports,
no static IP on the client side. The broker terminates TLS, so this
is **not end-to-end encryption** — read
[security-plain.en.md](security-plain.en.md) before believing anyone
who says otherwise.

## 1. Try it on one machine (loopback, no VPS needed)

You need Linux + Rust ≥ 1.89 (building from source). Get the MIT core
source from the public `tunglamhp/tunnello-free` repository, then:

```bash
bash scripts/playbook.sh
```

The script brings up echo + broker + client on loopback, runs checks
(doctor), sends real HTTP and TCP through the tunnel, prints
`PASS`/`FAIL` per step and keeps evidence in a temp directory. This
is plain `ws://` on loopback to verify the wiring — it does **not**
prove the production WSS/TLS path (see [playbook.md](playbook.md)).

## 2. Install the lab build on your VPS

Have ready: a Linux VPS you control, a domain with a wildcard record
`*.<domain>` pointing at the VPS, and a TLS certificate pair for that
domain (real ACME does not run yet — for now you issue the
certificate with an external tool and point the broker at it; see
[install.md](install.md) and [acme.md](acme.md)).

Download the installer + checksums from the lab release and **verify
the checksum before running anything** — no blind `curl | bash`:

```bash
# From https://github.com/tunglamhp/tunnello-free/releases/tag/v0.1.0-lab.30 (once published; the link does not exist before that)
curl -fsSLO https://github.com/tunglamhp/tunnello-free/releases/download/v0.1.0-lab.30/install.sh
curl -fsSLO https://github.com/tunglamhp/tunnello-free/releases/download/v0.1.0-lab.30/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing   # install.sh must be OK
bash install.sh --version 0.1.0-lab.30 --repo tunglamhp/tunnello-free
```

The installer verifies the tarball's SHA-256 **before extracting**; a
bad checksum is refused and nothing is written. A checksum only
proves the file was not corrupted or altered after `SHA256SUMS` was
created — packages are **unsigned**, so the publisher is not yet
proven. After installing, edit `/etc/tunnello/broker.env` (real
domain, certificate paths) before enabling the service, per
[install.md](install.md); the sample config uses `example.invalid`
and deliberately serves no real domain.

## 3. Connect in two steps

**Step 1 — create a token on the broker** (the raw token is printed
once; the broker stores only its hash. Put it in a mode-600 file on
the client machine — never paste it into chat, a repo, or a command
line):

```bash
tunnello-broker token create --store /var/lib/tunnello/tokens.json \
  --scope http,tcp --ttl 30d
```

**Step 2 — run the client on the machine with the local service**
(the target is fixed in your own command; the broker cannot make the
client dial anywhere else):

```bash
tunnello-client --server wss://<your-domain> \
  --http-target 127.0.0.1:8080 \
  --token-file ~/.config/tunnello/client.token
```

Add `--tcp-target 127.0.0.1:22` to expose one more TCP service. When
the client logs that it is connected, with its slug, open
`https://<slug>.<your-domain>` (HTTPS only once a certificate is
configured). Your local service **must have its own login** — the
tunnel does not replace application authentication.

## 4. Doctor: health checks

Run any time after installing; read-only, changes nothing:

```bash
bash install.sh --doctor --prefix /opt/tunnello
bash scripts/doctor.sh --data-dir /var/lib/tunnello \
  --cert /var/lib/tunnello-certs/fullchain.pem
```

Reading the result: `PASS` is good, `WARN` is something you still
need to do (for example the config still says `example.invalid`, or
no certificate yet — not an install failure), `FAIL` must be fixed
before you trust the system. Doctor prints no slug/token/hostname,
so its output is safe to paste into a support thread. Details:
[observability.md](observability.md). Specific errors:
[faq.en.md](faq.en.md).

## 5. Uninstall / roll back

```bash
bash uninstall.sh --rollback   # back to the previous version, deletes nothing
sudo bash uninstall.sh         # remove binaries/units, KEEP config + data
```

Upgrade/rollback/purge details: [install.md](install.md) (Vietnamese).

## 6. Back up / restore

Back up the SQLite store, the `/etc/tunnello/*.env` config, the ACME
state (`/var/lib/tunnello-acme/`: `acme-account.json` +
`generations/` cert/key — it does not hold the DNS token), the
separate DNS token file `/etc/tunnello-acme/dns-token` (0600), the
portal MFA key file (`--portal-mfa-key-file`, mode 600 — losing it
locks MFA-enabled customers out), any custom-domain certificate/key
files if HTTPS SNI is enabled, and each client token file; encrypt
the backup and keep it offline. Restore with `store restore`, then
run doctor. Order and RPO/`--force`/schema warnings:
[install.md](install.md); two-machine snapshot/promote:
[ha.md](ha.md) (both Vietnamese).

## Not done yet (do not expect these)

Not yet available: real ACME certificates, signed packages, a
dashboard with real TLS,
opening the self-service portal to real customers (a staging portal,
off by default, exists), automatic certificate issuance/renewal
for custom domains (SNI TLS from operator-supplied files exists
since lab.12; since lab.13 replaced files hot-reload without a
restart and expiry warns at 45/14/3 days, but the broker does not
issue/renew certificates itself), HA across
two real machines, SSO against a real IdP. The trademark is still
BLOCKED (same-name prior art, no lawyer clearance yet), so there is
no hosted sale (hosted sale NO-GO) and no money is charged. The full
list with evidence: [claim-register.md](claim-register.md).
