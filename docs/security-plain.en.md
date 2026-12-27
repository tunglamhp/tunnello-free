# Security, plainly

[Tiếng Việt](security-plain.md) · [Getting started](getting-started.en.md) ·
[FAQ](faq.en.md)

This page says what Tunnello **cannot** protect before saying what
it can. Lab/preview build, not officially released; evidence for
every claim is in [claim-register.md](claim-register.md).

## The broker can see your traffic

The broker **terminates TLS**: the encrypted connection from the
browser/client ends at the broker, and traffic passes through the
broker in **plaintext** before entering the tunnel to your machine.
Tunnello does **not** claim end-to-end encryption and does **not**
claim "no logs".

The practical consequences, without dodging:

- Whoever controls the broker — you, if self-hosting; the provider,
  if a hosted version ever exists — can technically read HTTP/TCP
  content through the tunnel, unless your application encrypts again
  at a higher layer.
- The broker running on your VPS means plaintext sits on that VPS
  provider's infrastructure (physical host, snapshots, and legal
  requests served on the provider are all outside Tunnello's
  control).
- The broker holds **operational metadata**: sessions, slugs, byte
  counts, and a redacted audit log with a default 90-day retention.
  Metadata shows who connected when and how much — sensitive even
  without reading content.

If content must truly stay private, let the local application
authenticate and encrypt itself (for example HTTPS/SSH inside a TCP
tunnel) and treat the broker as a relay untrusted for content.

## What is done to reduce risk (internally verified)

- **256-bit tokens; the broker stores only SHA-256 hashes.** Leaking
  the token store does not leak raw tokens. Revocation closes live
  sessions immediately; tokens expire, carry http/tcp scope, and
  bandwidth/quota limits are enforced at the broker.
- **Tokens never travel on the command line** (argv is visible in
  `ps`/shell history): environment variable, mode-600 file, or stdin
  only.
- **Fixed client target.** The client only connects to the local
  target in its own config; even a compromised broker cannot make it
  dial arbitrary hosts/ports inside your network. Link-local/metadata
  targets are always refused.
- **High-entropy random slugs (~80 bit)**, reserved/impersonation
  names blocked, expired slugs frozen 30 days before reuse.
- **Dashboard**: Argon2id password hashing, server-side sessions,
  CSRF protection on every write, server-enforced 4-role RBAC, new
  tokens shown once, plain HTTP on loopback only.
- **Privilege-separated ACME**: a separate ACME process holds the DNS
  token; the broker never sees it, and the DNS token belongs only in
  a delegated challenge zone. Verified against mocks + Pebble lab
  only so far — no real certificate issued.
- **Installation**: mandatory SHA-256 verification before extraction,
  tarball structure checks, upgrades that never overwrite
  config/data, one-command rollback.

## What does not exist yet — do not assume it does

- **Packages are unsigned** (`signed=0 signed2=0`): a checksum proves the file
  was not altered after `SHA256SUMS` was created, not who published
  it. The offline signing key does not exist yet.
- **No real ACME certificate issued**; SNI TLS for custom domains
  (lab.12) uses operator-supplied files only, unknown/missing/
  unverified SNI aborts the handshake with no fallback certificate,
  and issuance/renewal is not automatic; the dashboard has no real
  TLS (loopback + SSH forward only).
- **SSO untested against a real IdP** (standards-correct mock only),
  maps to owner only; TOTP MFA is owner-only with no recovery codes.
- **HA unproven across two real machines**/WSS over the Internet;
  losing the shared store loses the control plane; the bandwidth
  bucket is per-process.
- **Trademark and legal/accounting reviews not done**; no hosted
  plan for sale, no money charged. Do not use for important
  production traffic.

## Your part as operator

1. The local service **must have its own strong login** — anyone who
   knows the slug can reach its login page; a hard-to-guess slug is
   not an authentication layer.
2. Keep token files mode 600; never paste tokens into chat/repos/
   tickets; revoke immediately on suspected leak (it closes live
   sessions).
3. Patch the VPS, keep certificates valid, run doctor regularly,
   back up the token store (hashes only), config, the ACME state
   (`acme-account.json` + `generations/` cert/key — it does not hold
   the DNS token), the separate DNS token file
   `/etc/tunnello-acme/dns-token` (0600) and the portal MFA key file
   (`--portal-mfa-key-file`, mode 600 — losing it locks MFA-enabled
   customers out). A backup still holds sensitive metadata (slugs,
   accounts, audit) plus those secrets: encrypt backups, keep them
   offline, mode 600 — see [install.md](install.md) (Vietnamese).
4. Expose only the service you need; `--allow-private-target` is a
   decision to open a LAN service to the Internet — weigh it like
   opening a router port.

## Reporting security issues

There is no bug bounty or official security address yet (lab build).
If you find a flaw, report it privately to whoever operates your
installation first, with doctor output (which contains no token);
do not publish real tokens/slugs in a public report.
