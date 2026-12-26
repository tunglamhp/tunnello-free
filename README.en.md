<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/tunnello-lockup-dark.svg">
    <img src="assets/logo/tunnello-lockup-light.svg" alt="Tunnello" width="320">
  </picture>
</p>

# Tunnello

[Tiếng Việt](README.md) · [English](README.en.md)

**Expose a service running on your own machine to the Internet through an encrypted tunnel, on a server you control.**

Tunnello is a self-hosted tunnel broker: install the broker on your VPS, the client on your home/office machine dials out over a single encrypted WebSocket connection (WSS, port 443), and your local service gets a stable hostname (HTTPS once a certificate is configured; ACME is mock- plus local-Pebble-lab-verified only so far, no real certificate yet). No inbound router ports, no static IP on the client side.

> **Status: lab/preview, not an official release.** The current build (Wave 6 two-broker HA + RBAC + SSO/MFA, lab release round 2026-12-26) passes internal verification (379 automated workspace tests passed three consecutive full runs, an independent 85-check staging pentest at Wave 6 plus a quick parser/auth pentest in the lab round, packaging 13/13, SBOM shipped with the lab build, OSV scan of 177 external packages with 0 advisories at packaging time) but the package is **unsigned** (`signed=0`), has not run production ACME (wildcard issuance proven only against a local Pebble lab, not publicly trusted), and has not been verified over the real Internet. Custom domains are HTTP plus mock/lab ACME only so far; QUIC was benchmarked as a prototype and the verdict is **NO-GO for integration**, with WSS remaining the only transport. Do not rely on it for important production traffic until a release is announced. Every claim on this page is tied to evidence in [docs/claim-register.md](docs/claim-register.md).

## What works today (internally verified)

- **HTTP and raw TCP** tunnels over one WSS connection on port 443, multiplexed streams with credit flow-control and hard caps.
- Stable hostnames from high-entropy random slugs (~80 bit); reserved names blocked; expired slugs frozen for 30 days before reuse (best-effort persistence, no fsync yet).
- **Per-token quotas** ([docs/token-quota.md](docs/token-quota.md)): a versioned SQLite store with migration backup and rollback on migration failure, storing only SHA-256 token hashes; one bandwidth bucket shared across all sessions of a token, session/stream counting, monthly (UTC) byte metering that fails closed, per-kind scopes, token-guessing defences, and a redacted audit log with a 90-day default retention. Revoking a token closes its live sessions immediately.
- **Embedded admin dashboard** ([docs/dashboard.md](docs/dashboard.md)): seven server-rendered screens (Overview, Tunnels, Tokens, Domains, Quota, Anti-abuse, Logs/Doctor) with no JavaScript required; Argon2id password hashing, server-side sessions, CSRF protection on every write, and new tokens shown only once. Plain HTTP listens on loopback only; real dashboard TLS is not done yet (see Not done yet).
- **Four-role RBAC** ([docs/rbac.md](docs/rbac.md)): viewer/operator/admin/owner enforced server-side on every route, operators can only modify tokens they created (IDOR guard), audit rows carry actor + role, store schema v5 with migration backup/rollback. Role change, disable or password reset — via dashboard or CLI — revokes that user's sessions on the next request.
- **OIDC SSO + TOTP MFA for the owner** ([docs/sso.md](docs/sso.md)): authorization-code + PKCE, one IdP, mandatory `sub` allowlist, RS256/ES256 only; TOTP replay protection persists across restarts, secret encrypted at rest. **Real limits:** SSO maps to the owner only, MFA covers the owner only, and no real IdP has been tried yet (evidence is a real-signing HTTPS mock IdP in tests/pentest).
- **Two-broker HA** ([docs/ha.md](docs/ha.md)): two brokers share one SQLite store, slug leases with fencing prevent split-brain, monthly quota and per-token session caps stay exact across brokers, and the client fails over to a fallback endpoint when the primary dies (loopback: ~2.6–3.8 s failover with fast test timing, ~9–10 s with default timing). **Real limits:** this is not consensus — losing the shared store loses the control plane; two real machines, WSS over the Internet and real shared storage are unproven.
- **Hosted anti-abuse** ([docs/abuse.md](docs/abuse.md)): hosted accounts grouping many tokens under aggregate monthly/session caps (minting more tokens does not multiply the allowance), rate limits per IP/token/account/visitor with hard memory caps, impersonation-slug blocking including hyphenated and leetspeak variants, abuse reports with takedown that closes the affected live sessions, and identity-free anomaly counters. Tokens are still operator-issued; there is no self-service signup or public report intake yet.
- **Customer custom domains** ([docs/custom-domain.md](docs/custom-domain.md)): the operator registers a domain for an HTTP-scoped token, the customer proves ownership with a DNS TXT/CNAME record, and only a verified domain routes HTTP to the owning token's tunnel; revoking closes routing, and a revoked domain is frozen for 30 days against other tokens. **Real limits:** plain HTTP only, ACME is a **mock** — no real certificate, no per-domain SNI TLS, the resolver has no DNSSEC/DoH yet, no automatic periodic re-verification, and no customer self-service portal. Not production-ready for real customers yet.
- **QUIC: measured, NO-GO for integration** ([docs/quic-benchmark.md](docs/quic-benchmark.md)): a QUIC/UDP prototype outside the workspace was measured against pre-registered criteria; it missed the head-of-line, relative-throughput, and simulated-RTT handshake thresholds, so it is **not integrated** and WSS/TCP 443 remains the only transport (and stays mandatory even if QUIC is reopened later). No Internet-speed claim is made from these loopback/simulated numbers.
- **Observability** ([docs/observability.md](docs/observability.md)): metrics/health/readiness on the admin port with fixed labels that never contain slugs, tokens, IPs, or hostnames; redacted JSON logs; a `doctor` check for certificates, quota, store, clock, and disk (doctor self-test passes 12/12).
- The client only connects to the fixed local target in its own config — the broker cannot make it dial arbitrary hosts/ports.
- ACME DNS-01 module for wildcard certificates, privilege-separated from the broker: the broker never sees the DNS token. **Verified against mocks and a local Pebble lab only** (`scripts/pebble-lab.sh`); no real certificate issued yet ([docs/acme.md](docs/acme.md)).
- One-command install (verified in a staging sandbox, not yet on a real VPS/Internet) with mandatory SHA-256 checksum verification before extraction; a bad checksum is refused. Includes a post-install `doctor` and one-command uninstall/rollback; packaging checks pass 13/13 ([docs/install.md](docs/install.md)).

## Measured numbers (with conditions)

Loopback on one machine, plain WebSocket without TLS, Wave 6 gate
run at load1 ~2.9–4.7 — **not Internet numbers**:

- Added p95 latency through the tunnel: 0.143 ms median.
- Throughput: 3,024.7 Mbit/s (1 stream), 4,091.2 Mbit/s (100 streams).
- 1,000 streams opened/closed in batches: no file-descriptor leak.
- Reconnect after broker restart: 0.58 s median from restart to connected.
- Stripped binaries (lab round): broker 4,374,744 B (6 MiB budget), client 1,959,872 B (3 MiB budget), acme 2,863,048 B.
- Building from source needs Rust ≥ 1.89 (dependency-set MSRV, rusqlite 0.41).

## Security, plainly

- The broker terminates TLS: traffic is plaintext at the broker, and since the broker runs on your VPS, that plaintext sits on your VPS provider's infrastructure. Tunnello does not claim end-to-end encryption or "no logs" — the broker holds operational metadata (sessions, byte counts).
- Tokens never travel via command-line arguments; use environment, a 0600 file, or stdin.
- Install packages are **not signed yet** (`signed=0`, offline signing key pending); checksums protect package integrity, they do not replace a signature.

## Not done yet (open gates)

- Not released; no billing or customer self-service portal (hosted accounts are operator-managed).
- Real ACME has not run (mock + Pebble lab only); the DNS token must live in a delegated challenge zone.
- Package signing is not in place; website/CMS copy is not updated to match this build.
- Trademark clearance before commercial use is pending; legal/accounting review is pending.
- The dashboard has no real TLS yet; the UI has not been accepted on real devices or by eye.
- HA is unproven on two real machines, WSS over the Internet, real shared storage and store partitions; the bandwidth bucket is still per-process (two brokers serving different slugs of one token can reach 2x the bandwidth cap).
- SSO is untested against a real IdP; SSO maps to the owner only and MFA covers the owner only (group-to-role mapping and per-user MFA do not exist yet).
- Custom domains have no real per-domain certificate/SNI TLS, DNSSEC resolver, automatic re-verification, or self-service portal yet; QUIC is not integrated (Wave 4 NO-GO, WSS kept).

## Logo

Logo files live in [`assets/logo/`](assets/logo/): dark variant for dark backgrounds, light variant for light backgrounds, two mono variants, and an SVG favicon. Only the SVG files are on GitHub; the PNG/ICO favicons are kept locally, awaiting the packaged release. At 16px, use only the dark variant/favicon. Lockup text uses a system font and is not outlined — keep each variant on its intended background in public use.

## License

MIT core ([LICENSE](LICENSE)). Commercial features, if any, live outside the MIT core.
