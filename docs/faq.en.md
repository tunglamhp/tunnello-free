# FAQ — common problems

[Tiếng Việt](faq.md) · [Getting started](getting-started.en.md) ·
[Security, plainly](security-plain.en.md)

This is a lab/preview build, not officially released — see the real
status in [getting-started.en.md](getting-started.en.md) and
[claim-register.md](claim-register.md). Before asking for support,
run doctor (section 4 of getting started) and paste its output:
doctor contains no slug/token/hostname. **Never paste a raw token**
into a thread, chat or repo.

## Installation

**Checksum mismatch/missing, installer refuses.** By design: the
checksum is verified before extraction, and a mismatch writes
nothing. Re-download the tarball + `SHA256SUMS` from the same
release and check `sha256sum -c` first. Do not look for a bypass —
if a download does not match the published checksum, treat it as
corrupted or tampered.

**`--require-signature` refuses to install.** That is the current
truth: packages are unsigned (`signed=0 signed2=0`) and the offline signing
key does not exist yet. The flag exists so you see that gap clearly;
it is not a bug. Install the lab build only in your own lab.

**Doctor warns `example.invalid` / no certificate.** Not an install
failure: the sample config deliberately serves no real domain. Edit
`/etc/tunnello/broker.env` (domain, certificate paths) per
[install.md](install.md), then run doctor again.

**Doctor fails on config/store file permissions.** Config and the
token store must be mode 600. The installer re-tightens them on
upgrade; if you edited by hand, `chmod 600` again and check no raw
token sits in a config file (tokens live only in a separate mode-600
token file, an environment variable, or stdin).

## Client connections

**401 when the client connects.** The token is wrong, expired,
revoked, or lacks scope for that tunnel kind (http/tcp). Create a new
token on the broker and update the client's token file (mode 600).
Tokens never travel on the command line — the client refuses
`--token` in argv because `ps` and shell history can see it.

**`slug_unavailable`.** A live session already holds that slug
(usually an old client that has not died, or the standby broker in
HA while the primary is alive — split-brain fencing refuses on
purpose). Stop the old client, let the session expire, then
reconnect. Do not run two clients with the same token pointing at
different places.

**Client connects but the page is 404.** The slug has no live
session (client dropped), the subdomain is wrong, or a custom domain
has not verified ownership. Check the client still logs connected
and the address is exactly `<slug>.<domain>`; for custom domains see
[custom-domain.md](custom-domain.md) (HTTPS by SNI needs the
operator to configure `--https-*` plus per-domain certificate
files; issuance is not automatic yet).

**429 / rate limited.** A per-IP/token/account rate limit or a
monthly/session quota is exhausted — the broker answers a uniform
429 and deliberately does not say which limit, to resist probing.
Wait for the window to pass, check quota in the dashboard, or have
the operator raise the token's limits. See
[token-quota.md](token-quota.md), [abuse.md](abuse.md).

**Page opens but the local service does not answer.** The tunnel is
alive; the local target is down or on the wrong port. Check the
service listens on the exact `127.0.0.1:<port>` in
`--http-target`/`--tcp-target`, and `curl` the local target directly
on the client machine first.

**Client refuses a non-loopback target.** Targets must be loopback
by default; a LAN target needs the explicit `--allow-private-target`
and your understanding that you are exposing that service to the
Internet through the broker. Link-local/metadata addresses are
always refused; no flag opens them.

**TLS certificate error connecting to `wss://`.** The broker
certificate is unconfigured, expired, or does not match the domain.
Real ACME does not run yet (Pebble lab only; its certificates are
not publicly trusted) — issue a certificate with an external tool.
`--insecure-dev` is for a loopback broker during development only,
never on the Internet.

**Client drops and reconnects — is the slug lost?** The client
reconnects automatically and keeps its slug while the token is
valid; measured loopback reconnect after a broker restart is a
0.58 s median (loopback numbers, not Internet — see the claim
register). If the broker dies for good, the slug returns only when
the broker (or its HA standby) does.

## Dashboard and operations

**Cannot open the dashboard from another machine.** Current design:
the plain-HTTP dashboard listens on loopback only, and real dashboard
TLS is not done yet. Reach it through an SSH port-forward to the
VPS loopback; do not expose the dashboard to the Internet.

**403 in the dashboard.** Your role lacks permission for that action
(RBAC is enforced server-side; operators only edit tokens they
created). The 403 is uniform whether the token is someone else's or
does not exist — deliberately, to leak nothing. Ask an admin/owner
for a role change if needed: [rbac.md](rbac.md).

**After a role change/account lock, does the old session still
work?** No: role changes, locks and password resets (via dashboard
or CLI) revoke sessions on the next request. Sign in again with the
new rights.

**SSO/MFA will not let me in.** SSO is verified only against a
standards-correct mock IdP, not a real IdP; it maps to owner only,
TOTP MFA is owner-only, and there are no recovery codes. Losing the
TOTP device means server-side owner intervention — read
[sso.md](sso.md) before enabling it.

**Does certificate renewal interrupt tunnels?** Since lab.13 the
broker hot-reloads certificates when the files change (30-second
poll by default, at most two poll cycles, a bad candidate keeps
the old certificate serving, live connections are not cut), so
renewal needs no restart; still verify the HTTPS handshake
presents the new certificate. Expiry warnings at 45/14/3 days go
through doctor/metrics/health/dashboard/log for every TLS
listener; `tunnello-acme` also warns under 45 days on stderr/log
for the wildcard certificate (no email/webhook yet). Full
procedure: [install.md](install.md) (Vietnamese).

## Straight questions

**How fast is it over the Internet?** Not measured. Every published
throughput/latency number is same-machine loopback, plain WebSocket
without TLS, with conditions stated in the claim register. Quoting
those numbers as Internet speed is quoting them wrong.

**Is it free / unlimited bandwidth?** We claim neither. The MIT core
is self-hosted on your VPS; bandwidth is your VPS's, within the
token limits the operator sets. There is no hosted plan for sale and
no money is being charged.

**Can my data be seen?** The broker terminates TLS: traffic is
plaintext at the broker, on the VPS provider's infrastructure. Read
[security-plain.en.md](security-plain.en.md) — that part does not
dodge.

**Can I buy a hosted plan yet?** No: the trademark is still BLOCKED
(same-name Tunnello/Tunnelo prior art, no lawyer clearance yet), so
hosted sale is NO-GO and no money is charged. For now, self-host the
MIT core on your own VPS.

**How do I restore from a backup?** Stop the broker, `store restore`
the SQLite store, put config/ACME state/dns-token file/portal MFA
key back with the right modes,
start, run doctor. RPO equals the backup's age; details in
[install.md](install.md) (Vietnamese).
