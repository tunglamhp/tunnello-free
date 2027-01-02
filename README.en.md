<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/tunnello-lockup-dark.svg">
    <img src="assets/logo/tunnello-lockup-light.svg" alt="Tunnello" width="320">
  </picture>
</p>

# Tunnello

[Tiếng Việt](README.md) · [English](README.en.md) ·
[5-minute start](docs/getting-started.en.md) · [FAQ](docs/faq.en.md) ·
[Security, plainly](docs/security-plain.en.md)

**Expose a service running on your own machine to the Internet
through an encrypted tunnel, on a server you control.** A
self-hosted broker on your VPS; the client on your home/office
machine dials out over WSS on port 443; your local service gets a
stable hostname, `<slug>.<your-domain>` (HTTPS once a certificate
is configured). No inbound router ports, no static IP client-side.

> **Status: lab/preview `v0.1.0-lab.38`, not an official
> release; lane F `74785e5` + lane D `178b3c1` + lane C
> `8922d81` merged onto main `73a1d0e`, CI 4/4 incl. ARM64
> qemu, unsigned prerelease `v0.1.0-lab.38` with 7 assets.**
> Internal verification: 701 workspace tests (696 in lab.37
> + 5 lane F/D residual tests; lab.38 round on a real host), since lab.31 the
> production 10-second domain-task deadline is measured over
> real HTTP (503 + Retry-After 5, `/healthz` 200 while the
> resolver hangs, timeout counter increments by 1, recovery
> after release), an ACME-complete mock retry after an
> expired issued_mock gets a named error telling it to begin
> again (no silent re-issue; since lab.32 a corrupt
> `cert_not_after = NULL` row also gets a named
> missing-validity error telling it to begin again, still
> fail-closed, other tokens see no validity state; since
> lab.33 the concurrent-completion race where the winner
> leaves a NULL row (`changed == 0`) has its own deterministic
> dynamic test, proven by a mutation removing that branch's
> check going red with the branch's generic error; since
> lab.34 the expired variant on the same `changed == 0`
> branch also has its own deterministic dynamic test, proven
> by a mutation removing that branch's expired check going
> red with the branch's generic error, no production code
> change; since lab.35 the revoked variant on the same
> branch also gets a named error telling it to re-register
> and verify again before a new begin, on both error
> branches, while other tokens still get the generic error
> with no revoked state leaked, proven by its own
> deterministic dynamic test whose mutation removing that
> branch's check goes red with the branch's generic error;
> since lab.36 the owner's own failed variant on the same
> branch also gets a named validation-failed error telling
> it to begin anew, on both error branches, while other
> tokens still get the generic error with no failed/revoked
> state of another token's row leaked, proven by two
> deterministic dynamic tests whose mutations removing that
> branch's failed check and removing the token scope both go
> red; since lab.37 other tokens facing another token's
> issued/expired/NULL/failed row on the same branch also
> have their own deterministic dynamic test per state, still
> the branch's generic error with no state of another
> token's row leaked, proven by a mutation removing the
> token scope going red 0/5, no production code change in
> lane D; since lab.38 a row changing hands twice and
> another token's `challenge_pending` row at the loser
> UPDATE also have their own deterministic dynamic tests
> still returning the generic error with no state leaked,
> and a loser parked past challenge expiry or holding a
> stale proof after re-begin no longer stamps issued (the
> final UPDATE only stamps the checked, still-unexpired
> challenge, the owner gets a named expiry error telling it
> to begin again, other tokens still get the generic error;
> measured red 2/4 on the baseline, token-scope/acme_token
> mutations go red, mock), a
> refusal-audit entry mid-write at shutdown is accounted
> exactly at quiescence and since lab.32 also exactly at
> shutdown return (the pending row counts as provisional
> dropped, a late landing transfers exactly once to
> written/coalesce, a late failure stays dropped without
> double counting; the pending row can still land after
> return or be lost on immediate exit, but is now accounted)
> and slug claims close at the sweep so an
> admission queued behind a hung store never lands a
> claim/lease after the sweep; since lab.34 an admission that
> claimed before the sweep but stalls in the post-claim
> frozen-check also never lands its lease after the sweep
> (claim-still-live check before the lease, and if the sweep
> runs between the check and the landing the admission rolls
> its own lease back immediately; measured red on the
> baseline with 1 lease landing after shutdown return, 0
> after the fix; exiting the process at the exact landing
> instant stays bounded by TTL/heartbeat-stale; since
> lab.35 a cleanup cut while queued behind the admission
> gate is no longer lost for good when the store recovers
> inside the 500 ms shutdown rescue window -- the rescue
> phase lands the lease release, quota flush and
> `session_close` exactly once through an exactly-once
> claim, measured red on the baseline at shutdown return
> with leases=1, events=[session_open], quota_active=1 and
> 0/[session_open, session_close]/0 after the fix, with a
> mutation removing the rescue going red again at the
> baseline numbers; since lab.36 a cleanup cut before
> passing the `session_open` ordering wait is also rescued
> by waiting for the open to settle and then claiming the
> landing exactly once inside the same 500 ms deadline,
> measured red on the baseline with
> leases=1/events=[session_open]/quota_active=1 at shutdown
> return and quiescence and
> 0/[session_open, session_close]/0 after the fix, with a
> mutation skipping unsettled cleanups going red again at
> the baseline numbers; since lab.37 a cleanup that never
> started (session still in the map at the sweep) is also
> claimed exactly once by the sweep and registered for the
> rescue landing the lease release, quota flush and
> `session_close` exactly once inside the same 500 ms
> deadline, measured red on the baseline with
> leases=1/events=[session_open]/quota_active=1 at shutdown
> return and quiescence and
> 0/[session_open, session_close]/0 after the fix, with a
> mutation removing the sweep registration going red again
> at the baseline numbers; since lab.38 a claimed cleanup
> registers for rescue atomically with the claim so rescue
> cannot pass a claimed-but-unregistered cleanup, measured
> red on the baseline with
> leases=1/events=[session_open]/quota_active=1 at shutdown
> return and quiescence and 0/quota_active=0 at return with
> events=[session_open, session_close] at quiescence after
> the fix, with a mutation moving registration back after
> closing streams going red again at the baseline numbers;
> a rescue past 500 ms while the store still hangs, or
> immediate process exit can still lose it), the checker
> existence
> claim must cite the true self-test denominator 554/554
> (a fabricated 1/1, the digit-boundary form 554/5540 and
> anti-slip/residual/F/D absolutising synonyms and
> qualifiers outside the lab.36 list are blocked), since
> lab.29 domain
> verify/ACME-complete runs behind a gate of 4
> concurrent tasks with a 10-second await deadline (excess or
> timeout gets 503, distinct from the 20/hour/customer guard
> 429), portal/dashboard guard maps have a hard cap of
> 10,000 entries that never evicts a locked/refusing entry
> (evictions and fail-closed refusals are counted; a
> full-locked map treats a new key as locked until a slot
> frees, never silently unrecorded), the mock mail outbox
> is capped at 100 files and 16 MiB with oldest-first
> eviction under a scan-rotate-write lock so concurrent
> writers cannot race past the caps, plus a write gate of
> 4, accounting emitted = retained on disk + dropped +
> rotation, scan failures fail closed and count as dropped,
> spawned public error-writes are capped at 256 (full gate
> closes the connection and counts it; a write past the
> 5-second deadline is cut and counted as a timeout),
> shutdown drain has per-phase deadlines totalling at most
> 5 s (listeners 1 s, connection/relay grace 3 s then
> counted cuts, audit flush 0.5 s, runtime 0.5 s; a second
> SIGINT/SIGTERM forces the current phase cut, counted,
> relay tasks tracked), and quota_refused/auth_lockout/
> note_anomaly refusal audit writes detached through a
> bounded coalesce queue of 1,024 keys (emitted = written +
> coalesced + dropped, permit released before the emit),
> since lab.28 the serve poll reloads
> tokens/domains every 500 ms
> on a blocking thread under a single-flight gate with a
> 10-second deadline (timeout/panic keeps the previous set,
> later ticks skip instead of queueing a second reload until
> the background work truly finishes), HA heartbeat/lease
> renewal and the daily audit prune also run on blocking
> threads (prune deletes in batches of 1,000 rows, releasing
> the connection mutex between batches), and session cleanup
> waits for the `session_open` audit completion signal before
> queueing for the store gate so `session_close` is not
> written before that audit attempt, a WebSocket handshake pool
> `serve --ws-max-handshakes` 1..=4,096 (default 256, 0
> never unlimited; over-pool connections get an immediate
> 503 at accept, one 10-second total deadline covers TLS +
> upgrade + Hello + the blocking-store gate queue
> (`spawn_blocking`, `serve --ws-max-admissions` default 32,
> hard cap 128, 0 never unlimited) + post-Hello admission
> (quota/slug claim/lease/persist) + bind + HelloAck against
> slowloris and a hung store — expiry fails closed with
> `internal`, releases the permit at once and rolls back a
> late claim; since lab.25 session cleanup and the
> session-open audit also run under that gate after the
> handshake/session permits are released, and auth
> reload-on-miss plus quota metrics/doctor use bounded waits
> (try-lock/stale cache + deferred/stale counters + gated
> background refresh) instead of queueing behind a hung
> store; since lab.26 those bounded reads go through a
> read-only WAL snapshot reader, so a just-created token
> authenticates at once and committed quota (including a
> newly exhausted account) shows on scrape even while the
> writer is hung (except when the snapshot cannot be read —
> SQLite BUSY/in-memory store/no reader: one 401 or counted
> stale quota + background refresh, as in lab.25); pool and gate capacity/in_use/rejected/
> admission-timeout/deferred/stale/store-task-failure
> metrics (series cap 390) plus a `handshake_pool` doctor
> check, Fail when saturated, Warn at ≥80% or after any
> rejection/timeout/deferred/stale, stale quota named),
> a certificate-reload
> flake fix (a candidate must stay unchanged for at least
> 2 seconds across polls before it is judged, so a
> mid-rotation cert/key pair between the two renames is no
> longer miscounted), a doctor UDP probe that only
> reaches the fixed target stored in config (one empty
> datagram, fail-closed gate against arbitrary-target
> probing/SSRF/amplification, silence is an inconclusive
> WARN), an admin/portal concurrent-connection ceiling
> `serve --admin-max-connections` 1..=4,096 (default 256, 0
> never unlimited) plus a 10-second total request deadline
> against slowloris, since lab.27 every dashboard/portal
> handler on a blocking thread under a bounded gate (8
> running + 32 queued, 2-second queue / 60-second execution
> deadlines, counted 503 on overload
> `tunnello_admin_gate_rejected_total`; `/healthz`/`/readyz`
> and loopback metrics bypass the handler gate) so a hung
> store or portal flood cannot occupy every async worker
> (except gate saturation: 503), a configurable public relay
> pool `serve --public-max-connections` (default 4,096, hard
> cap 16,384), a per-IP concurrent cap
> `serve --public-max-per-ip` (default 256, hard cap 4,096;
> excess HTTP 429, excess HTTPS/TCP dropped at accept) and
> an idle deadline `serve --public-idle-timeout-secs`
> (default 900 seconds with no bytes either way, no disable
> value; a trickle holds its permit until the deadline
> closes the relay), an operator-configurable
> per-session tunnel ceiling `--max-tunnels-per-session`
> (default 2, hard cap 16, fail-closed; CLI-created tokens work
> immediately via broker reload on auth miss through the
> snapshot reader (except when the snapshot cannot be read:
> one 401, the next retry/poll catches up);
> unknown/duplicate flags across the whole CLI are refused —
> [docs/token-quota.md](docs/token-quota.md)),
> an operator per-session stream ceiling
> `--max-streams-per-session` (default 2,048 = protocol hard
> cap, lowerable only; effective cap is the narrower of broker
> ceiling and token) and a broker-wide session hard cap
> `--max-sessions` 1..=65,536 (default 1,024, 0 never
> unlimited), UDP datagram forwarding over WSS
> to a fixed local target (separate token `udp` scope,
> destination-free registration against SSRF, per-source
> mappings expiring after 30 s idle, default reply budget at
> most 4x inbound bytes + 4,096 bytes against amplification,
> default rate limits 1,000 packets + 4 MiB/source/s and 4,000
> packets + 32 MiB/session/s — since lab.19 both cap groups are
> operator-configurable inside fail-closed hard ceilings
> (`--udp-rate-*`/`--udp-reply-*`, no unlimited value), quota
> charged both ways —
> [docs/udp.en.md](docs/udp.en.md); no real-Internet measurement,
> no claim that UDP is faster than TCP), fail-closed size caps enforced while reading every
> operator file outside the cert slots (token store 16 MiB,
> slug-freeze/slug lists 4 MiB, secrets/keys 64 KiB, CA bundles
> 1 MiB, client config/token 64 KiB, ACME account 256 KiB —
> oversize files refused, errors leak no path/content), a
> per-slot certificate generation gauge
> (`tunnello_cert_slot_generation{slot}`, custom-domain slots
> distinguished by configuration-order index, cardinality
> hard-capped at 259 series, no customer hostname in labels),
> ws/admin SAN checks when the operator configures expected
> names (a candidate whose SAN does not cover them is refused
> fail-closed, old cert keeps serving), a stale-lab checker
> tightened for synonyms (hiện nay/đang dùng/newest/currently),
> diacritic folding, HTML/entity/zero-width camouflage and
> line-wrapped claims (lab.17), fail-closed
> cert/key file size caps (cert chain 256 KiB, key 64 KiB,
> enforced while reading at startup/poll/SIGHUP on every slot),
> an opt-in export-hook reload ack read from the loopback
> generation gauge (timeout/baseline failure exits nonzero, no
> false success), a stale-version checker scanning every
> README/docs file with Markdown markup normalised before
> current-lab claims are judged (lab.16), SIGHUP immediate
> certificate reload with a generation ack, independent
> per-slot hot reload (ws / default HTTPS / each custom domain /
> admin), path-free reload errors, parent-domain wildcard for a
> custom domain still refused fail-closed, loopback bench and an
> exact-size packaged-binary checker (real broker over loopback
> with a test CA; real certificates / production ACME still
> BLOCKED), an
> automated restore drill 14/14 (backup -> delete all state ->
> restore -> broker runs again; revoked tokens stay refused, slug
> freezes survive), a 10-case TLS SNI matrix on the real broker
> over loopback with a test CA, an independent 85-check staging pentest (Wave 6), lab.5 portal/DNSSEC, lab.6 email/MFA, lab.7 passkey and lab.8 dual-sign/passkey-revoke pentests, plus a
> quick parser/auth pentest in the lab round, packaging 14/14. SBOM
> shipped with the lab build: 326 registry packages, 333 entries in
> Cargo.lock, real licences for all 333 entries (no more
> NOASSERTION). OSV scan of 326 registry packages on 2026-12-28
> (`scripts/osv-scan.py`): 1 informational advisory
> RUSTSEC-2026-0543 (chrono 0.4.46 unmaintained, in the lock via
> serde_with's optional dependency with the chrono feature off, so
> not compiled into the broker — see the claim register). The old
> 177-package 0-advisory figure is historical lab.1. But packages
> are **unsigned**
> (`signed=0 signed2=0`), ACME has issued a wildcard only through a local
> Pebble lab (not publicly trusted, no real certificate yet), and
> WSS over the real Internet is unverified. Do not rely on it for
> important production traffic. Every claim is tied to evidence in
> [docs/claim-register.md](docs/claim-register.md).

## What works today (internal/staging verified)

- **HTTP + raw TCP** tunnels over one WSS 443 connection, credit
  flow-control mux with hard caps; ~80-bit random slugs,
  reserved/impersonation names blocked, 30-day freeze after expiry.
- **UDP datagram** tunnels (lab.18, operator caps lab.19) to
  exactly one fixed local
  target the client configures (`--udp-target ip:port`, loopback
  unless `--allow-private-target`, link-local/metadata always
  refused): the broker binds a UDP port only after successful
  registration (`udp` scope, `--udp-bind-ip` loopback by
  default), frames select a mapping ID never a destination,
  datagrams capped at 65,507 bytes, mappings expire 30 s after
  the last inbound packet, each mapping takes one stream slot
  with a 256/session cap, bytes both ways charge the bandwidth
  bucket and monthly meter, and a reply budget bounds
  amplification; rate limits + reply budget are
  operator-configurable inside fail-closed hard ceilings since
  lab.19 (defaults unchanged from lab.18) —
  [docs/udp.en.md](docs/udp.en.md).
- **Tokens + quotas**: SHA-256 hashes only, revocation closes live
  sessions, one bandwidth bucket across sessions, fail-closed UTC
  monthly metering, redacted audit log (90-day default retention) —
  [docs/token-quota.md](docs/token-quota.md).
- **7-screen dashboard**, server-rendered with no JavaScript,
  Argon2id, CSRF on every POST, server-enforced 4-role RBAC, OIDC
  SSO + TOTP MFA for the owner (mock IdP, no real IdP yet) —
  [docs/dashboard.md](docs/dashboard.md), [docs/rbac.md](docs/rbac.md),
  [docs/sso.md](docs/sso.md).
- **Two-broker HA** over a shared SQLite store, lease fencing
  against split-brain, client endpoint failover (loopback: ~2.6–3.8 s
  with fast test timing, ~9–10 s default; two real machines
  unproven) — [docs/ha.md](docs/ha.md).
- **Hosted anti-abuse**, **custom domains** (HTTP routing; since
  lab.12 an HTTPS SNI listener using operator-supplied certificate
  files, fail-closed; lab.13 adds certificate hot reload on every
  TLS listener (30-second poll, at most two cycles, a
  bad/expired/mismatched/wrong-SAN candidate keeps the old
  certificate) + 45/14/3-day expiry warnings; lab.14 adds SIGHUP
  immediate reload with a generation ack, independent per-slot
  reload and path-free reload errors; lab.15 adds the 256/64 KiB
  cert/key size caps plus the opt-in export-hook reload-ack
  verification (loopback only) — ACME for custom
  domains is still mock/lab, with no automatic issuance/renewal
  and no real certificate yet;
  lab.5 adds stub-resolver DNSSEC
  authenticated/insecure/bogus fail-closed plus automatic
  re-verification 24h/72h grace/routing freeze), **observability +
  doctor** — [docs/abuse.md](docs/abuse.md),
  [docs/custom-domain.md](docs/custom-domain.md),
  [docs/observability.md](docs/observability.md).
- **Customer self-service portal, staging** (lab.5–lab.8, off by
  default, `--portal`): customers sign up/sign in and manage only
  their own tokens/quota/domains/abuse reports, strictly separated
  from admin rights, anti-enumeration/IDOR/CSRF; lab.6 adds email
  verification + password reset over **mock mail** (no real SMTP,
  nothing is sent anywhere) and customer TOTP MFA (single-use
  recovery codes, step-up for sensitive actions); lab.7 adds
  passkey/WebAuthn as an alternative second factor when the
  operator locks an RP ID + origin (lab.8: real headless Chrome
  with a CDP virtual authenticator — enrol, login challenge and
  step-up; no real device/platform/synced passkey yet); no payment, real SMTP or
  terms yet — [docs/portal.md](docs/portal.md) (Vietnamese).
- Fixed local client target — the broker cannot make it dial
  arbitrary hosts/ports. Privilege-separated ACME DNS-01; the broker
  never sees the DNS token ([docs/acme.md](docs/acme.md)). QUIC was
  benchmarked as a prototype, including a real-netem re-measurement
  against full WSS+TLS in lab.3 and a closed memory budget (M2) in
  the prototype in lab.4: **still NO-GO for integration**, WSS is
  the only transport ([docs/quic-benchmark.md](docs/quic-benchmark.md)).
- ARM64 musl static cross-build passes and tests run under qemu
  emulation (no real ARM64 hardware yet); lab.4 packages this as
  `scripts/ci-arm64.sh` plus a CI workflow (locally 344/344 qemu
  tests in one clean run; the workflow has run green on GitHub,
  348/348 qemu tests) — [docs/arm64.md](docs/arm64.md).
- **Deterministic checks + SBOM validators (lab.8–lab.27)**:
  package counts in the README are recomputed from `Cargo.lock`,
  forbidden claims (lab.11: the negation must govern the claim
  within its clause, within 100 characters — an unrelated negation
  can no longer launder a claim; including the forbidden
  "unlimited bandwidth" claim), the commercial guard, binary
  size budgets, (lab.15) stale-version references across every
  README/docs file with (lab.16) Markdown markup (** __ ` ~~
  link text) and (lab.17) synonyms (hiện nay/cập nhật nhất/
  đang dùng/newest/currently) with diacritic folding,
  HTML/entity/zero-width/fullwidth normalisation and line-wrap
  joining before current/unsigned claims are judged, (lab.18) a
  UDP-overclaim layer (faster/lossless/no-log/no-quota/
  amplification-proof/any-port claims still forbidden; the ban on
  stating UDP support was removed with real-socket evidence at
  integration), (lab.22) claim-presentation
  normalisation (entity/NFKC/comment/escape/soft-hyphen)
  plus wider forbidden synonyms and stale markers, (lab.26) a
  residual-claim layer catching store residuals (401/stale
  quota/audit order) laundered into absolute claims plus stale
  download markers, (lab.27) dashboard/portal + relay
  idle/per-IP residual layers (the integrator narrowed the
  cap/deadline existence patterns when the mechanisms landed;
  absolute never/always shapes stay forbidden), (lab.29)
  checkpoint-slip guard + (lab.30/31) fabricated self-test
  denominators and their digit-boundary forms blocked,
  (lab.32) anti-slip existence synonyms blocked without the
  true denominator, self-test 503/503, (lab.33 lane C)
  synonyms outside the lab.32 list blocked without the true
  denominator, self-test 515/515, (lab.35 lane C)
  absolutising synonyms/qualifiers outside the lab.34 list
  blocked, bounded true-denominator wording still passing,
  self-test 527/527, (lab.36 lane C)
  absolutising synonyms/qualifiers outside the lab.35 list
  blocked, bounded true-denominator wording still passing,
  self-test 539/539, (lab.38 lane C)
  absolutising synonyms/qualifiers outside the lab.36 list
  blocked, bounded true-denominator wording still passing,
  self-test 554/554, and
  (lab.14, with `--bin-dir`) README sizes matching
  the packaged binaries byte for byte are machine-enforced; CycloneDX/SPDX
  SBOMs carry real licences from crate metadata and pass the
  official CycloneDX/SPDX validators, with spdx-tools' transitive
  dependencies pinned by version and hash —
  [docs/deterministic-checks.md](docs/deterministic-checks.md)
  (Vietnamese).
- **Dual-signed install packages (lab.8, TEST keys)**: mandatory
  Ed25519 `.minisig` leg plus optional SLH-DSA post-quantum
  `.minisig2` leg at publish time, fail-closed at install time
  (downgrade/leg-swap refused); lab.9 verified the Ed25519 leg of a
  dual-signed package with old minisign 0.11 (≤0.12), tamper
  rejected; the lab.38 package itself is still unsigned
  (`signed=0 signed2=0`, no real key yet) —
  [docs/install.md](docs/install.md) (Vietnamese).
- One-command install, mandatory SHA-256 verification before
  extraction, doctor, one-command uninstall/rollback (staging
  sandbox; real VPS/Internet unproven); backup/restore of the
  store, config, ACME state, the dns-token file and the portal MFA
  key (encrypt backups, keep them offline) —
  [docs/install.md](docs/install.md), [docs/ha.md](docs/ha.md)
  (Vietnamese).

## Measured numbers (with conditions — not Internet numbers)

Same-machine loopback, plain WebSocket without TLS, lab.14
bench (broker/client/echo in-process, 3 runs,
load1 5.81->5.66, i7-8700): added p95 latency 0.157 ms median;
throughput 2,942.2 Mbit/s (1 stream), 4,635.5 Mbit/s (100 streams);
1,000 streams in batches, fd delta 0; reconnect after restart
0.11 s median; all QC-08..QC-10 thresholds PASS. SQLite audit prune
of 25,000/50,000 rows (WAL, synchronous=FULL): `secure_delete` ON
20.6 ms median vs OFF 20.0 ms (1.03x) -- zeroing deleted pages costs
little at this scale, default ON stays. Historical Wave 6 numbers
(load1 ~2.9-4.7): added p95 0.143 ms; 3,024.7 / 4,091.2 Mbit/s;
reconnect 0.58 s. Stripped lab.38 binaries (packaged with
`scripts/package.sh` on a real host in the lab.38 round,
checker `--bin-dir` matches these numbers byte for byte):
broker 5,731,280 B (6 MiB budget; lab.37 on a real host
5,729,744 B), client 2,281,512 B (3 MiB budget), acme
2,857,736 B. Building needs Rust ≥ 1.89. Lab.3 (staging loopback, dashboard+TLS): broker idle
7,804 KiB RSS, 50 sessions 17,380 KiB; broker cold
start to HTTPS `/readyz` 8.71 ms median. Lab.4: an Argon2 gate
(max 2 concurrent verify/hash, +4 queued, then 429) caps the
8-concurrent-login peak from 162,552 KiB to ~46.7 MiB VmHWM; the
three-tier RAM budget is settled (idle ≤16 MiB, peak ≤64 MiB at
≤50 sessions — **do not set a hard 16 MiB memory limit**) —
[docs/resource-budget.md](docs/resource-budget.md).

## Security, plainly

The broker terminates TLS: traffic is plaintext at the broker, on
your VPS provider's infrastructure. **No** end-to-end encryption,
**no** "no logs" — operational metadata exists. Tokens never travel
on the command line (env/mode-600 file/stdin). Packages are
unsigned; checksums do not replace a signature. Full text:
[docs/security-plain.en.md](docs/security-plain.en.md).

## Not done yet (open gates)

Official release + package signing still BLOCKED; real ACME +
production SNI still BLOCKED (the SNI TLS mechanism with
operator-supplied files exists since lab.12, but there is no LE
staging/production certificate yet, and no automatic
issuance/renewal for custom domains; certificate hot reload +
45/14/3-day expiry warnings exist since lab.13 and SIGHUP with a
generation ack for the export hook exists in lab.14 and lab.15
adds cert/key size caps plus the opt-in hook ack verification,
but there is no real certificate yet); real dashboard
TLS + UI acceptance on real devices; HA across
two real machines + WSS over the Internet; a real IdP;
billing + opening the portal to real customers (real SMTP/terms/legal); local DNSSEC validation/DoH/DoT (lab.6 only rehearsed classification over DoH to real resolvers; the binary against a real zone is still BLOCKED); trademark + legal/accounting review (lab.7 public search found a same-name prior Tunnello VPN by Tunnello SAS, France, since 2016 and an active Tunnelo.app one letter away — registries not yet fully searched, no legal conclusion, hosted sale/brand investment BLOCKED until lawyer clearance; see claim register);
website/CMS copy matching this build.

## Logo and license

Logos live in [`assets/logo/`](assets/logo/) (dark on dark, light
on light, mono variants, SVG favicon; at 16px use dark/favicon
only; lockup text is an un-outlined system font). MIT core
([LICENSE](LICENSE)); commercial features, if any, live outside
the MIT core. Dependencies: 5 MPL-2.0 crates (the webauthn-rs family
and crypto-glue), r-efi taken under the MIT/Apache-2.0 branch of its
OR expression, and an SBOM shipped with the lab build — practical
distribution obligations in [docs/licences.en.md](docs/licences.en.md)
(not a legal conclusion; lawyer review BLOCKED before any
commercial/hosted step).
