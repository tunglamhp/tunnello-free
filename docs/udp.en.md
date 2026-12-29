# UDP through a tunnel — when to use it, limits, and abuse control

[Tiếng Việt](udp.md) · [Getting started](getting-started.en.md) ·
[Abuse control](abuse.md) · [Tokens and quota](token-quota.md)

> **Status, stated plainly (lab.22):** Tunnello supports
> UDP forwarding to exactly one fixed local target since
> lab.18; the current lab/preview
> build `v0.1.0-lab.22` keeps operator-configurable rate-limit
> and reply-budget caps inside fail-closed hard ceilings (not
> an official release, package unsigned). Merged evidence is in the claim register:
> workspace tests on a real host including UDP socket round
> trips and client-to-local-target echo. We do not claim UDP is
> faster than TCP, we do not claim no-log UDP, and quota still
> applies to UDP like every other tunnel kind. To enable it:
> grant the token the `udp` scope, pass `--udp-target ip:port`
> to the client, and set the broker `--udp-bind-ip` (loopback by
> default — receiving packets from the Internet is an explicit
> operator choice plus a firewall opening).

## 1. How UDP differs from TCP, in plain words

TCP is like a call with confirmations: data arrives complete and
in order, and losses are resent. UDP is like sending separate
envelopes: each packet (datagram) travels on its own, may be
lost, reordered, or duplicated, and nobody resends it for you.
Applications that use UDP must tolerate loss themselves — in
exchange they avoid TCP's resend waiting when old data is no
longer useful (for example a game character's position from a
second ago).

Forwarding UDP through a tunnel does not turn UDP into TCP:
packets can still be lost on the real Internet, order is still
not promised, and the broker still terminates TLS like every
other tunnel (see [security-plain.en.md](security-plain.en.md)).

## 2. When UDP is the right choice

- Real-time games, voice/video over IP (VoIP, WebRTC media), and
  applications that handle loss and jitter with their own buffer.
- Short question–answer exchanges where the application retries
  itself when no reply arrives (for example one of your own
  internal DNS services).
- A service of your own that already speaks UDP, where you only
  need one fixed local destination port exposed through your
  broker.

When **not** to use UDP: web, file transfer, databases, SSH,
backups — anything needing complete, ordered data belongs on the
existing HTTP/TCP tunnels. Do not wrap a reliable protocol in UDP
just because UDP sounds lighter; lighter at the protocol layer
does not mean a better experience on a real network, and
Tunnello has not measured the real Internet path to promise
anything about speed.

## 3. Limits to know first

- **Loss and jitter are normal.** If your application cannot
  tolerate them, UDP is the wrong choice, not a tunnel bug.
- **Datagram size is capped.** Oversized packets fragment and are
  lost more easily; applications should keep datagrams small
  (under ~1,200 bytes is usually the safe zone for an Internet
  path with tunnel wrapping). The broker's hard cap is 65,507
  bytes per datagram (empty is valid, larger is dropped whole,
  never fragmented or truncated); a datagram larger than the
  token bandwidth bucket's burst will not pass when the token
  has a bps cap.
- **UDP sessions expire.** UDP has no connection, so the broker
  infers a "session" (mapping) from the source address and closes
  it after 30 seconds without an *inbound* datagram (replies from
  the local service do not extend it). Applications sending less
  often than the timeout will see the session close and must
  start again; a long server-push stream with no inbound packets
  also breaks at the idle timeout; carrier NATs have their own
  timeouts outside the broker's control. Each mapping takes one
  token stream slot, hard-capped at 256 mappings/session.
- **Fixed destination only.** The safe model is a fixed local
  destination configured by the client owner (like HTTP/TCP
  today): it does not open every port, and outside senders do
  not choose arbitrary destinations. Broadcast/multicast does
  not cross the tunnel.
- **The doctor UDP probe is deliberately narrow.**
  `tunnello-client doctor` probes only the UDP destination
  already saved in the config (an address given with
  `--udp-target` is only a `--fix` replacement value and is not
  probed before it is saved), sending exactly one empty datagram
  on a connected socket with no retry: a reply is OK, ICMP
  port-unreachable is FAIL, silence is WARN (UDP has no
  handshake, so silence does not prove the service is dead).
  Public, multicast/broadcast, link-local/metadata, unspecified
  and port-0 destinations are never probed; private/unique-local
  destinations are probed only when the config already sets
  `allow_private_target`.
- **Separate token scope.** A token may only open tunnel kinds
  in its scope; UDP must be its own scope so an old HTTP token
  does not silently gain UDP.
- **Metadata still exists.** The broker needs operational
  metadata (time, token id, byte/packet counts, quota and abuse
  events) to run and to fight abuse, with a stated retention
  period like today's audit log. If you need absolute anonymity,
  this is not that tool.

## 4. Amplification and abuse — why UDP is sensitive

UDP has no handshake confirming the source address, so attackers
can spoof source addresses. If a service answers a small request
with a much larger reply, an attacker sends small requests with
the victim's address forged as the source, and the victim
receives the large reply stream — a reflection/amplification
attack. A carelessly opened UDP tunnel can turn your broker and
your local service into a link in that attack, or into an open
relay for port scanning and spam.

Abuse model as implemented in lab.18 (exact numbers with test
evidence in the claim register):

1. **Fixed destination, no open relay.** Forward only to the
   exact local host/port the client owner configured; outside
   senders cannot choose the destination, destination port, or
   another protocol.
2. **Replies only inside a live session.** Replies from the
   local service go out only to a source that sent into a live
   session; packets belonging to no session are dropped and
   never create a new outbound path.
3. **Reply-ratio cap.** By default, total bytes sent back to
   one source over a mapping's life are at most 4x the bytes
   that source sent in plus 4,096 bytes. Since lab.19 the
   operator can configure `--udp-reply-factor` +
   `--udp-reply-allowance-bytes` inside hard ceilings (factor
   1..=16, allowance 0..=65,507 bytes) — out-of-range, zero
   factor, or a mistyped flag name refuses startup instead of
   silently keeping the default, and there is no unlimited
   value. A service answering larger than that budget
   (for example large DNS TXT answers) will have reply datagrams
   dropped. Services that naturally answer much larger than the
   request (some public DNS/NTP services) are classic
   amplification candidates — do not expose them over a UDP
   tunnel to the Internet.
4. **Rate limits.** Fixed 1-second windows, both directions
   combined, defaults: 1,000 packets + 4 MiB per source
   address, 4,000 packets + 32 MiB per session, at most 4,096
   tracked sources — excess packets are dropped (fail-closed)
   instead of memory growing with the attacker. Since lab.19
   the operator can configure `--udp-rate-source-packets`/
   `--udp-rate-source-bytes`/`--udp-rate-session-packets`/
   `--udp-rate-session-bytes` inside hard ceilings (source
   at most 10,000 packets/64 MiB, session at most 40,000
   packets/256 MiB, session must be >= source; 0 is never
   unlimited). The 4,096 tracked-source cap is a memory bound
   and is not configurable. Existing token/account quota
   still applies as in section 5.
5. **Quota counts both directions.** Inbound and outbound bytes
   both count against token/account quota (section 5); counting
   only inbound invites free amplification.
6. **Fast takedown.** Revoking a token or suspending an account
   must close live UDP sessions like TCP sessions; abuse reports
   and takedown apply as in [abuse.md](abuse.md) section 4.
7. **Do not expose sensitive services.** Do not put an open DNS
   resolver, NTP, SNMP, memcached, or an internal admin service
   on public UDP through a tunnel. If it is only for you,
   restrict allowed sources at the broker/firewall instead of
   opening it to the whole Internet.

Operators remain responsible for the legality and policy of
traffic through their own broker; this page is not legal advice.

## 5. Quota for UDP

- Every existing cap still applies: per-token aggregate
  bandwidth, UTC monthly volume, concurrent sessions, and the
  hosted-account total — issuing more tokens does not multiply
  the allowance.
- UDP additionally has its own caps from section 4:
  packets/second per source and per session and the
  256-mapping/session cap, because a million tiny packets cost
  far more CPU/memory than the same bytes in large packets.
- Exceeding the monthly quota closes sessions fail-closed like
  TCP; exceeding a rate cap drops packets (UDP has no
  data-preserving throttle like TCP — a dropped packet is lost
  and the application retries itself).
- The meter counts datagram payload in both directions;
  TLS/WebSocket/tunnel overhead is not counted, as today, so real
  VPS bandwidth is always higher than the meter.

## 6. Operator checklist before enabling UDP

- [x] The claim register has a merged UDP row with test evidence
      (lab.18 integrated, real UDP sockets on a real host).
- [ ] Tokens carry a separate UDP scope with bandwidth/monthly/
      session caps; hosted accounts have a total allowance.
- [ ] Fixed local destination, not a classic amplification
      service, not an admin port.
- [ ] You understand the rate limits (lab.18 defaults,
      operator-configurable inside hard ceilings since lab.19),
      session
      cap, and idle timeout (sections 3-4) and have tested past
      the cap with your service (packets dropped, broker memory
      flat); `--udp-bind-ip` is public only when you really want
      to receive packets from the Internet.
- [ ] Token revocation tested with a live UDP session: it closes.
- [ ] Abuse-report channel and takedown process ready, as in
      [abuse.md](abuse.md).

## Straight answers

**Is UDP through Tunnello faster?** Not measured on the real
Internet, and we do not claim it. Every published number so far
is loopback/simulation with conditions in the claim register.

**Are there limits?** Yes: token/account quota, rate limits, a
session cap, and a datagram-size cap all apply; exact numbers
are in sections 3-5 with claim-register evidence.

**Does the broker log UDP?** It keeps operational metadata and a
redacted audit log like other tunnels, with a stated retention
period; datagram contents are not in the audit log. We do not
claim no-log.

**When can I use it?** Since lab.18 (current lab/preview
build `v0.1.0-lab.22`),
with a `udp`-scope token, `--udp-target` on the
client, and `--udp-bind-ip` on the broker as at the top of this
page. It is still an unsigned lab build with no real-Internet
measurement — do not put important production traffic on it.
