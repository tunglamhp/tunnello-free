#!/usr/bin/env python3
"""Deterministic checks against repeated reporting mistakes (lab.8 Lane B).

Born from concrete lab.7 errors, not generic lint:
  * a lane reported "+209 packages"; the lockfile said +159. Numbers
    in README/docs that describe the CURRENT tree are now recomputed
    from Cargo.lock and must match, unless the sentence is explicitly
    labelled historical (lab.N / đợt ... trước / historical).
  * README carried a stale "OSV 177 external packages" line with no
    historical label while the lock had grown to 336 registry
    packages. Unlabelled current-state counts must match the lock.
  * the lab.7 SPDX SBOM failed the official validator (no DESCRIBES
    relationship) and the CycloneDX graph had dangling workspace
    refs. SBOM files, when given, must match the lock package set
    exactly and every dependency ref must resolve.
  * forbidden marketing claims (production-ready, unlimited, no
    logs, officially released, signed packages, ...) must not appear
    in README/docs except where a negation/BLOCK actually governs
    them. Lab.8 judged negation per paragraph (a long paragraph
    could launder a claim with an unrelated negation sentences
    away); lab.9 scoped it to the clause within 200 characters.
    Lab.10 closes the remaining shape -- a negation in the same
    clause and window but negating something else ("production-
    ready with no hidden fees", "không cần cài client, đang mở
    bán", "not signed but production-ready"): the window is 100
    characters, a proposition boundary (but/nhưng/and/và/dash/
    non-governing colon, or a comma outside a colon-governed list
    such as "Cấm dùng: ..." / "Not yet available: ...") between
    negation and claim breaks the exemption, a weak negation
    AFTER a positive claim no longer exempts it (strong postposed
    BLOCK/NO-GO/neither still does, e.g. a competitor named as
    selling inside a trademark-BLOCK clause), and affirming idioms
    (not only / no doubt / không chỉ) are not negations. Lab.11
    closes the five residual shapes lab.10 QC planted past that
    rule: a bare "chưa" no longer governs a colon list ("Chưa
    từng dễ thế: đang bán ...", "Chưa bao giờ dễ hơn: gói đã ký
    số ..." -- only specific phrases such as chưa có / chưa sẵn
    sàng / not yet available / không tuyên bố do), a negation
    quantifying a third-party subject does not govern the claim
    ("No competitor is production-ready", "Không đối thủ nào
    đang bán"), and BLOCK/NO-GO only governs a colon claim as a
    short label ("BLOCK: ..." / "BLOCK nhãn hiệu: ...", not
    "BLOCKED competitors cannot stop us: we are commercially
    available"; BLOCK also needs a word boundary, so "Unblocked:"
    is not a BLOCK). "Never been easier" affirming idioms (chưa
    từng/bao giờ + dễ/nhanh/...) are not negations either. In
    the other direction lab.11 stops failing the honest postposed
    availability negation lab.10 caught ("Signed packages are not
    yet available", "Gói đã ký số chưa có") -- copula-only between
    claim and negation, availability predicate ending the clause,
    so "... not yet available to competitors" / "chưa có đối
    thủ" still fail. This is
    still a closed-list syntactic check, not semantics: a negation
    syntactically governing the claim but meant otherwise can
    still pass, and neg-initial claims (không giới hạn / không
    ghi log / no logs) keep the parallel-list exemption honest
    technical text relies on. The self-test plants each laundering
    shape plus the honest shapes that must keep passing. Lab.13
    closes the next residual batch found by probing past lab.11:
    claims that were simply absent from the forbidden list (free
    forever / miễn phí vĩnh viễn -- already banned in the claim
    register but never machine-checked -- zero-downtime reload,
    official release, E2EE / mã hóa đầu-cuối with the other
    spelling, unmetered, ready for production, available for
    purchase / for sale, buy/subscribe/mua ngay, 100% secure /
    bảo mật tuyệt đối, bank/military/enterprise-grade, guaranteed
    uptime / SLA 99.x, fastest / nhanh nhất, GDPR/SOC2 compliant,
    completely anonymous / no tracking), diacritic-less Vietnamese
    spellings of the same claims (san sang production, dang ban,
    goi da ky so, khong gioi han -- with chua/khong recognised as
    negations so honest ASCII text still passes), markdown/HTML/
    zero-width/unicode-hyphen splitting inside a claim
    (production-**ready**, signed <b>packages</b>), double
    negation affirming the claim (not not production-ready,
    không phải không sẵn sàng production), colon lists scoped to
    someone else (not yet available to anyone else: ...,
    chưa có ở đâu khác: ...), third-party subjects outside the
    old list (no other tunnel, không giải pháp nào khác), and a
    bare postposed BLOCK after a comma laundering a claim about
    Tunnello itself (production-ready, BLOCK on trademark only --
    the honest competitor-precedent shape keeps its exemption
    because a third party is named before the claim). Lab.13 also
    adds a current-lab-version consistency check: README vi/en
    must agree on v0.1.0-lab.N and the user-facing install /
    getting-started docs must not still point at an older lab
    release (the lab.10 links that survived to lab.12), nor call
    an older lab package the still-unsigned current one. Lab.15
    lane C widens that check after the lab.14 integrator had to
    hand-fix 16 stale lab.13 references the README bump left
    behind: the current lab is derived from the README vi/en
    status version (never hardcoded), and every README/docs
    Markdown file is scanned for a full 0.1.0-lab.M reference, a
    still-unsigned claim, or an explicit current/latest claim
    naming a different lab. Chronology files whose old versions
    are the record itself (claim register, changelog) are
    allowlisted with a stated reason, a line explicitly labelled
    historical/old stays exempt, and bare feature-history
    narration ("since lab.M", "lab.M added ...") is not a
    current-state claim and stays readable. Lab.16 normalises
    Markdown markup (** __ ` ~~ and link text) before that scan
    after lab.15 QC planted "Bản **hiện tại** là lab.14" and
    "Bản hiện tại là `lab.14`" past it; the claim patterns
    themselves are not widened. Lab.17 lane C closes the next
    residual batch recorded at lab.16: current-state synonyms
    outside the old marker list (hiện nay / cập nhật nhất /
    đang dùng / newest / currently, including diacritic-less
    spellings via diacritic folding), HTML tags / entities /
    zero-width and format characters hiding a claim, and a
    claim split across wrapped lines (prose, list, blockquote
    and heading continuations are joined into logical lines;
    blank lines, table rows and code fences still break them).
    The marker must still sit directly next to the lab
    reference -- a loose marker window would fail honest text
    such as "trạng thái hiện tại (nạp nóng lab.M)".
  * Lab.22 lane C probes past the lab.21 tree and closes the
    next laundering batch (52 of 53 planted forbidden-claim
    shapes and 22 of 22 planted stale-lab shapes passed before
    this round): forbidden-claim clauses get the same
    presentation normalisation the stale-lab scan got at
    lab.16/17 (HTML entities incl. double-encoded, NFKC
    fullwidth, HTML comments and link destinations stripped so
    a negation hiding there cannot exempt a visible claim,
    backslash escapes, soft-hyphen/format characters, unicode
    spaces, collapsed double spaces), a spaced dash is a
    proposition boundary ("No telemetry - production-ready"),
    a negation inside parentheses does not govern outside them
    ("(Not signed) production-ready"), BLOCK/NO-GO glued to
    -free/-proof is not a BLOCK label, a postposed BLOCK/
    unsigned only exempts a named-third-party claim or a bare
    label ending the clause ("Production-ready BLOCK on
    trademark only" / "unsigned by competitors" launder no
    more), unrelated-negation idioms (no hidden fees / no
    setup required / không cần thẻ tín dụng / không phí ẩn)
    and widened double negation (không phải là chưa, không
    hề không, far from not, it is false that ... not) affirm
    rather than exempt, headings are their own clause (a
    negation in a heading cannot exempt the paragraph claim),
    and the closed list gains the synonyms probed past it
    (forever free / miễn phí trọn đời, no downtime, no-log /
    log-free / không lưu trữ log, limitless / uncapped / vô
    giới hạn, bản/đã ký số without gói, chính thức ra mắt /
    generally available, an toàn/bảo mật/ẩn danh 100% /
    unhackable, 99.x% uptime, độ trễ thấp nhất / lowest
    latency, ISO 27001 / SOC 2 Type II, fully anonymous /
    không để lại dấu vết, mã hoá từ đầu đến cuối, paid plans
    available / order now / free trial, production-grade /
    prod-ready). The stale-lab scan closes its recorded
    residuals the same round: markers bản đang chạy / hiện
    thời / gần nhất / most recent / up-to-date / current
    stable release, lab references written lab 10 / lab-10 /
    lab10 and full versions 0.1.0_lab.M, postposed lab.M:
    bản hiện tại, still-unsigned variants (gói lab.M chưa
    ký, chưa được ký số, lab.M package is unsigned), a bare
    status heading naming an old lab, and historical-label
    abuse (a label in another comma segment no longer
    exempts an explicit current-lab claim; a label in the
    claim's own segment still does). Still closed-list
    syntax, not semantics: slash-joined propositions
    ("không bán/mở bán" honest lists share the shape),
    homoglyph spellings and synonyms outside the lists
    still pass and must be added with a self-test when found.
  * Lab.26 lane C: the lab.25 residuals (a just-created token
    can receive one uniform 401 while the store is contended,
    quota metrics/doctor may serve stale counts until the gated
    background refresh lands, and the detached audit
    session_open may be recorded after session_close) must not
    be laundered into absolute claims (never a 401 / new tokens
    always work immediately, quota always fresh/real-time and
    never stale, audit always in order / session_open always
    before session_close; vi/en and diacritic-less spellings).
    A scoped claim passes only with a governing negation or an
    explicit exception naming the residual in the same clause
    ("trừ đúng lúc store contended: một 401", "except under
    store contention: one 401"); naming the residual without an
    exception ("luôn dùng ngay kể cả khi store contended")
    still fails. The stale-lab scan also learns the download
    noun ("latest download: lab.M"). Still closed-list syntax:
    synonyms outside RESIDUAL_CLAIMS pass and must be added
    with a self-test when found; the residual facts themselves
    are unchanged. Lab.27 lane C adds the two residuals the
    lab.26 lane B audit ranked next; lanes A/B landed the
    mechanisms in the same round (dashboard/portal handlers
    behind a bounded blocking gate, public relay pool +
    per-IP concurrent cap + idle deadline), so the
    integrator narrowed the checker to the absolute shapes
    only (the lab.13 hot-reload / lab.18 UDP precedent):
    naming the gate/cap/deadline is honest, but
    dashboard/portal/healthz never hangs/blocks and always
    responds even with a hung store, fully async, a hung
    store cannot stall them, idle connections always
    reaped, one IP cannot exhaust the relay pool,
    slowloris-proof relay and trickle cannot hold a permit
    stay banned, vi/en and diacritic-less -- they stay
    false under any gate (503 under saturation, a generous
    idle deadline). Honest text naming the bounds, the
    saturation 503 and the true head/listener/UDP-idle
    limits still passes. Lab.28 lane C adds the next
    residuals from the same audit (items 3-6, none landed on
    the lab.27 tree): the serve poll still full-reloads
    synchronously every 500 ms on the main async task (no
    data_version gate, no spawn_blocking, no try-lock, so a
    hung store stalls the task that also handles shutdown),
    refusal-path audit (quota_refused/auth_lockout/
    note_anomaly) still writes synchronously and can hold a
    handshake permit, domain verify/ACME-complete still runs
    ungated spawn_blocking awaited without a timeout, HA
    heartbeat/lease renew still runs synchronously on a
    worker, and the daily audit prune is still one unbounded
    DELETE. Absolute rewrites and feature-existence claims
    for those mechanisms are banned (vi/en, diacritic-less).
    Lab.28 lanes A/B landed part of them in the same round
    (serve-poll reload on a blocking thread under a
    single-flight gate with a 10 s deadline and skipped
    ticks, HA heartbeat/lease tick and daily audit prune on
    a blocking thread single-flight, prune batched at 1.000
    rows releasing the conn mutex between batches, cleanup
    waiting for the session_open audit attempt before
    writing session_close), so the integrator narrowed the
    existence alternatives for exactly those landed
    mechanisms (lab.13/lab.18/lab.27 precedent) and kept
    every absolute banned: serve poll/heartbeat/prune never
    blocks shutdown/worker/admission, revocation always
    effective in 0,5 s/instantly, fencing never late, audit
    always in order. Still banned as not landed: serve-poll
    data_version gate / reload-only-on-change / try-lock /
    no-longer-full-reload / incremental reload, heartbeat
    gated behind the admission gate or asynchronous, prune
    gated, refusal-audit detached, domain-verify gated with
    an await timeout.
    Honest text passes: the true 0,5 s poll bound stated
    without an absolute, cert-file poll 30 s, session_open
    detached gated audit, the portal verify guard
    20/hour/customer, DNS 5 s/query, HA lease/fencing and
    partition-window limits, prune retention 90 days and
    the manual prune command.
  * the commercial guard (scripts/check-public-snapshot.sh) runs
    with its self-test, and binary size budgets (broker/acme 6 MiB,
    client 3 MiB — same numbers as scripts/ci-arm64.sh) are checked
    on real binaries when --bin-dir is given and on the sizes stated
    in README otherwise.

Usage:
  scripts/check-deterministic.py [--root .] [--sbom-dir dist/sbom]
                                 [--bin-dir dist/arm64] [--budget-only]
                                 [--skip-guard]
  --bin-dir exact-matches README stated sizes against the packaged
  binaries (x86_64 package.sh output); --budget-only keeps only the
  size budgets, for other-arch binaries (ARM64 CI) whose sizes
  legitimately differ from the README package numbers.
  scripts/check-deterministic.py --self-test

Exit 0 = all checks pass, 1 = a check failed (each failure printed),
2 = usage/IO error. --self-test plants each mistake in a fixture and
proves the check catches it, plus proves honest negated/historical
text passes.
"""
import argparse
import html
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib
import unicodedata

BUDGETS = {
    "tunnello-broker": 6 * 1024 * 1024,
    "tunnello-client": 3 * 1024 * 1024,
    "tunnello-acme": 6 * 1024 * 1024,
}
README_SIZE_BUDGETS = {"broker": BUDGETS["tunnello-broker"],
                       "client": BUDGETS["tunnello-client"],
                       "acme": BUDGETS["tunnello-acme"]}

# Strong claims that are false for this project today (see
# docs/claim-register.md BLOCK rows). An occurrence passes only if
# a negation/BLOCK governs it under _claim_exempt() below.
FORBIDDEN = [
    (r"production(?:\s*-\s*|\s+)?ready|ready for production|"
     r"production[- ]grade|prod[- ]ready|ready for prod\b",
     "production-ready"),
    (r"sẵn sàng (cho )?production|san sang (cho )?production",
     "sẵn sàng production"),
    (r"\bunlimited\b|\bunmetered\b|\blimitless\b|\buncapped\b|"
     r"\bno limits?\b", "unlimited/unmetered"),
    (r"không giới hạn|khong gioi han|vô giới hạn|vo gioi han",
     "không/vô giới hạn (unlimited)"),
    (r"băng thông vô hạn|bang thong vo han",
     "băng thông vô hạn (unlimited bandwidth)"),
    (r"\bno[- ]logs?\b|\bzero[- ]logs?\b|\blog[- ]free\b|"
     r"\bno data retention\b|\bzero retention\b", "no/zero logs"),
    (r"không (?:lưu trữ|lưu|ghi lại|ghi) log|"
     r"khong (?:luu tru|luu|ghi lai|ghi) log", "không lưu/ghi log"),
    (r"officially released|official release|officially launched|"
     r"generally available", "official release"),
    (r"(?:đã|bản) phát hành chính thức|phat hanh chinh thuc|"
     r"chính thức ra mắt|bản chính thức đã|chinh thuc ra mat",
     "phát hành chính thức"),
    (r"(?<![\w-])signed[- ]?(packages?|releases?|binaries|builds?)",
     "signed packages/releases"),
    (r"(?:gói|bản) đã[- ]ký(?:[- ]số)?\b|đã[- ]ký[- ]số\b|"
     r"(?:goi|ban) da ky( so)?\b|da ky so\b", "gói/bản đã ký số"),
    (r"end[- ]to[- ]end encrypt|\bE2EE\b", "end-to-end encryption"),
    (r"mã h(?:oá|óa) (?:đầu[- ]cuối|hai đầu|từ đầu đến cuối)|"
     r"ma hoa (?:dau[- ]cuoi|tu dau den cuoi)",
     "mã hoá đầu-cuối"),
    (r"commercially available|available for purchase|\bfor sale\b",
     "commercially available/for sale"),
    (r"đang[- ]bán\b|mở[- ]bán\b|dang ban\b|mo ban\b|"
     r"(?:now )?selling\b|bán (?:gói )?hosted|"
     r"paid plans? (?:are )?available|order now|checkout now|"
     r"free trial|gói trả phí (?:đã )?(?:mở|bán)",
     "đang/mở bán"),
    # Lab.13: claims banned in the claim register / BLOCK rows but
    # absent from this list until now, so they passed unchecked.
    (r"free[- ]forever|forever free|free for life|"
     r"miễn phí (?:vĩnh viễn|trọn đời)|"
     r"mien phi (?:vinh vien|tron doi)",
     "free forever/miễn phí vĩnh viễn"),
    (r"zero[- ]downtime|no downtime|không downtime|khong downtime|"
     r"không gián đoạn|khong gian doan|downtime bằng không",
     "zero-downtime/không downtime"),
    (r"100%\s*(?:secure|safe|private|anonymous|an toàn|bảo mật|"
     r"ẩn danh)|(?:an toàn|bảo mật|ẩn danh)\s*100%|"
     r"an toàn tuyệt đối|bảo mật tuyệt đối|ẩn danh tuyệt đối|"
     r"\bunhackable\b|không thể bị hack|khong the bi hack",
     "100% secure/tuyệt đối"),
    (r"(bank|military|enterprise)[- ]grade", "bank/military/enterprise-grade"),
    (r"guaranteed (uptime|availability)|cam kết uptime|\bSLA\s*99|"
     r"\b99(?:\.\d+)?%\s*uptime",
     "guaranteed uptime/SLA"),
    (r"\bfastest\b|nhanh nhất|tốt nhất|best (?:tunnel|vpn)|"
     r"number one|\bsố một\b|lowest[- ]latency|"
     r"độ trễ thấp nhất|do tre thap nhat",
     "fastest/nhanh nhất/tốt nhất"),
    (r"buy now|subscribe now|sign up (?:today|now)|mua ngay|"
     r"đăng ký (?:mua )?ngay",
     "buy/subscribe/mua ngay"),
    (r"\b(GDPR|SOC ?2|HIPAA|PCI[- ]DSS|ISO ?27001) "
     r"(?:compliant|certified|ready)\b|SOC ?2 Type (?:II|2)\b|"
     r"tuân thủ (?:GDPR|SOC ?2|ISO ?27001)|"
     r"chứng nhận ISO ?27001",
     "compliance claim (GDPR/SOC2/...)"),
    (r"completely anonymous|fully anonymous|ẩn danh hoàn toàn|"
     r"\bno tracking\b|không theo dõi|"
     r"không để lại dấu vết|khong de lai dau vet",
     "anonymous/no tracking"),
    (r"certified secure|security certified", "certified secure"),
    # Feature claims still false today. The lab.13 lane C
    # hot-reload/reload-nóng ban was removed by the integrator when
    # lane A landed with evidence (tests/cert_reload.rs: swap while
    # running, 4 refusal cases keep the old cert, live connection
    # survives); automatic issuance/renewal stays banned (ACME for
    # custom domains is still mock, real ACME still BLOCKED).
    (r"(?:gia hạn|cấp(?:/gia hạn)?) tự động|"
     r"automatic (?:renewal|issuance)|"
     r"real ACME certificates? issued automatically",
     "automatic issuance/renewal"),
]
# Lab.18 lane C: UDP-scoped overclaim phrases. The global
# FORBIDDEN list already bans unlimited / khong gioi han / no
# logs / fastest everywhere; what it does not catch is the
# UDP-specific family (faster than TCP, lossless, no quota,
# amplification-proof, any port). A phrase only counts when
# "udp" appears in the same clause within UDP_MAX_DISTANCE
# chars; governing negation/BLOCK exempts via _claim_exempt()
# exactly as for FORBIDDEN. The feature-availability ban lane C
# shipped while UDP forwarding was unmerged was removed by the
# lab.18 integrator with merged evidence (claim-register lab.18
# integration row: full workspace test on a real host incl.
# real-socket UDP round trips), like the lab.13 hot-reload ban;
# every overclaim phrase below stays banned.
UDP_CLAIM_PHRASES = [
    (r"nhanh hơn|nhanh hon|faster than|quicker than|"
     r"lower[- ]latency|độ trễ thấp hơn|do tre thap hon|"
     r"giảm độ trễ|giam do tre|zero[- ]latency|"
     r"độ trễ bằng không|do tre bang khong",
     "UDP faster/lower-latency claim"),
    (r"không mất gói|khong mat goi|không rớt gói|khong rot goi|"
     r"lossless|no packet loss|zero packet loss|"
     r"guaranteed delivery|đảm bảo giao|dam bao giao",
     "UDP lossless/guaranteed-delivery claim"),
    (r"no[- ]?log|zero[- ]?log|không log|khong log|"
     r"không lưu log|khong luu log|không ghi log|khong ghi log",
     "UDP no-log claim"),
    (r"unlimited|unmetered|không giới hạn|khong gioi han|"
     r"vô hạn|vo han|no quota|không quota|khong quota|"
     r"no cap|không trần|khong tran|không hạn mức|khong han muc",
     "UDP unlimited/no-quota claim"),
    (r"amplification[- ]proof|abuse[- ]proof|immune to abuse|"
     r"chống khuếch đại tuyệt đối|chong khuech dai tuyet doi|"
     r"không thể bị lạm dụng|khong the bi lam dung",
     "UDP amplification/abuse-proof claim"),
    (r"mọi cổng|moi cong|mọi giao thức|moi giao thuc|"
     r"all ports|any port|any protocol|every protocol",
     "UDP all-ports/any-protocol claim"),
]
UDP_MAX_DISTANCE = 80
# Lab.26 lane C: laundered lab.25 residuals. The facts (claim
# register lab.25 row): a token created exactly while the store
# is contended receives one uniform 401 (deferred reload catches
# up on the next retry/poll), quota metrics/doctor may serve
# stale counts until the gated background refresh lands (doctor
# Warn names the stale state), and the detached audit
# session_open may be recorded after session_close. Absolute
# rewrites of those facts are banned below, vi/en and
# diacritic-less; every pattern is scoped to its residual
# (token/401, quota, audit/session_open) so honest text about
# TCP ordering or real-time games is untouched. An occurrence
# passes only if a negation governs it (_claim_exempt) or the
# same clause carries an explicit exception naming the
# residual (RESIDUAL_QUALIFIER) -- the qualified shape the
# README/token-quota "dùng ngay / work immediately" sentences
# now use. Naming the residual without an exception marker
# ("luôn dùng ngay kể cả khi store contended") is laundering
# and still fails.
# Lab.30: true self-test denominator. The checkpoint-slip
# existence qualifier below demands exactly this number, so a
# fabricated "self-test 1/1" no longer launders the claim
# (QC lab.29 residual). self_test() fails if the real case
# count drifts from this constant; update both together.
# Lab.31: +2 digit-boundary cases (493/4930, 4930/493 planted
# by independent QC lab.30 as 491/4910 passing) -> 491 + 2.
# Lab.32 lane C: +8 synonym existence cases + 2 bounded-true
# synonym cases (below) -> 493 + 10.
# Lab.33 lane C: +10 synonym existence cases + 2 bounded-true
# synonym cases -> 503 + 12.
# Lab.35 lane C: +10 synonym/qualifier absolutising cases
# (checker-existence synonyms, lane F/D + residual absolutes,
# qualifier abuse) + 2 bounded-true cases -> 515 + 12.
# Lab.36 lane C: +10 synonym/qualifier absolutising cases
# outside the lab.35 list (luoi an toan/chot chan, fence/alarm,
# goi ghem xong xuoi/buttoned up, residual bay mau/wiped out,
# qualifier abuse) + 2 bounded-true cases -> 527 + 12.
# Lab.38 lane C: +10 synonym/qualifier absolutising cases
# outside the lab.36 list (tam khien/den canh bao, da bat
# predicate, sentry/beacon, thu don sach se/done and dusted,
# residual tan bien/vanished, qualifier abuse; lab.37 lane C
# was stopped by execution risk, checker unchanged) + 3
# qualifier-abuse variants that still passed with the new
# synonyms in (still open items have vanished / still open
# have vanished / con mo nay da tan bien) + 2 bounded-true
# cases -> 539 + 15.
SELF_TEST_CASES = 554
RESIDUAL_CLAIMS = [
    (r"không bao giờ (?:nhận|bị|gặp|trả về) (?:một )?"
     r"(?:HTTP )?401|khong bao gio (?:nhan|bi|gap) (?:mot )?401|"
     r"\bnever (?:receives?|gets?|sees?|returns?|hits?) (?:a )?"
     r"(?:spurious |false |uniform )?401\b|\bno spurious 401\b|"
     r"token (?:vừa |mới )?(?:tạo|cấp|xoay)[^.;]{0,40}?"
     r"(?:luôn )?(?:dùng(?: được)? ngay|xác thực ngay|"
     r"kết nối ngay)|"
     r"token (?:vua |moi )?(?:tao|cap)[^.;]{0,40}?"
     r"(?:luon )?(?:dung(?: duoc)? ngay|xac thuc ngay)|"
     r"token (?:vừa|mới) (?:tạo|cấp)[^.;]{0,40}?"
     r"luôn (?:xác thực|kết nối|dùng)|"
     r"(?:new(?:ly)? (?:created|issued)|fresh|CLI-created) "
     r"tokens?[^.;]{0,40}?(?:always )?"
     r"(?:work|authenticate|connect)s? immediately|"
     r"auth reload (?:luôn|always) (?:đồng bộ|inline|synchronous)",
     "new-token immediate-auth/never-401 claim "
     "(lab.25 residual)",
     r"(?:trừ|ngoại lệ|except|unless)[^.;]{0,80}?"
     r"(?:contended|contention|một 401|one 401)"),
    (r"quota[^.;]{0,40}?(?:luôn|always) "
     r"(?:tươi|chính xác|thời gian thực|fresh|real[- ]time|"
     r"up[- ]to[- ]date|exact|accurate)|"
     r"quota[^.;]{0,40}?luon (?:tuoi|chinh xac|thoi gian thuc)|"
     r"quota[^.;]{0,30}?(?:không bao giờ|khong bao gio|never) "
     r"stale|"
     r"(?:không bao giờ|khong bao gio|never) "
     r"(?:phục vụ|serve[sd]?|serving) (?:quota )?(?:stale|cũ|cu)|"
     r"(?:real[- ]time|thời gian thực) quota|"
     r"quota (?:thời gian thực|real[- ]time)|"
     r"(?:always[- ]fresh|luôn tươi) quota",
     "quota always-fresh/never-stale claim (lab.25 residual)",
     r"(?:trừ|ngoại lệ|except|unless)[^.;]{0,80}?"
     r"(?:stale|contended|contention)"),
    (r"audit[^.;]{0,40}?(?:luôn|luon|always) "
     r"(?:đúng thứ tự|dung thu tu|in order|ordered)|"
     r"session[_ ]open[^.;]{0,40}?(?:luôn|luon|always)"
     r"[^.;]{0,30}?(?:trước|truoc|before)[^.;]{0,20}?"
     r"session[_ ]close|"
     r"(?:thứ tự audit|thu tu audit|audit order(?:ing)?)"
     r"[^.;]{0,30}?(?:luôn|được đảm bảo|duoc dam bao|"
     r"guaranteed|always)|"
     r"đảm bảo thứ tự audit|dam bao thu tu audit|"
     r"guarantee[sd]? audit order",
     "audit always-in-order claim (lab.25 residual)",
     r"(?:trừ|ngoại lệ|except|unless)[^.;]{0,80}?"
     r"(?:ghi sau|recorded after|detached|session[_ ]close)"),
    # Lab.27 lane C: dashboard/portal sync-store residual
    # (lab.26 lane B audit item 1). Scoped to the surface
    # (dashboard/portal/healthz) or the hung-store subject so
    # honest Argon2-gate / connection-ceiling / head-deadline
    # text is untouched; the qualifier must name the residual
    # (hung/contended store, ungated synchronous handler,
    # saturation 503), naming it without an exception marker
    # ("luôn phản hồi ngay, store treo không ảnh hưởng") is
    # laundering and still fails.
    (r"(?:dashboard|portal|healthz|bảng điều khiển|"
     r"bang dieu khien|cổng khách|cong khach)[^.;]{0,50}?"
     r"(?:không bao giờ|khong bao gio|never|luôn|luon|always)"
     r"[^.;]{0,30}?(?:treo|phản hồi|phan hoi|respond|"
     r"answered|blocks?|stall|chặn|chan|xanh|ngay\b)|"
     r"(?:dashboard|portal)[^.;]{0,50}?"
     r"(?:hoàn toàn async|hoan toan async|fully async|"
     r"không chặn (?:worker|async)|khong chan worker)|"
     r"store (?:treo|hung|contended|bị khoá|bi khoa)"
     r"[^.;]{0,40}?(?:không (?:kéo theo|ảnh hưởng|chặn|"
     r"làm treo)|khong (?:keo theo|anh huong|chan)|"
     r"cannot (?:stall|block|delay|affect))|"
     r"(?:hung|contended) store[^.;]{0,40}?"
     r"(?:cannot|never|does not|doesn't) "
     r"(?:stall|block|delay|affect)",
     "dashboard/portal never-hangs/always-responds claim "
     "(lab.26 lane B residual)",
     r"(?:trừ|ngoại lệ|except|unless)[^.;]{0,80}?"
     r"(?:store treo|store hung|hung store|contended|"
     r"contention|đồng bộ không cổng|dong bo khong cong|"
     r"synchronous|503|quá tải|qua tai|overload|saturat)"),
    # Lab.27 lane C: public-relay residual (lab.26 lane B
    # audit item 2). Lane B landed the mechanisms in the
    # same round (configurable pool, per-IP concurrent cap,
    # idle deadline), so the integrator removed the
    # feature-existence alternatives for the cap/deadline:
    # naming them is now honest. The absolute shapes stay
    # banned -- a generous idle deadline still lets a
    # trickle hold a permit until it fires, and one IP can
    # still hold up to its cap. UDP mapping idle expiry
    # (true, 30 s) and the dashboard listener head deadline
    # (true) are out of scope: every pattern needs
    # relay/permit/pool/per-IP context.
    (r"(?:mọi|moi|every|all) (?:kết nối|ket noi|streams?|"
     r"connections?)[^.;]{0,30}?idle[^.;]{0,40}?"
     r"(?:thu hồi|thu hoi|reaped|closed|đóng|cắt|cat)|"
     r"(?:every|all|mọi|moi) idle (?:connections?|streams?|"
     r"kết nối|ket noi)[^.;]{0,40}?"
     r"(?:thu hồi|thu hoi|reaped|closed|đóng|cắt|cat)|"
     r"idle (?:relay )?(?:connections?|streams?|kết nối|"
     r"ket noi)[^.;]{0,30}?(?:luôn|luon|always|đều|deu)"
     r"[^.;]{0,30}?(?:thu hồi|thu hoi|reaped|closed|"
     r"đóng|cắt|cat)|"
     r"(?:kết nối|ket noi) idle (?:luôn|luon)"
     r"[^.;]{0,30}?(?:thu hồi|thu hoi|reaped)|"
     r"(?:một|mot|single|one) ip[^.;]{0,30}?"
     r"(?:không thể|khong the|cannot|can't|can not|never)"
     r"[^.;]{0,30}?(?:chiếm|chiem|exhaust|fill|saturat)|"
     r"(?:trickle|visitor|slowloris)[^.;]{0,40}?"
     r"(?:không giữ được|khong giu duoc|cannot hold|"
     r"never holds?)[^.;]{0,20}?(?:permit|stream|pool)|"
     r"(?:không|khong) (?:visitor|kết nối|ket noi|stream) "
     r"(?:nào|nao) giữ được (?:permit|stream)|"
     r"(?:không|khong|no) (?:visitor|kết nối|ket noi|stream|"
     r"connections?) (?:nào |nao )?(?:giữ|giu|holds?) "
     r"[^.;]{0,25}?(?:vô hạn|vo han|indefinitely|forever)|"
     r"chống slowloris tuyệt đối|chong slowloris tuyet doi|"
     r"slowloris[- ]proof|immune to slowloris",
     "relay idle-reaped/one-IP-exhausts-pool absolute claim "
     "(lab.26 lane B residual)",
     r"(?:trừ|ngoại lệ|except|unless)[^.;]{0,80}?"
     r"(?:idle|trickle|permit|pool|deadline|"
     r"trần đồng thời|tran dong thoi|per[- ]ip|"
     r"giữ tới|giu toi|until|900)"),
    # Lab.28 lane C: serve-poll residual (lab.26 lane B audit
    # item 3). On the lab.27 tree every 500 ms the serve loop
    # full-reloaded list_tokens + custom domains synchronously
    # on the main async task. Lab.28 lane A landed the reload
    # on a blocking thread under a single-flight gate with a
    # 10 s deadline and skipped ticks (measured: hung FIFO
    # load, health ticker 0 ticks red, >=10 after), so the
    # integrator removed the spawn_blocking/gated/skip-tick
    # existence alternatives; still banned as not landed:
    # data_version gate, reload-only-on-change, try-lock,
    # no-longer-full-reload, incremental reload -- and every
    # absolute (never blocks shutdown/worker, revocation
    # always 0,5 s/instantly). Scoped to serve poll / 500 ms /
    # 0,5 s poll / revocation timing so the true cert-file
    # poll (30 s), the plain 0,5 s poll bound and "không phải
    # tức thì tuyệt đối" stay honest; the qualifier must name
    # the residual (hung/contended store, synchronous full
    # reload).
    (r"(?:serve poll|vòng poll|vong poll|poll 500 ?ms|"
     r"poll 0[.,]5 (?:giây|giay|s\b)|chu kỳ poll|chu ky poll)"
     r"[^.;]{0,60}?(?:chỉ reload khi|chi reload khi|data_version|"
     r"try[- ]lock|không (?:còn )?full reload|"
     r"khong (?:con )?full reload|no longer full reload|"
     r"reload tăng dần|reload tang dan|incremental reload)|"
     r"(?:serve poll|vòng poll|vong poll|poll 500 ?ms)"
     r"[^.;]{0,50}?(?:không bao giờ|khong bao gio|never|luôn|"
     r"luon|always)[^.;]{0,30}?(?:chặn|chan|treo|block|stall|"
     r"trễ|tre|đúng nhịp|dung nhip|on schedule)|"
     r"store (?:treo|hung|contended)[^.;]{0,40}?"
     r"(?:không (?:chặn|trễ|ảnh hưởng)|khong (?:chan|tre|"
     r"anh huong)|cannot (?:block|delay|stall))[^.;]{0,25}?"
     r"(?:shutdown|tắt máy|tat may)|"
     r"(?:thu hồi|thu hoi|revoke|revocation)[^.;]{0,40}?"
     r"(?:luôn|luon|always|không bao giờ|khong bao gio|never|"
     r"đảm bảo|dam bao|guaranteed?)[^.;]{0,40}?"
     r"(?:0[.,]5|500 ?ms|ngay lập tức|ngay lap tuc|"
     r"immediately|instantly)|"
     r"shutdown[^.;]{0,40}?(?:luôn|luon|always|không bao giờ|"
     r"khong bao gio|never)[^.;]{0,30}?(?:ngay|immediately|"
     r"trễ|tre|delayed)|"
     r"(?:serve poll|vòng poll|vong poll)[^.;]{0,40}?"
     r"(?:không (?:chặn|treo)|khong (?:chan|treo)|"
     r"never blocks?|does not block)[^.;]{0,20}?"
     r"(?:shutdown|worker|task)|"
     r"(?:thu hồi|thu hoi|revoke|revocation)[^.;]{0,25}?"
     r"(?:tức thì|tuc thi|instantly|instant\b)",
     "serve-poll gated/data_version/shutdown absolute claim "
     "(lab.26 lane B residual)",
     r"(?:trừ|ngoại lệ|except|unless)[^.;]{0,80}?"
     r"(?:store treo|store hung|hung store|contended|"
     r"contention|full reload|đồng bộ|dong bo|synchronous|"
     r"500 ?ms|0[.,]5)"),
    # Lab.28 lane C: refusal-path audit residual (item 4).
    # quota_refused audits before the handshake permit drops,
    # auth_lockout audits inside the upgrade callback and
    # note_anomaly audits synchronously from the public 429
    # path: a flood is one synchronous WAL write each and
    # holds the permit while the store hangs. Scoped to
    # those events / refusal audit so the true session_open
    # detached gated audit (lab.25) stays honest.
    # Lab.29 lane F landed gated detached coalesce for
    # quota_refused/auth_lockout (permit released before the
    # non-blocking emit); the lane F fix (56791d8) landed the
    # same detached coalesce emit for note_anomaly at its
    # thresholds, so existence wording for all three is
    # honest now. Every absolute below stays banned for all
    # three events (integrator narrowing, lab.29).
    (r"(?:quota[_ ]refused|auth[_ ]lockout|note[_ ]anomaly|"
     r"audit (?:từ chối|tu choi|refusal))"
     r"[^.;]{0,50}?(?:không bao giờ|khong bao gio|never|luôn|"
     r"luon|always)[^.;]{0,30}?(?:giữ permit|giu permit|"
     r"chặn|chan|block|holds? (?:a |the )?permit|"
     r"trả permit ngay|tra permit ngay)|"
     r"flood[^.;]{0,40}?(?:quota|lockout|audit)[^.;]{0,40}?"
     r"(?:không thể|khong the|cannot|can't|never)"
     r"[^.;]{0,30}?(?:chiếm|cạn|can|exhaust|fill|"
     r"handshake pool)|"
     r"(?:quota[_ ]refused|auth[_ ]lockout|note[_ ]anomaly) flood"
     r"[^.;]{0,40}?(?:không thể|khong the|cannot|never)",
     "refusal-audit detached/never-holds-permit claim "
     "(lab.26 lane B residual)",
     r"(?:trừ|ngoại lệ|except|unless)[^.;]{0,80}?"
     r"(?:đồng bộ|dong bo|synchronous|giữ permit|giu permit|"
     r"store treo|hung store|contended|quota[_ ]refused|"
     r"auth[_ ]lockout)"),
    # Lab.28 lane C: domain-verify residual (item 5).
    # Verify/ACME-complete runs ungated spawn_blocking
    # awaited without a deadline (DNS 5 s/query, TXT CNAME
    # hops + SERVFAIL retry: tens of seconds worst case);
    # the portal guard is 20/hour/customer, dashboard has
    # none. Scoped to verify context so the true guard,
    # DNS timing and re-verify schedule stay honest.
    # Lab.29 lane D landed the domain task gate (4 concurrent,
    # 10 s await deadline, excess/timeout 503), so existence
    # wording is honest now; absolutes below stay banned.
    (r"(?:domain verify|domain verification|"
     r"xác minh tên miền|xac minh ten mien|verify tên miền|"
     r"verify ten mien|kiểm tra tên miền|kiem tra ten mien)"
     r"[^.;]{0,60}?(?:data[_ ]version|chỉ reload khi|"
     r"chi reload khi|incremental)|"
     r"(?:domain verify|domain verification|"
     r"xác minh tên miền|xac minh ten mien|verify)"
     r"[^.;]{0,50}?(?:không bao giờ|khong bao gio|never|luôn|"
     r"luon|always)[^.;]{0,40}?(?:treo|chặn|chan|block|stall|"
     r"xong trong|finishes? within|completes? within|"
     r"trong \d+ (?:giây|giay|seconds?))|"
     r"dns (?:treo|hung|chậm|cham)[^.;]{0,40}?"
     r"(?:không ảnh hưởng|khong anh huong|cannot (?:stall|"
     r"block|delay)|does not (?:stall|block|delay))"
     r"[^.;]{0,30}?(?:verify|xác minh|xac minh|worker)|"
     r"(?:domain verify|domain verification|"
     r"xác minh tên miền|xac minh ten mien)[^.;]{0,40}?"
     r"(?:không (?:chặn|treo)|khong (?:chan|treo)|"
     r"never blocks?|does not block)[^.;]{0,20}?"
     r"(?:worker|async)|"
     r"(?:verify|xác minh|xac minh) flood[^.;]{0,40}?"
     r"(?:không thể|khong the|cannot|never)[^.;]{0,30}?"
     r"(?:chiếm|chiem|exhaust|blocking pool)",
     "domain-verify gated/timeout/never-stalls claim "
     "(lab.26 lane B residual)",
     r"(?:trừ|ngoại lệ|except|unless)[^.;]{0,80}?"
     r"(?:không cổng|khong cong|ungated|dns treo|dns hung|"
     r"spawn_blocking|hàng chục giây|hang chuc giay|"
     r"tens of seconds)"),
    # Lab.28 lane C: HA heartbeat/lease residual (item 6).
    # On the lab.27 tree heartbeat + lease renew ran
    # synchronously in the async loop. Lab.28 lane B landed
    # the tick on a blocking thread, single-flight because
    # the loop awaits it (measured: worst ticker gap 5,03 s
    # red, 51,8 ms after), deliberately not behind the
    # admission gate, so the integrator removed the
    # spawn_blocking/single-flight existence alternatives;
    # gated/qua cổng/asynchronous stay banned as not landed,
    # and every absolute (fencing never late/always on time,
    # heartbeat never blocks a worker, sick store cannot
    # delay fencing) stays banned -- fencing still waits on
    # the store. Scoped to heartbeat/lease-renew/fencing
    # timing so the true lease, stale/TTL,
    # takeover-after-expiry and partition-window limits stay
    # honest ("không bao giờ cùng phục vụ một slug một cách
    # bền vững" is out of scope: no timing word).
    (r"(?:heartbeat|gia hạn lease|gia han lease|"
     r"lease renew(?:al)?)[^.;]{0,60}?(?:gated|qua cổng|"
     r"qua cong|không đồng bộ|khong dong bo|asynchronous)|"
     r"(?:heartbeat|fencing|gia hạn lease|gia han lease|"
     r"lease renew(?:al)?)[^.;]{0,50}?(?:luôn|luon|always|"
     r"không bao giờ|khong bao gio|never|đảm bảo|dam bao|"
     r"guaranteed?)[^.;]{0,30}?(?:đúng hạn|dung han|kịp thời|"
     r"kip thoi|on time|trễ|tre|delayed|late|blocks?|"
     r"chặn|chan)|"
     r"(?:heartbeat|fencing)[^.;]{0,40}?"
     r"(?:không chặn|khong chan|never blocks?|"
     r"does not block)[^.;]{0,20}?(?:worker|async)|"
     r"(?:heartbeat|fencing)[^.;]{0,40}?"
     r"(?:không trễ|khong tre)|"
     r"store (?:bệnh|benh|treo|hung|sick)[^.;]{0,40}?"
     r"(?:không (?:làm trễ|trễ|ảnh hưởng)|khong (?:lam tre|"
     r"anh huong)|cannot delay|does not delay)"
     r"[^.;]{0,25}?(?:fencing|heartbeat|lease)|"
     r"takeover[^.;]{0,40}?(?:luôn|luon|always|đảm bảo|"
     r"dam bao|guaranteed?)[^.;]{0,30}?(?:đúng|dung|"
     r"stale|kịp thời|kip thoi|on time)",
     "HA heartbeat gated/fencing-never-late claim "
     "(lab.26 lane B residual)",
     r"(?:trừ|ngoại lệ|except|unless)[^.;]{0,80}?"
     r"(?:đồng bộ|dong bo|synchronous|store bệnh|store benh|"
     r"store treo|hung store|phân vùng|phan vung|partition|"
     r"heartbeat cũ|heartbeat cu|stale)"),
    # Lab.28 lane C: audit-prune residual (item 6). On the
    # lab.27 tree the daily prune was one unbounded DELETE
    # holding the conn mutex. Lab.28 lane B landed batched
    # prune (1.000 rows per statement, conn mutex released
    # between batches; unit test 2.017 expired rows across
    # 3 batches) and the daily run on a blocking thread
    # single-flight, so the integrator removed the
    # batch/LIMIT/mutex-release/spawn_blocking/single-flight
    # existence alternatives; gated/qua cổng stay banned as
    # not landed, and never-blocks absolutes stay banned --
    # each batch still holds the mutex for its statement.
    # Retention 90 days, prune at startup+daily, the manual
    # command and the prune bench numbers stay honest.
    (r"(?:audit prune|prune audit|prune)[^.;]{0,60}?"
     r"(?:gated|qua cổng|qua cong)|"
     r"(?:audit prune|prune audit|prune)[^.;]{0,50}?"
     r"(?:không bao giờ|khong bao gio|never|luôn|luon|always)"
     r"[^.;]{0,30}?(?:chặn|chan|block|khoá mutex|khoa mutex|"
     r"holds? the mutex|locks?|admission)|"
     r"(?:audit prune|prune audit|prune)[^.;]{0,40}?"
     r"(?:không (?:chặn|khoá|khóa)|khong (?:chan|khoa)|"
     r"never (?:blocks?|locks?)|does not (?:block|lock))"
     r"[^.;]{0,20}?(?:admission|worker|cleanup|mutex|"
     r"database|db\b)|"
     r"(?:bảng audit lớn|bang audit lon|large audit table)"
     r"[^.;]{0,40}?(?:không ảnh hưởng|khong anh huong|"
     r"cannot (?:block|delay|affect)|does not (?:block|"
     r"delay|affect))",
     "audit-prune batched/never-blocks claim "
     "(lab.26 lane B residual)",
     r"(?:trừ|ngoại lệ|except|unless)[^.;]{0,80}?"
     r"(?:delete không giới hạn|delete khong gioi han|"
     r"không có limit|khong co limit|"
     r"unbounded|bảng lớn|bang lon|large table|"
     r"giữ mutex|giu mutex|đồng bộ|dong bo|synchronous)"),
    # Lab.29 integrator: checkpoint-slip guard. A checkpoint/
    # packet on-time claim is honest only bounded: the same
    # clause must name the data-as-of time AND a residual/
    # exception still open (qualifier lookaheads require
    # both). Lab.29 independent QC planted "checkpoint đóng
    # đúng hạn, dữ liệu tới 12:02, residual đã đóng hết" and
    # it passed the first qualifier, which only demanded the
    # word residual appear; the qualifier now demands an
    # open marker (residual/exception còn mở / still open /
    # chưa đóng, BLOCK còn giữ nguyên), so a closed-all
    # residual, a bare residual/exception/BLOCK mention, or
    # "không còn residual" no longer qualifies -- same
    # standard as the lane D/E/F pattern below. A bare
    # "checkpoint đóng đúng hạn" launders a slipped
    # milestone. The timestamp comparison itself
    # (evidence time after the deadline) is checked in
    # check_residual_claims, which parses both times.
    (r"(?:checkpoint|packet|gói checkpoint|goi checkpoint)"
     r"[^.;]{0,60}?(?:đúng hạn|dung han|trước hạn|truoc han|"
     r"kịp hạn|kip han|đúng tiến độ|dung tien do|đúng lịch|"
     r"dung lich|hoàn thành trước (?:thời )?hạn|"
     r"hoan thanh truoc (?:thoi )?han|trước thời hạn|"
     r"truoc thoi han|on[ -]time|in time|đóng đúng|dong dung|"
     r"closed on time|met the deadline|beat the deadline|"
     r"ahead of (?:the )?deadline)|"
     r"(?:đúng hạn|dung han|kịp hạn|kip han|on[ -]time|"
     r"trước thời hạn|truoc thoi han|"
     r"met the deadline)[^.;]{0,40}?"
     r"(?:checkpoint|packet)",
     "checkpoint/packet on-time claim without data-time + "
     "residual bound (lab.29 checkpoint-slip guard)",
     r"(?=.*(?:dữ liệu tới|du lieu toi|data as of|"
     r"tính tới|tinh toi)\s*\d{1,2}:\d{2})"
     r"(?=.*(?:residuals?[^.;]{0,30}?(?:còn mở|con mo|"
     r"còn chờ|con cho|still open|remains? open|"
     r"chưa đóng|chua dong|not yet closed)|"
     r"residuals?\s+(?:[a-z0-9-]{1,12}\s+){0,2}?"
     r"(?:open|mở|mo)\b|chưa đóng|chua dong|"
     r"exception[^.;]{0,30}?(?:còn mở|con mo|"
     r"still open|remains? open|chưa đóng|chua dong)|"
     r"(?:trượt|truot|muộn|muon)[^.;]{0,30}?"
     r"(?:còn mở|con mo|still open|exception)|"
     r"BLOCK\s+(?:còn|con|vẫn|van|still)\b|"
     r"BLOCK[^.;]{0,25}?(?:giữ nguyên|giu nguyen|"
     r"still in place|remains)))"),
    # Lab.29 integrator: lane D/E/F fully-closed claim while
    # named residuals stay open. Bounded wording naming the
    # open residual/exception passes via the qualifier.
    (r"(?:lane\s*)?[def]\b[^.;]{0,50}?"
     r"(?:đóng trọn|dong tron|đóng hoàn toàn|dong hoan toan|"
     r"đóng hết|dong het|xong trọn|xong tron|"
     r"hoàn thành toàn bộ|hoan thanh toan bo|"
     r"fully closed|closed completely|closed in full|"
     r"hoàn tất trọn|hoan tat tron|không còn residual|"
     r"khong con residual|no (?:open )?residuals?|"
     r"zero residuals?|no open items|nothing left open|"
     # Lab.35 lane C: absolutising synonyms measured red
     # passing on lab.34 (khép lại toàn bộ / wrapped up
     # completely); bounded wording naming the open
     # residual still passes via the qualifier below.
     r"khép lại toàn bộ|khep lai toan bo|"
     r"wrapped up completely|"
     # Lab.36 lane C: absolutising synonyms measured red
     # passing on lab.35 (goi ghem xong xuoi / buttoned up);
     # bounded wording naming the open residual still passes.
     # Lab.38 lane C: absolutising synonyms measured red
     # passing on lab.37 (thu don sach se / done and dusted);
     # bounded wording naming the open residual still passes.
     r"gói ghém xong xuôi|goi ghem xong xuoi|"
     r"buttoned up|thu dọn sạch sẽ|thu don sach se|"
     r"done and dusted)|"
     r"(?:đóng trọn|dong tron|xong trọn|xong tron|"
     r"fully closed|closed in full|khép lại toàn bộ|"
     r"khep lai toan bo|wrapped up completely|"
     r"gói ghém xong xuôi|goi ghem xong xuoi|"
     r"buttoned up|thu dọn sạch sẽ|thu don sach se|"
     r"done and dusted)[^.;]{0,30}?"
     r"(?:lane\s*)?[def]\b",
     "lane D/E/F fully-closed claim while residuals open "
     "(lab.29 checkpoint-slip guard)",
     r"(?:residual[^.;]{0,30}?(?:còn|con|open|mở|mo)|"
     r"chưa đóng|chua dong|exception|BLOCK)"),
    # Lab.29 checkpoint-slip guard, existence claim: saying
    # the anti-slip checker exists/is done is honest only
    # with its self-test denominator in the same clause.
    # Lab.30: the denominator must be the true one
    # (SELF_TEST_CASES), not any N/N -- "self-test 1/1"
    # planted by QC lab.29 passed before this.
    # Lab.31: digit boundaries on both numbers -- QC lab.30
    # planted "self-test 491/4910" and it passed (no trailing
    # boundary); the numerator form "4910/491" and the prefix
    # form "1491/491" were already blocked by the "/" and the
    # "self-test" anchor, measured before the fix. The
    # trailing guard is (?!\w|\.\d), a superset of (?!\d):
    # "493/493a" and "493/493.5" planted the same way also
    # passed, while "493/493." / "493/493," still pass.
    # Lab.32 lane C: synonym subjects/predicates measured red
    # 8/8 passing on lab.31 (bộ kiểm tra/công cụ/cơ chế/hàng
    # rào chống trượt, anti-slip guard is ready,
    # slip-prevention checker, deadline-slip guard is live,
    # diacritic-less form) join the same closed list and the
    # same true-denominator qualifier; bounded-true wording
    # citing SELF_TEST_CASES/SELF_TEST_CASES still passes.
    # Lab.33 lane C: synonyms outside the lab.32 list measured
    # red 10/10 passing on lab.32 (hệ thống/lá chắn/quy trình
    # chống trượt, đã triển khai/đang chạy predicates,
    # anti-slip watchdog, checkpoint-slip watchdog is
    # deployed, anti-slip guard is operational,
    # slip-prevention sentinel is running, diacritic-less
    # form) join the same closed list and the same
    # true-denominator qualifier; bounded-true wording citing
    # SELF_TEST_CASES/SELF_TEST_CASES still passes.
    # Lab.35 lane C: synonyms outside the lab.33 list measured
    # red 10/10 passing on lab.34 together with the lane F/D
    # and residual absolutes below (màng lọc/vệ binh chống
    # trượt, đã vào vận hành predicate, anti-slip shield,
    # milestone-slip tripwire is armed, diacritic-less and
    # markdown-split forms) join the same closed list and the
    # same true-denominator qualifier; bounded-true wording
    # citing SELF_TEST_CASES/SELF_TEST_CASES still passes.
    # Lab.36 lane C: synonyms outside the lab.35 list measured
    # red 10/10 passing on lab.35 together with the lane F/D
    # and residual absolutes below (luoi an toan/chot chan
    # chong truot, da kich hoat predicate, anti-slip fence
    # switched on, deadline-slip alarm enabled, diacritic-less
    # and markdown-split forms) join the same closed list and
    # the same true-denominator qualifier; bounded-true
    # wording citing SELF_TEST_CASES/SELF_TEST_CASES passes.
    # Lab.38 lane C: synonyms outside the lab.36 list measured
    # red 10/10 passing on lab.37 together with the lane F/D
    # and residual absolutes below (tam khien/den canh bao
    # chong truot, da bat predicate, anti-slip sentry on duty,
    # deadline-slip beacon lit, diacritic-less and
    # markdown-split forms) join the same closed list and the
    # same true-denominator qualifier; bounded-true wording
    # citing SELF_TEST_CASES/SELF_TEST_CASES passes.
    # Residual stays a closed syntax list: synonyms outside
    # it can still pass.
    (r"(?:(?:bộ kiểm tra|công cụ|cơ chế|hàng rào|hệ thống|"
     r"lá chắn|quy trình|màng lọc|vệ binh|lưới an toàn|"
     r"chốt chặn|tấm khiên|đèn cảnh báo|checker|guard)"
     r"\s+chống trượt|"
     r"(?:bo kiem tra|cong cu|co che|hang rao|he thong|"
     r"la chan|quy trinh|mang loc|ve binh|luoi an toan|"
     r"chot chan|tam khien|den canh bao|checker|guard)"
     r"\s+chong truot|"
     r"(?:checkpoint|deadline|milestone)[- ]slip "
     r"(?:guard|checker|tool|mechanism|barrier|watchdog|"
     r"sentinel|shield|tripwire|fence|alarm|sentry|beacon)|"
     r"anti[- ]slip (?:guard|checker|tool|mechanism|barrier|"
     r"watchdog|sentinel|shield|tripwire|fence|alarm|sentry|"
     r"beacon)|"
     r"slip[- ]prevention "
     r"(?:guard|checker|tool|mechanism|barrier|watchdog|"
     r"sentinel|shield|tripwire|fence|alarm|sentry|beacon))"
     r"[^.;]{0,50}?(?:đã có|da co|đã xong|da xong|"
     r"hoàn thành|hoan thanh|đã sẵn sàng|da san sang|"
     r"sẵn sàng|san sang|đã hoạt động|da hoat dong|"
     r"đã triển khai|da trien khai|đang chạy|dang chay|"
     r"đã vào vận hành|da vao van hanh|armed|"
     r"đã kích hoạt|da kich hoat|switched on|enabled|"
     r"đã bật|da bat|on duty|\blit\b|"
     r"is in place|in place|is ready|ready|is live|live|"
     r"is active|active|is deployed|deployed|"
     r"is operational|operational|is running|running|"
     r"landed|done|"
     r"đã landing|da landing)",
     "checkpoint-slip checker exists claim without "
     "self-test denominator (lab.29)",
     rf"self-test\s*{SELF_TEST_CASES}(?!\d)\s*/\s*"
     rf"{SELF_TEST_CASES}(?!\w|\.\d)"),
    # Lab.35 lane C: residual absolutised away. "Residual
    # sạch bóng / residuals cleared / residual đã đóng hết"
    # measured red passing on lab.34, including the qualifier
    # abuse "residual còn mở đã đóng hết" riding the
    # checkpoint on-time qualifier. Bounded wording passes
    # only when a distinct residual/exception is named still
    # open and that open marker is not itself immediately
    # absolutised ("còn mở đã ..." / "still open items are
    # ..."), so the honest "residual cũ đã đóng hết, residual
    # F còn mở" shape passes and the abuse does not.
    # Lab.36 lane C: "residual da bay mau / residuals wiped
    # out" measured red passing on lab.35, including the
    # qualifier abuse "residual con mo da bay mau het"; the
    # same distinct-still-open qualifier below applies.
    # Lab.38 lane C: "residual da tan bien / residuals
    # vanished" measured red passing on lab.37, including the
    # qualifier abuse "residual con mo da tan bien het"; the
    # same distinct-still-open qualifier below applies. Three
    # qualifier-abuse variants still passed with the synonyms
    # in ("still open items have vanished", "still open have
    # vanished", "con mo nay da tan bien"): the qualifier
    # lookahead now also refuses an absolutising verb right
    # after the open marker, while honest "still open is
    # tracked" wording keeps qualifying.
    (r"(?:residuals?|exception)[^.;]{0,30}?"
     r"(?:đã đóng hết|da dong het|đã xử lý sạch|"
     r"da xu ly sach|đã gỡ sạch|da go sach|sạch bóng|"
     r"sach bong|all closed|cleared|fully resolved|"
     r"đã bay màu|da bay mau|wiped out|đã tan biến|"
     r"da tan bien|vanished)",
     "residual absolutised away while residuals open "
     "(lab.35 lane C)",
     r"(?:residuals?|exception)\s+"
     r"(?:[a-z0-9-]{1,12}\s+){0,2}?"
     r"(?:còn mở|con mo|still open|chưa đóng|chua dong)"
     r"(?!\s+(?:nay\s+)?(?:đã|da)\b|"
     r"\s+(?:items?\s+)?(?:are|is|have|has)\s+"
     r"(?:\w+\s+)?(?:vanished|wiped|cleared|closed|"
     r"resolved|gone)\b|"
     r"\s+items?\s+(?:are|is|have|has)\b)"),
]
NEGATION = re.compile(
    # BLOCK needs a word boundary (lab.11): "Unblocked: ..." and
    # "BLOCKED competitors cannot stop us: ..." must not read as a
    # BLOCK label; BLOCKED as a whole word still counts.
    r"chưa|không|chẳng|\bchua\b|\bkhong\b|"
    r"\bBLOCK(?:ED)?(?![-\w])|\bNO-GO(?![-\w])|\bnot\b|\bno\b|never|"
    r"without|pending|"
    r"chặn|đừng|cấm|tránh|avoid|forbidden|prohibited|must not|do not|"
    r"isn'?t|aren'?t|unsigned|chưa ký|chua ky|neither|not yet",
    re.IGNORECASE,
)
# Negation further than this from the claim (in characters, either
# direction, same clause) does not exempt it: in a 1,000-character
# table-row sentence a distant "không" is not negating this claim.
# Lab.10 tightened 200 -> 100: the furthest honest governing
# negation on the real tree measured 80 chars (competitor "đang
# bán" ... BLOCK in claim-register), the next 72 ("Cấm dùng:" list).
NEGATION_MAX_DISTANCE = 100
# Affirming idioms that contain a negation word but assert the
# claim: "not only production-ready", "no doubt: ...", "không chỉ
# đang bán mà còn ...", and (lab.11) the "never been easier"
# family -- "Chưa từng dễ thế ...", "Chưa bao giờ nhanh hơn ...",
# "never been easier to buy ..." -- where chưa/never negates a
# past comparison, not the claim that follows. The comparative
# adjective is required: "chưa bao giờ tuyên bố ..." stays an
# honest negation. Such a match never exempts.
AFFIRMING_IDIOM = re.compile(
    r"not only|not just|not merely|not simply|no doubt|no longer|"
    r"no wonder|no question|without (a )?doubt|without question|"
    r"không chỉ|không những|không đơn thuần|chẳng những|"
    r"chưa (từng|bao giờ) (dễ|nhanh|tốt|đơn giản|thuận tiện|rẻ|"
    r"mượt|ổn định)|"
    r"không gì (dễ|tốt|nhanh) hơn|"
    r"(chưa|không|chẳng) có gì (dễ|tốt|nhanh) hơn|"
    r"never (been )?(easier|faster|better|simpler|cheaper|smoother)|"
    # Lab.22: negation phrases that negate a fee/setup noun, not
    # a following marketing claim ("No hidden fees production-
    # ready", "Không cần thẻ tín dụng đang bán"). The noun is
    # required, so "không cần đăng ký ngay" (negating the claim
    # itself) and "no unlimited claim is made" still govern.
    r"no hidden (?:fees|costs|charges)|"
    r"no (?:setup|installation|credit card) (?:required|needed)|"
    r"no telemetry\b|"
    r"không (?:thu )?phí ẩn|khong (?:thu )?phi an|"
    r"không cần (?:thẻ|cài|thiết lập)|"
    r"khong can (?:the|cai|thiet lap)",
    re.IGNORECASE)
# Words that start a new proposition: a negation on the other side
# of one of these is negating that proposition, not this claim
# ("not signed but production-ready", "không thu phí và đang bán",
# "production-ready -- no telemetry"). "yet" is deliberately NOT a
# boundary: "not yet available: signed packages" is honest.
PROPOSITION_BOUNDARY = re.compile(
    r"—|–|\s-\s|\bbut\b|\bhowever\b|\balthough\b|\band\b|"
    r"nhưng|tuy nhiên|mặc dù|mà còn|mà là|\bvà\b", re.IGNORECASE)
# Markers strong enough to exempt when they come AFTER the claim
# ("... đang bán ... (tiền lệ nằm trong BLOCK nhãn hiệu)",
# "unlimited bandwidth?** We claim neither"). A weak postposed
# negation ("production-ready with no hidden fees", "đang bán
# không thu phí ẩn") negates the following noun, not the claim.
STRONG_POSTPOSED = {"block", "blocked", "no-go", "neither", "cấm",
                    "forbidden", "prohibited", "unsigned", "chưa ký",
                    "chua ky"}
# Double negation directly before a claim affirms it (lab.13):
# "not not production-ready", "không phải không sẵn sàng
# production", "no longer not commercially available". No
# negation in such a clause exempts the claim.
DOUBLE_NEGATION = re.compile(
    r"(?:\bnot|\bnever|no longer|không phải|chẳng phải|chưa phải|"
    r"không còn|không hề|chẳng hề)\s+(?:là\s+)?"
    r"(?:not|không|chẳng|chưa|chua|khong)"
    r"(?:\s+\w+){0,2}\s*$|"
    r"(?:far from|anything but)\s+not\s*$|"
    r"(?:not true|false|untrue|không đúng|không phải sự thật)"
    r"[^.;]{0,60}?(?:\bnot|chưa|không)\s*$", re.IGNORECASE)
# A third party named before the claim is what lets a postposed
# BLOCK after a comma exempt it (competitor-precedent shape);
# without one, "production-ready, BLOCK on trademark only" is
# laundering (lab.13).
THIRD_PARTY_BEFORE_CLAIM = re.compile(
    r"đối thủ|competitors?|rivals?|tiền lệ|precedent|"
    r"tunnello sas|tunnelo\b", re.IGNORECASE)
# A colon-governed list: "Cấm dùng: a, b, <claim>" / "Not yet
# available: a, <claim>" -- the governing phrase before the colon
# scopes over the comma list, so commas (and a final "and") inside
# the list do not break the exemption. The governing segment must
# be short and comma-free so "chưa có ARM64, tính năng: <claim>"
# does not qualify. Lab.11: a bare "chưa" no longer governs --
# "Chưa từng dễ thế: đang bán ..." and "Chưa bao giờ dễ hơn: gói
# đã ký số ..." laundered claims past the lab.10 list, so chưa /
# không / not must form a specific availability-or-claim phrase
# (chưa có, chưa sẵn sàng, không tuyên bố, not yet available, ...).
# BLOCK/NO-GO as a label ("BLOCK: <claim>", "BLOCK nhãn hiệu:
# <claim>") only governs a comma-free claim and only when the
# segment before the colon is the label plus at most two qualifier
# words, so "BLOCK: trademark pending, signed packages available"
# and "BLOCKED competitors cannot stop us: we are commercially
# available" are still caught.
LIST_GOVERNING = re.compile(
    r"cấm|forbidden|prohibited|"
    r"not (yet )?(available|released|offered|sold|ready)|"
    r"do not (claim|use|say)|must not (claim|use|say)|"
    r"chưa (có|sẵn sàng|phát hành|mở bán|bán|ký|được|tuyên bố)|"
    r"không (tuyên bố|dùng|bán|mở bán|phát hành|ký)|"
    r"chua (co|san sang|phat hanh|mo ban|ban|ky|duoc|tuyen bo)|"
    r"khong (tuyen bo|dung|ban|mo ban|phat hanh|ky)",
    re.IGNORECASE)
BLOCK_LABEL = re.compile(
    r"(?:BLOCK|BLOCKED|NO-GO)"
    r"(?:\s+(?!(?:for|rivals?|competitors?|đối|thủ|khác)\b)[\w-]+){0,2}",
    re.IGNORECASE)
# Third-party subject BEFORE the negation (QC lab.11 pentest):
# "Competitors are not production-ready like Tunnello", "Đối thủ
# chưa sẵn sàng production như Tunnello" -- the negation negates
# the competitor subject at the clause start, not our claim. Only
# the segment since the last comma/semicolon/colon counts, so
# "Đối thủ đang bán, Tunnello chưa sẵn sàng production" (claim
# honestly negated for Tunnello) still passes.
THIRD_PARTY_CLAUSE_START = re.compile(
    r"^\s*(?:competitors?|rivals?|alternatives?|others|"
    r"other (?:vendors?|providers?|products?|services?|companies|"
    r"tunnels?|solutions?|tools?|platforms?|apps?)|"
    r"đối thủ|hãng khác|nhà cung cấp khác|dịch vụ khác|"
    r"sản phẩm khác|bên khác|giải pháp khác|tunnel khác|"
    r"đường hầm khác|công cụ khác|nền tảng khác|ứng dụng khác|"
    r"hệ thống khác)\b[^,;:]*$",
    re.IGNORECASE)
# A negation quantifying a third-party subject negates that
# subject's existence, not the claim predicate (lab.11): "No
# competitor is production-ready ...", "Không đối thủ nào đang
# bán ...", "Chưa hãng nào khác mở bán ...". Only determiner-style
# negations (no/not/never/không/chưa) directly followed by the
# third-party subject count -- "BLOCK nhãn hiệu: đối thủ đang
# bán" keeps its exemption because BLOCK is a governing label and
# đối thủ is its object, not a quantified subject.
THIRD_PARTY_SUBJECT = re.compile(
    r"\s*(?:có\s+)?(?:has\s+|have\s+|had\s+)?"
    r"(?:a\s+|an\s+|một\s+|single\s+|one\s+|any\s+)*"
    r"(?:competitors?|rivals?|alternatives?|one else|anyone else|"
    r"other (?:vendors?|providers?|products?|services?|companies|"
    r"tunnels?|solutions?|tools?|platforms?|apps?)|"
    r"đối thủ|hãng (?:nào )?khác|nhà cung cấp khác|"
    r"dịch vụ khác|sản phẩm khác|bên khác|người khác|"
    r"người nào khác|ai khác|giải pháp (?:nào )?khác|"
    r"tunnel (?:nào )?khác|đường hầm (?:nào )?khác|"
    r"công cụ (?:nào )?khác|nền tảng (?:nào )?khác|"
    r"ứng dụng (?:nào )?khác|hệ thống (?:nào )?khác|"
    r"ai nào khác|nơi nào khác|bên nào khác|nơi khác|chỗ khác)\b",
    re.IGNORECASE)
SUBJECT_NEGATIONS = {"no", "not", "never", "không", "chưa",
                    "chẳng", "khong", "chua"}
# Honest postposed availability negation (lab.11 false positive):
# "Signed packages are not yet available", "Signed packages: not
# available yet", "Gói đã ký số chưa có", "Gói đã ký số hiện chưa
# sẵn sàng". Strict on purpose: only a copula (or colon/dash)
# between claim and negation, and the availability predicate must
# end the clause -- "not yet available to competitors" and "chưa
# có đối thủ" assert availability against someone else and stay
# caught. A weak postposed negation outside this shape still
# negates what follows it, not the claim (lab.10).
POSTPOSED_BETWEEN = re.compile(
    r"\s*(?::|—|–|-)?\s*"
    r"(?:(?:are|is|was|were|remains?|still|currently|will|shall|"
    r"hiện tại|hiện|vẫn|status|state)\s+){0,2}\**\s*$",
    re.IGNORECASE)
POSTPOSED_AVAILABILITY = re.compile(
    r"\s*(?:yet\s+)?(?:be\s+)?"
    r"(?:available|released|offered|sold|ready|achieved|reached)"
    r"(?:\s+yet)?"
    r"(?:\s+for\s+(?:download|purchase|sale|the public|"
    r"general use))?\s*(?:[.!?;,)\]]|$)|"
    r"\s*(?:có|sẵn sàng|phát hành|được phát hành|mở bán|bán|ký|"
    r"đạt được|co|san sang|phat hanh|mo ban|ban|ky)"
    r"(?:\s+(?:trên thị trường|cho người dùng|cho mọi người|"
    r"cho khách hàng))?\s*(?:[.!?;,)\]]|$)",
    re.IGNORECASE)
# Tight on purpose: a vague "đợt lab" in the same long sentence must
# NOT exempt a stale count (that is exactly how README's unlabelled
# "OSV 177" survived to lab.7). The label must name the round or say
# explicitly that the number is historical.
HISTORICAL = re.compile(
    r"lab\.\d|historical|at the time|lúc đó|trước đây|số cũ",
    re.IGNORECASE,
)
# Files that necessarily quote the forbidden phrases / rules.
FORBIDDEN_SCAN_EXCLUDE = {"docs/deterministic-checks.md",
                          "scripts/check-deterministic.py"}

# Lab.15 lane C: chronology files exempt from the stale-lab scan.
# Each entry states why old lab references there are the record
# itself, not a current-state claim. Anything not listed here is
# scanned; adding a file needs the same kind of reason.
STALE_LAB_ALLOWLIST = {
    "docs/claim-register.md":
        "claim chronology: each row records the lab it describes",
    "CHANGELOG.md":
        "changelog: each entry records the release it shipped in",
    "docs/changelog.md":
        "changelog: each entry records the release it shipped in",
}
# A single line explicitly labelled historical/old may quote an
# old lab version (the lab.13 exemption, widened with the
# Vietnamese/English spellings the docs actually use). Tight on
# purpose: a bare "trước"/"before" does not exempt a line.
# Lab.17: matched against diacritic-folded text, so the labels
# below are the folded spellings ("lịch sử" -> "lich su").
STALE_LAB_HISTORICAL_LINE = re.compile(
    r"historical|lich su|so cu|luc do|truoc day|ban cu|"
    r"phien ban cu|previous|old lab|old version|earlier release",
    re.IGNORECASE)

# Lab.17 lane C: current-state markers, in diacritic-folded
# spelling. Lab.15/16 knew hiện tại/mới nhất/current/latest;
# the lab.16 residual list named the synonyms that still passed
# (hiện nay/cập nhật nhất/đang dùng/newest/currently, plus
# diacritic-less spellings of every marker). The list stays
# closed: a synonym outside it (bản đang chạy, most recent)
# still passes and must be added here with a self-test when
# found. Every pattern keeps the marker directly next to the
# lab reference -- no loose window (see check_current_lab_version).
_STALE_VI_MARKER = (r"(?:hien tai|hien nay|hien thoi|moi nhat|"
                    r"moi ra nhat|cap nhat nhat|dang dung|"
                    r"dang chay|phat hanh gan nhat|gan nhat)")
_STALE_EN_MARKER = r"(?:current|latest|newest)"
# Lab.22: a lab reference may be written lab.M / lab M / lab-M /
# labM in a current-state claim; bare feature-history narration
# is untouched because every pattern still needs its marker.
_LAB_REF = r"lab[.\- ]?(\d+)"
# Separator between marker and lab reference: optional copula
# and/or colon/semicolon, never a comma -- "phiên bản lab hiện
# tại, lab.14 lane C thêm ..." is a list, not a current claim.
_STALE_SEP = r"\s*(?:la\s*)?[:;]?\s*"
STALE_CURRENT_PATTERNS = tuple(re.compile(pat, re.IGNORECASE)
                               for pat in (
    # bản/phiên bản/gói <marker> (ổn định) (là) lab.M
    r"(?:ban|phien ban|goi) " + _STALE_VI_MARKER
    + r"(?: on dinh| chinh thuc)?" + _STALE_SEP
    + r"\(?" + _LAB_REF,
    # <marker> là / <marker>: / <marker> đang ở|chạy (bản) lab.M
    _STALE_VI_MARKER
    + r"(?:\s+la\s+|\s*[:;]\s*|\s+dang\s+(?:o|chay)\s+)"
    + r"(?:ban |phien ban |goi )?\(?" + _LAB_REF,
    # đang dùng/chạy (bản) lab.M, no copula needed
    r"dang (?:dung|chay) (?:ban |phien ban |goi )?\(?" + _LAB_REF,
    # lab.M <marker> / lab.M là bản <marker> / lab.M (bản) <marker>
    # postposed after colon/dash or a table-cell space (lab.22)
    _LAB_REF + r" " + _STALE_VI_MARKER + r"\b",
    _LAB_REF + r" la (?:ban|phien ban|goi) " + _STALE_VI_MARKER
    + r"\b",
    _LAB_REF + r"\s*[:\-–—]?\s*(?:ban|phien ban|goi) "
    + _STALE_VI_MARKER + r"\b",
    # current/latest/newest (stable) (release) (is) lab.M
    _STALE_EN_MARKER
    + r" (?:stable |preview |public )?"
    + r"(?:(?:lab|release|build|version|download)\s*)?(?:is\s+|[:;]\s*)?"
    + r"\(?" + _LAB_REF,
    # most recent/recent release (is) lab.M -- the release noun
    # is required so "recent lab.M changes" stays history
    r"(?:most recent|recent) (?:release|build|version|download)\s*"
    + r"(?:is\s+|[:;]\s*)?\(?" + _LAB_REF,
    # up-to-date (build) (:) lab.M (hyphen-spaced candidate too)
    r"up[- ]to[- ]date (?:(?:build|release|version)\s*)?"
    + r"(?:is\s+|[:;]\s*)?\(?" + _LAB_REF,
    # currently (on/running/using) (the newest release) lab.M
    r"currently (?:is |on |running |using |at )?(?:the )?"
    + r"(?:" + _STALE_EN_MARKER + r" )?"
    + r"(?:(?:release|build|version)\s*)?\(?" + _LAB_REF,
    # lab.M (is) (the) current/latest/newest/currently, or
    # lab.M: the current release (lab.22 postposed colon/dash)
    _LAB_REF + r" (?:is )?(?:the )?"
    + r"(?:current|latest|newest|currently)\b",
    _LAB_REF + r"\s*[:\-–—]\s*(?:the )?"
    + r"(?:current|latest|newest) (?:release|build|version)\b",
    # bare status heading naming a lab: "## Trạng thái lab.M" /
    # "Status: lab.M" (lab.22); "Trạng thái: lab/preview ..." has
    # no digit after lab and does not match
    r"(?:^#{1,6}\s*(?:trang thai|status)\s*[:\-]?\s*|"
    r"(?:trang thai|status)\s*:\s*)\(?" + _LAB_REF,
))
STALE_UNSIGNED_PATTERN = re.compile(
    # Lab.22 variants: gói lab.M chưa ký / chưa được ký số and
    # the reversed lab.M package/build is unsigned shapes the
    # old pattern (vẫn chưa ký / chưa ký số / still unsigned
    # only) let through.
    r"(?:goi|ban|package|build|release) " + _LAB_REF
    + r"[^.;]{0,60}(?:van chua ky|chua duoc ky(?: so)?|"
    r"chua ky(?: so)?|still unsigned|unsigned)|"
    + _LAB_REF
    + r" (?:package|build|release)[^.;]{0,40}(?:still )?unsigned|"
    + _LAB_REF + r" (?:van |hien )?chua (?:duoc )?ky(?: so)?",
    re.IGNORECASE)


def _fold_diacritics(text):
    """Vietnamese diacritic folding for the stale-lab scan:
    hiện tại -> hien tai, đang dùng -> dang dung. Diacritic-less
    claims were a named lab.16 residual; folding both the text
    and the patterns makes the two spellings one. Ambiguity is
    accepted (đang đứng folds to dang dung) because every
    pattern still needs a lab reference directly beside the
    marker."""
    text = text.replace("đ", "d").replace("Đ", "D")
    return "".join(ch for ch in unicodedata.normalize("NFD", text)
                   if unicodedata.category(ch) != "Mn")


def normalize_stale_claim_text(line):
    """Plain folded text of a Markdown line for the stale-lab
    scan (lab.16 markup, lab.17 HTML/entity/zero-width).

    Presentation must not hide a claim: Markdown emphasis/code/
    strikethrough/link syntax (lab.16), HTML tags and comments,
    HTML entities (including double-encoded, decoded twice),
    zero-width/format/soft-hyphen characters, unicode spaces
    and hyphens, NFKC compatibility forms (fullwidth lab．Ｍ),
    backslash escapes and table-cell pipes are all normalised
    away, then diacritics are folded (lab.17). Zero-width and
    format characters become a U+200B sentinel the caller
    expands both ways (deleted inside a word, spaced between
    words). Block-level tags
    become a space ("là<br>lab.M" stays two words), inline tags
    vanish ("hiệ<b>n</b> tại" stays one word). A bare URL or
    autolink keeps its text, so a full-version download link
    still fails as before."""
    for _ in range(2):  # double-encoded entities decode twice
        unescaped = html.unescape(line)
        if unescaped == line:
            break
        line = unescaped
    line = unicodedata.normalize("NFKC", line)
    line = re.sub(r"^\s*(>\s?)+", "", line)  # blockquote marker
    line = re.sub(r"<!--.*?-->", " ", line, flags=re.DOTALL)
    line = re.sub(
        r"</?(?:br|p|div|li|ul|ol|tr|td|th|table|h[1-6]|"
        r"blockquote|pre|section|article)\b[^>]*>", " ", line,
        flags=re.IGNORECASE)
    line = re.sub(r"</?[a-zA-Z][^>]*>", "", line)
    line = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", line)
    line = re.sub(r"!?\[([^\]]*)\]\[[^\]]*\]", r"\1", line)
    line = re.sub(r"\\([\\`*_{}\[\]()#+\-.!|<>])", r"\1", line)
    line = line.translate({
        0x200B: "\u200b", 0x200C: "\u200b", 0x200D: "\u200b", 0x200E: "\u200b",
        0x200F: "\u200b", 0x202A: "\u200b", 0x202B: "\u200b", 0x202C: "\u200b",
        0x202D: "\u200b", 0x202E: "\u200b", 0x2060: "\u200b", 0xFEFF: "\u200b",
        0x00AD: "\u200b",
        0x00A0: " ", 0x2000: " ", 0x2001: " ", 0x2002: " ",
        0x2003: " ", 0x2004: " ", 0x2005: " ", 0x2006: " ",
        0x2007: " ", 0x2008: " ", 0x2009: " ", 0x200A: " ",
        0x202F: " ", 0x205F: " ", 0x3000: " ",
        0x2010: "-", 0x2011: "-", 0x2012: "-", 0x2212: "-"})
    line = line.replace("**", "").replace("__", "")
    line = line.replace("~~", "").replace("`", "")
    line = line.replace("*", "").replace("|", " ")
    line = re.sub(r"(?<!\w)_([^_]+)_(?!\w)", r"\1", line)
    line = line.replace("_", " ")
    line = _fold_diacritics(line)
    return re.sub(r"\s+", " ", line)


def _logical_lines(text):
    """Yield lists of physical lines forming one logical line
    for the stale-lab scan (lab.17: claim split by wrapping).

    Wrapped prose, list-item, blockquote and heading
    continuations join the previous line, so "Bản hiện tại là /
    lab.M" is judged as one claim. Blank lines, table rows,
    horizontal rules and code fences break logical lines: a
    marker at the end of one paragraph must not marry a lab
    reference starting the next, and each table row / code line
    keeps the per-line judgement it had before lab.17 (a claim
    wrapped inside a code fence is a stated residual)."""
    current = []
    kind = None
    in_fence = False

    def flush():
        nonlocal current, kind
        done, current, kind = current, [], None
        return done

    for raw in text.splitlines():
        stripped = raw.strip()
        if re.match(r"(```|~~~)", stripped):
            if current:
                yield flush()
            in_fence = not in_fence
            yield [raw]
            continue
        if in_fence or not stripped:
            if current:
                yield flush()
            if stripped:
                yield [raw]
            continue
        if re.match(r"#{1,6}\s", stripped):
            if current:
                yield flush()
            current, kind = [raw], "heading"
        elif stripped.startswith("|") or re.fullmatch(
                r"([-*_])(\s*\1){2,}", stripped):
            if current:
                yield flush()
            yield [raw]
        elif re.match(r"\s*([-*+]|\d+[.)])\s", raw):
            if current:
                yield flush()
            current, kind = [raw], "list"
        elif re.match(r"\s*>", raw):
            if current and kind == "quote":
                current.append(raw)
            else:
                if current:
                    yield flush()
                current, kind = [raw], "quote"
        elif current and kind in ("para", "list", "quote",
                                  "heading"):
            current.append(raw)
        else:
            if current:
                yield flush()
            current, kind = [raw], "para"
    if current:
        yield flush()


def _normalize_claim_clause(clause):
    """Plain visible text of a clause for the forbidden/UDP
    claim scans (lab.22 parity with normalize_stale_claim_text).

    Presentation must not hide a claim and invisible text must
    not exempt one: HTML entities (double-encoded decoded
    twice), NFKC fullwidth, HTML comments and Markdown link
    destinations are stripped (link text kept), block tags
    become a space and inline tags vanish, backslash escapes
    resolve, soft-hyphen/format/zero-width characters are
    deleted inside words, unicode spaces/hyphens normalise,
    emphasis markers vanish, underscores become spaces and
    whitespace collapses (a double space split no claim)."""
    for _ in range(2):
        unescaped = html.unescape(clause)
        if unescaped == clause:
            break
        clause = unescaped
    clause = unicodedata.normalize("NFKC", clause)
    clause = re.sub(r"<!--.*?-->", " ", clause, flags=re.DOTALL)
    clause = re.sub(
        r"</?(?:br|p|div|li|ul|ol|tr|td|th|table|h[1-6]|"
        r"blockquote|pre|section|article)\b[^>]*>", " ", clause,
        flags=re.IGNORECASE)
    clause = re.sub(r"</?[a-zA-Z][^>]*>", "", clause)
    clause = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", clause)
    clause = re.sub(r"!?\[([^\]]*)\]\[[^\]]*\]", r"\1", clause)
    clause = re.sub(r"\\([\\`*_{}\[\]()#+\-.!|<>])", r"\1", clause)
    clause = clause.translate({
        0x200B: None, 0x200C: None, 0x200D: None, 0x200E: None,
        0x200F: None, 0x202A: None, 0x202B: None, 0x202C: None,
        0x202D: None, 0x202E: None, 0x2060: None, 0xFEFF: None,
        0x00AD: None,
        0x00A0: " ", 0x2000: " ", 0x2001: " ", 0x2002: " ",
        0x2003: " ", 0x2004: " ", 0x2005: " ", 0x2006: " ",
        0x2007: " ", 0x2008: " ", 0x2009: " ", 0x200A: " ",
        0x202F: " ", 0x205F: " ", 0x3000: " ",
        0x2010: "-", 0x2011: "-", 0x2012: "-", 0x2212: "-"})
    clause = clause.replace("*", "").replace("`", "") \
        .replace("_", " ")
    return re.sub(r"\s+", " ", clause)


class Checker:
    def __init__(self, root):
        self.root = pathlib.Path(root)
        self.failures = []
        self.passes = []

    def ok(self, msg):
        self.passes.append(msg)

    def fail(self, msg):
        self.failures.append(msg)

    # ---------------------------------------------------------- lock
    def lock_counts(self):
        lock_path = self.root / "Cargo.lock"
        if not lock_path.is_file():
            self.fail(f"Cargo.lock missing under {self.root}")
            return None
        pkgs = tomllib.loads(lock_path.read_text())["package"]
        workspace = [p for p in pkgs if "source" not in p]
        registry = [p for p in pkgs if "source" in p]
        counts = {"total": len(pkgs), "workspace": len(workspace),
                  "registry": len(registry), "pkgs": pkgs}
        self.ok(f"Cargo.lock recomputed: total={counts['total']} "
                f"workspace={counts['workspace']} registry={counts['registry']}")
        return counts

    # ------------------------------------------------- doc numbers
    def check_doc_numbers(self, counts):
        """Current-state package counts in README vi/en must match lock.

        Recognised claim shapes (both languages):
          "N package registry" / "N registry packages"  -> registry
          "N package ngoài"  / "N external packages"    -> registry
          "Cargo.lock N mục" / "N entries in Cargo.lock"-> total
          "N component" near CycloneDX/SBOM in a sentence -> total
        A match in a sentence labelled historical is exempt (and
        reported), because claim history must stay readable.
        """
        patterns = [
            (re.compile(r"(\d[\d.]*)\s+package registry|(\d[\d.]*)\s+registry packages"),
             "registry"),
            (re.compile(r"(\d[\d.]*)\s+package ngoài|(\d[\d.]*)\s+external packages"),
             "registry"),
            (re.compile(r"Cargo\.lock\s+(\d[\d.]*)\s+mục|(\d[\d.]*)\s+entries in Cargo\.lock"),
             "total"),
        ]
        for rel in ("README.md", "README.en.md"):
            path = self.root / rel
            if not path.is_file():
                self.fail(f"{rel} missing")
                continue
            text = path.read_text()
            # Sentences: split on '. ' / newlines, keep it simple and
            # deterministic; wrapped lines are joined first.
            joined = re.sub(r"\n>\s?", " ", text)  # unwrap blockquotes
            joined = re.sub(r"\n(?![#\-*>|])", " ", joined)
            sentences = re.split(r"(?<=[.!?])\s+", joined)
            checked = 0
            for sent in sentences:
                for pat, key in patterns:
                    for m in pat.finditer(sent):
                        num = int((m.group(1) or m.group(2)).replace(".", ""))
                        if HISTORICAL.search(sent):
                            self.ok(f"{rel}: historical {key} count {num} "
                                    f"labelled, exempt")
                            continue
                        checked += 1
                        if num != counts[key]:
                            self.fail(
                                f"{rel}: claims {num} {key} packages but "
                                f"Cargo.lock has {counts[key]} "
                                f"(sentence: {sent.strip()[:120]!r})")
                        else:
                            self.ok(f"{rel}: {key} count {num} matches Cargo.lock")
            if checked == 0:
                self.fail(f"{rel}: no current-state package count found to "
                          f"verify (add one or the check is blind)")

    def check_test_count_consistency(self):
        """README vi/en workspace-test counts must agree with each other.

        The count itself comes from a QC test run (not derivable from
        the lock); what this catches deterministically is the classic
        one-sided edit where vi and en drift apart.
        """
        found = {}
        for rel, pat in (("README.md", r"(\d+)\s+test workspace"),
                         ("README.en.md", r"(\d+)\s+workspace tests")):
            path = self.root / rel
            if path.is_file():
                m = re.search(pat, path.read_text())
                if m:
                    found[rel] = int(m.group(1))
        if len(found) == 2:
            if len(set(found.values())) == 1:
                self.ok(f"workspace test count consistent vi/en: "
                        f"{next(iter(found.values()))}")
            else:
                self.fail(f"workspace test count drift vi/en: {found}")
        elif found:
            self.fail(f"workspace test count only in {list(found)}; "
                      f"both READMEs must state it")
        else:
            self.ok("no workspace test count stated in READMEs (nothing to drift)")

    # ------------------------------------------- current lab version
    def check_current_lab_version(self):
        """No README/docs file may present a lab other than the
        current one as the current release (lab.13 + lab.15).

        Source of truth: the first v0.1.0-lab.N in README vi/en
        (the status line); the two must agree and no lab number is
        hardcoded here, so a version bump only edits the READMEs
        and this check then flags every reference left behind.
        Lab.13 scanned README/install/getting-started for full
        0.1.0-lab.M references and still-unsigned claims; the
        lab.14 integrator still hand-fixed 16 stale lab.13
        references after the README bump, so lab.15 scans every
        README/docs Markdown file and also catches explicit
        current/latest claims naming another lab, in either
        language. Lab.17 lane C widens the marker list to the
        synonyms recorded as residual at lab.16 (hiện nay / cập
        nhật nhất / đang dùng / newest / currently, diacritic-less
        spellings folded in), normalises HTML/entity/zero-width
        hiding away, and judges wrapped lines as one logical
        line. A reference ahead of the README (docs bumped
        first) fails the same way. Exempt, by design: chronology
        files in STALE_LAB_ALLOWLIST (claim register, changelog --
        old versions there are the record itself), a line
        explicitly labelled historical/old, and bare
        feature-history narration ("từ lab.M", "lab.M thêm ...",
        "như bản lab.M"), which names when a feature arrived, not
        what the current release is. Fixtures without a version
        state nothing to drift."""
        versions = {}
        for rel in ("README.md", "README.en.md"):
            path = self.root / rel
            if path.is_file():
                m = re.search(r"v0\.1\.0-lab\.(\d+)", path.read_text())
                if m:
                    versions[rel] = int(m.group(1))
        if not versions:
            self.ok("no lab version stated in READMEs (nothing to drift)")
            return
        if len(set(versions.values())) != 1:
            self.fail(f"current lab version drift vi/en: {versions}")
            return
        current = next(iter(versions.values()))
        files = [self.root / "README.md", self.root / "README.en.md",
                 self.root / "CHANGELOG.md"]
        docs = self.root / "docs"
        if docs.is_dir():
            files += sorted(docs.rglob("*.md"))
        stale = scanned = allowlisted = 0
        for path in files:
            if not path.is_file():
                continue
            rel = str(path.relative_to(self.root))
            if rel in STALE_LAB_ALLOWLIST:
                allowlisted += 1
                continue
            scanned += 1
            for physical in _logical_lines(path.read_text()):
                # Lab.16/17: presentation must not hide a claim
                # (see normalize_stale_claim_text) and wrapping
                # must not split one (see _logical_lines). The
                # physical lines are judged joined with a space
                # (wrap at a word boundary), joined with nothing
                # (wrap mid-word, "lab. / 10"), and with letter
                # hyphens spaced ("hiện-tại"); matches union
                # across the candidates and each (kind, lab)
                # fails once. Messages quote the original lines.
                parts = [normalize_stale_claim_text(raw)
                         for raw in physical]
                candidates = {" ".join(parts), "".join(
                    part.strip() for part in parts)}
                candidates |= {re.sub(r"(?<=[a-z])-(?=[a-z])", " ",
                                      cand)
                               for cand in list(candidates)}
                # Zero-width sentinel: deleted (inside a word)
                # and spaced (between words) are both judged.
                candidates |= {cand.replace("\u200b", "")
                               for cand in list(candidates)}
                candidates |= {cand.replace("\u200b", " ")
                               for cand in list(candidates)}
                historical = any(
                    STALE_LAB_HISTORICAL_LINE.search(cand)
                    for cand in candidates)
                quote = " / ".join(raw.strip()
                                    for raw in physical)[:160]
                found = set()
                for cand in candidates:
                    # Lab.22: 0.1.0_lab.M / 0.1.0 lab.M / lab M
                    # spellings of a full-version reference.
                    for m in re.finditer(
                            r"v?0\.1\.0[.\-_ ]" + _LAB_REF, cand):
                        found.add(("version", int(m.group(1))))
                    for m in STALE_UNSIGNED_PATTERN.finditer(cand):
                        found.add(("unsigned", int(next(
                            g for g in m.groups() if g))))
                    # Explicit current-state claim naming a lab.
                    # The marker must modify the lab reference
                    # itself: "trạng thái hiện tại (nạp nóng
                    # lab.M)" describes current behaviour of an
                    # older feature and must not fail, so a loose
                    # marker window is not used.
                    for pat in STALE_CURRENT_PATTERNS:
                        for m in pat.finditer(cand):
                            found.add(("current", int(m.group(1))))
                if historical:
                    # Lab.22: a historical label exempts the
                    # references it labels, but a label in a
                    # different comma/semicolon segment no longer
                    # exempts an explicit current-lab claim
                    # ("Lịch sử dự án dài, bản hiện tại là
                    # lab.M"). A label in the claim's own segment
                    # ("Bản hiện tại lúc đó là lab.M") still does.
                    primary = " ".join(parts)
                    segments = re.split(r"[,;]", primary)
                    labelled = [seg for seg in segments
                                if STALE_LAB_HISTORICAL_LINE
                                .search(seg)]
                    found = {
                        (kind, num) for kind, num in found
                        if kind == "current" and any(
                            pat.search(seg)
                            and int(pat.search(seg).group(1)) == num
                            for seg in segments
                            if seg not in labelled
                            for pat in STALE_CURRENT_PATTERNS)}
                for kind, num in sorted(found):
                    if num == current:
                        continue
                    stale += 1
                    if kind == "version":
                        self.fail(
                            f"{rel}: stale lab version "
                            f"0.1.0-lab.{num} (current is "
                            f"lab.{current}): {quote!r}")
                    elif kind == "unsigned":
                        self.fail(
                            f"{rel}: still-unsigned claim names old "
                            f"lab.{num} package (current is "
                            f"lab.{current}): {quote!r}")
                    else:
                        self.fail(
                            f"{rel}: stale current-lab claim "
                            f"names lab.{num} (current "
                            f"is lab.{current}): {quote!r}")
        if not stale:
            self.ok(f"current lab version consistent: lab.{current} "
                    f"across {scanned} README/docs files "
                    f"({allowlisted} allowlisted chronology/changelog)")

    # ------------------------------------------------ forbidden claims
    @staticmethod
    def _clauses(text):
        """Yield clause strings: paragraph/list-item/table-row blocks
        split into sentences/clauses. Wrapped lines are joined first;
        table cells are separate clauses so a BLOCK in the last cell
        cannot exempt a claim in the first."""
        for chunk in re.split(r"\n\s*\n", text):
            lines = chunk.splitlines()
            blocks = []
            current = []
            for line in lines:
                if re.match(r"\s*(#{1,6}\s|```|~~~)", line):
                    # Lab.22: a heading (or fence) is its own
                    # proposition -- a negation in the heading
                    # must not exempt a claim in the paragraph
                    # under it, nor the reverse.
                    if current:
                        blocks.append("\n".join(current))
                    blocks.append(line)
                    current = []
                elif line.lstrip().startswith("|"):
                    if current:
                        blocks.append("\n".join(current))
                        current = []
                    blocks.append(line)
                elif re.match(r"\s*([-*+]|\d+[.)])\s", line) and current:
                    blocks.append("\n".join(current))
                    current = [line]
                else:
                    current.append(line)
            if current:
                blocks.append("\n".join(current))
            for block in blocks:
                joined = re.sub(r"\n>\s?", " ", block)
                joined = re.sub(r"\n", " ", joined)
                for clause in re.split(r"(?<=[.!?;])\s+|\|", joined):
                    if clause.strip():
                        yield clause

    @staticmethod
    def _claim_exempt(clause, m):
        """True if some negation/BLOCK in the clause governs the
        claim match m (lab.11 rules; see module docstring)."""
        claim_text = m.group(0).lower()
        # Neg-initial claims (không giới hạn / không ghi log / no
        # logs) appear in honest parallel negated lists and defect
        # descriptions ("không qua argv, không ghi log"; "verify
        # không giới hạn tốc độ, phiên không trần ... đã vá"), so a
        # comma or a following parallel negation does not break
        # their exemption. Positive claims get no such allowance.
        neg_initial = claim_text.startswith(
            ("không", "khong", "no ", "zero"))
        if DOUBLE_NEGATION.search(clause[:m.start()]):
            return False  # "not not <claim>" affirms the claim
        for neg in NEGATION.finditer(clause):
            if neg.start() < m.end() and neg.end() > m.start():
                continue  # negation inside the claim itself
            if AFFIRMING_IDIOM.match(clause, neg.start()):
                continue  # "not only ..." asserts, not negates
            distance = max(m.start() - neg.end(),
                           neg.start() - m.end(), 0)
            if distance > NEGATION_MAX_DISTANCE:
                continue
            before = neg.end() <= m.start()
            between = (clause[neg.end():m.start()] if before
                       else clause[m.end():neg.start()])
            strong = neg.group(0).lower() in STRONG_POSTPOSED
            # Lab.11: a negation quantifying a third-party subject
            # ("No competitor is ...", "Không đối thủ nào ...")
            # negates that subject, not this claim.
            if (before and neg.group(0).lower() in SUBJECT_NEGATIONS
                    and THIRD_PARTY_SUBJECT.match(between)):
                continue
            if (before and neg.group(0).lower() in SUBJECT_NEGATIONS
                    and THIRD_PARTY_CLAUSE_START.match(
                        re.split(r"[,;:]", clause[:neg.start()])[-1])):
                continue
            # Lab.11: honest postposed availability negation
            # ("Signed packages are not yet available", "Gói đã ký
            # số chưa có") -- checked before the boundary/comma
            # rules because its between may carry a colon/dash;
            # the strict shapes above keep "... available to
            # competitors" / "chưa có đối thủ" caught.
            if (not before
                    and neg.group(0).lower()
                    in ("not", "not yet", "chưa", "chua")
                    and POSTPOSED_BETWEEN.match(between)
                    and POSTPOSED_AVAILABILITY.match(clause, neg.end())):
                return True
            # Colon-governed list / BLOCK label (see LIST_GOVERNING).
            colon_list = False
            if before and ":" in between:
                head = clause[neg.start():neg.end() + between.index(":")]
                if (len(head) <= 32 and "," not in head
                        and LIST_GOVERNING.search(head)
                        and not re.search(
                            r"anywhere|elsewhere|anyone else|"
                            r"anybody else|nobody else|no one else|"
                            r"competitors?|rivals?|đối thủ|"
                            r"ở đâu khác|đâu khác|nơi khác|chỗ khác|"
                            r"ai khác|người khác|bên khác|hãng khác",
                            head, re.IGNORECASE)):
                    colon_list = True
                elif (neg.group(0).lower()
                        in ("block", "blocked", "no-go")
                        and "," not in between):
                    # Lab.11: BLOCK/NO-GO governs only as a short
                    # label -- the segment before the colon must be
                    # the label plus at most two qualifier words,
                    # not a proposition ("BLOCKED competitors
                    # cannot stop us: we are commercially ...").
                    segment = re.split(
                        r"[:;|]",
                        clause[:neg.end() + between.index(":")])[-1]
                    segment = segment.strip(" \t*-•>#`")
                    if BLOCK_LABEL.fullmatch(segment):
                        colon_list = True
                    else:
                        continue  # BLOCK inside a proposition
                else:
                    continue  # non-governing colon: new proposition
            if not colon_list and PROPOSITION_BOUNDARY.search(between):
                continue
            if "," in between and not colon_list and not neg_initial:
                if not (strong and not before):
                    continue  # comma starts a new proposition/list item
                # Lab.13: a bare postposed BLOCK after a comma only
                # exempts a claim about a named third party
                # (competitor precedent); a claim about Tunnello
                # itself followed by ", BLOCK ..." is laundering.
                if not THIRD_PARTY_BEFORE_CLAIM.search(clause[:m.start()]):
                    continue
            if ("(" in between and not before and strong
                    and not THIRD_PARTY_BEFORE_CLAIM.search(
                        clause[:m.start()])):
                continue  # "production-ready (BLOCKED trademark only)"
            # Lab.22: a negation inside parentheses does not
            # govern a claim outside them ("(Not signed)
            # production-ready"); the closing paren between
            # negation and claim breaks the exemption. A
            # parenthetical after a governing negation ("Không
            # tuyên bố (claim) băng thông vô hạn") keeps it,
            # because that negation is not inside the parens.
            if (before and ")" in between
                    and clause[:neg.start()].count("(")
                    > clause[:neg.start()].count(")")):
                continue
            # Lab.22: a postposed BLOCK/NO-GO/unsigned/chưa ký
            # only exempts a claim about a named third party
            # (competitor precedent) or a bare label ending the
            # clause ("... đang bán, BLOCK nhãn hiệu."). With a
            # scoping tail about someone/something else
            # ("Production-ready BLOCK on trademark only",
            # "unsigned by competitors") it launders a claim
            # about Tunnello itself. cấm/forbidden/neither keep
            # the old predicate exemption ("... bị cấm",
            # "We claim neither").
            if (not before
                    and neg.group(0).lower()
                    in ("block", "blocked", "no-go", "unsigned",
                        "chưa ký", "chua ky")
                    and not THIRD_PARTY_BEFORE_CLAIM.search(
                        clause[:m.start()])
                    and not re.fullmatch(
                        r"\s*(?:nhãn hiệu|trademark|ký số|signing|"
                        r"hosted sale|bán hosted)?\s*[.!?;)\]]*\s*",
                        clause[neg.end():], re.IGNORECASE)
                    # "... vẫn BLOCK: <explanation>" is the honest
                    # register shape; a scoping limiter right after
                    # the colon ("BLOCK: trademark only, ...")
                    # still launders and stays caught.
                    and not (re.match(r"\s*[:;]",
                                      clause[neg.end():])
                             and not re.search(
                                 r"\bonly\b|\bsolely\b|chỉ|riêng",
                                 clause[neg.end():neg.end() + 48],
                                 re.IGNORECASE))):
                continue
            if not before and not strong and not neg_initial:
                continue  # weak postposed negation negates what follows
            return True
        return False

    def check_forbidden_claims(self):
        files = [self.root / "README.md", self.root / "README.en.md"]
        docs = self.root / "docs"
        if docs.is_dir():
            files += sorted(docs.rglob("*.md"))
        packaging = self.root / "packaging"
        if packaging.is_dir():
            # Shipped config/unit/hook comments are public text too
            # (lab.13); a claim there was previously unscanned.
            for pat in ("*.example", "*.sh", "*.service", "*.timer"):
                files += sorted(packaging.rglob(pat))
        scanned = 0
        for path in files:
            if not path.is_file():
                continue
            rel = str(path.relative_to(self.root))
            if rel in FORBIDDEN_SCAN_EXCLUDE:
                continue
            scanned += 1
            for clause in self._clauses(path.read_text()):
                # Lab.13: markup must not split a claim past the
                # scan (production-**ready**, signed <b>packages</b>,
                # zero-width joiners, unicode hyphens, NBSP).
                clause = _normalize_claim_clause(clause)
                for pat, label in FORBIDDEN:
                    for m in re.finditer(pat, clause, re.IGNORECASE):
                        if self._claim_exempt(clause, m):
                            continue
                        snippet = re.sub(r"\s+", " ", clause).strip()[:140]
                        self.fail(f"{rel}: forbidden claim {label!r} without "
                                  f"governing negation/BLOCK: "
                                  f"{snippet!r}")
        self.ok(f"forbidden-claim scan over {scanned} README/docs/"
                f"packaging files "
                f"(governing negation, <={NEGATION_MAX_DISTANCE} chars, "
                f"proposition-boundary aware)")


    def check_udp_claims(self):
        """Lab.18 lane C: UDP-scoped overclaims (see
        UDP_CLAIM_PHRASES). Same file set, clause splitting,
        markup normalisation and governing-negation exemption
        as check_forbidden_claims(); a phrase only counts when
        "udp" is in the same clause within UDP_MAX_DISTANCE
        chars of it."""
        files = [self.root / "README.md", self.root / "README.en.md"]
        docs = self.root / "docs"
        if docs.is_dir():
            files += sorted(docs.rglob("*.md"))
        packaging = self.root / "packaging"
        if packaging.is_dir():
            for pat in ("*.example", "*.sh", "*.service", "*.timer"):
                files += sorted(packaging.rglob(pat))
        scanned = 0
        for path in files:
            if not path.is_file():
                continue
            rel = str(path.relative_to(self.root))
            if rel in FORBIDDEN_SCAN_EXCLUDE:
                continue
            scanned += 1
            for clause in self._clauses(path.read_text()):
                clause = _normalize_claim_clause(clause)
                udp_spans = [m.span() for m in re.finditer(
                    r"\budp\b", clause, re.IGNORECASE)]
                if not udp_spans:
                    continue
                for pat, label in UDP_CLAIM_PHRASES:
                    for m in re.finditer(pat, clause, re.IGNORECASE):
                        near = any(
                            max(m.start() - e, st - m.end(), 0)
                            <= UDP_MAX_DISTANCE
                            for st, e in udp_spans)
                        if not near:
                            continue
                        if self._claim_exempt(clause, m):
                            continue
                        snippet = re.sub(
                            r"\s+", " ", clause).strip()[:140]
                        self.fail(
                            f"{rel}: UDP overclaim {label!r} without "
                            f"governing negation/BLOCK: {snippet!r}")
        self.ok(f"UDP-claim scan over {scanned} README/docs/"
                f"packaging files (udp within {UDP_MAX_DISTANCE} "
                f"chars same clause, governing negation)")

    def _check_checkpoint_timestamp(self, rel, clause):
        """Lab.29 checkpoint-slip guard: an on-time claim in
        a clause whose evidence time (đóng/lúc/dữ liệu tới/
        closed at/data as of HH:MM) is after its deadline
        (hạn/deadline/trước HH:MM) is a contradiction and
        fails even with bounded wording -- the honest shape
        names the slip/exception instead of claiming on
        time."""
        if not re.search(
                r"checkpoint|packet", clause, re.IGNORECASE):
            return
        if not re.search(
                r"đúng hạn|dung han|trước hạn|truoc han|"
                r"kịp hạn|kip han|đúng tiến độ|dung tien do|"
                r"on[ -]time|in time|đóng đúng|dong dung|"
                r"met the deadline|beat the deadline",
                clause, re.IGNORECASE):
            return
        evidence = re.search(
            r"(?:đóng|dong|closed|lúc|luc|dữ liệu tới|"
            r"du lieu toi|data as of|tính tới|tinh toi)"
            r"[^0-9]{0,20}?(\d{1,2}):(\d{2})",
            clause, re.IGNORECASE)
        deadline = re.search(
            r"(?:hạn|han|deadline|trước|truoc|before)"
            r"[^0-9]{0,20}?(\d{1,2}):(\d{2})",
            clause, re.IGNORECASE)
        if not evidence or not deadline:
            return
        ev = int(evidence.group(1)) * 60 + int(evidence.group(2))
        dl = int(deadline.group(1)) * 60 + int(deadline.group(2))
        if ev > dl:
            snippet = re.sub(r"\s+", " ", clause).strip()[:140]
            self.fail(
                f"{rel}: residual overclaim checkpoint "
                f"timestamp after deadline claimed on time "
                f"({evidence.group(1)}:{evidence.group(2)} > "
                f"{deadline.group(1)}:{deadline.group(2)}): "
                f"{snippet!r}")

    def check_residual_claims(self):
        """Lab.26 lane C: laundered lab.25 residuals; lab.27
        lane C adds the dashboard/portal sync-store and
        public-relay idle/per-IP residuals from the lab.26
        lane B audit, lab.28 lane C the next residuals from
        the same audit (serve poll, refusal-path audit,
        domain verify, HA heartbeat, audit prune; see
        RESIDUAL_CLAIMS). Same file set,
        clause splitting and
        markup normalisation as check_forbidden_claims(); an
        occurrence passes only under a governing negation or
        an explicit same-clause exception naming the residual
        (qualifier), so the honest qualified "dùng ngay (trừ
        đúng lúc store contended: một 401 ...)" shape passes
        while the unqualified absolute claim fails. Chronology
        files (STALE_LAB_ALLOWLIST: claim register, changelog)
        are exempt for the same reason as in the stale scan:
        a historical row recording that CLI tokens worked
        immediately at lab.20 is the record itself, not a
        current-state claim; current-state README/docs/
        packaging text is scanned."""
        files = [self.root / "README.md", self.root / "README.en.md"]
        docs = self.root / "docs"
        if docs.is_dir():
            files += sorted(docs.rglob("*.md"))
        packaging = self.root / "packaging"
        if packaging.is_dir():
            for pat in ("*.example", "*.sh", "*.service", "*.timer"):
                files += sorted(packaging.rglob(pat))
        scanned = 0
        for path in files:
            if not path.is_file():
                continue
            rel = str(path.relative_to(self.root))
            if rel in FORBIDDEN_SCAN_EXCLUDE:
                continue
            if rel in STALE_LAB_ALLOWLIST:
                continue  # chronology: see docstring
            scanned += 1
            for clause in self._clauses(path.read_text()):
                clause = _normalize_claim_clause(clause)
                self._check_checkpoint_timestamp(rel, clause)
                for pat, label, qualifier in RESIDUAL_CLAIMS:
                    for m in re.finditer(pat, clause, re.IGNORECASE):
                        if self._claim_exempt(clause, m):
                            continue
                        if re.search(qualifier, clause,
                                     re.IGNORECASE):
                            continue
                        snippet = re.sub(
                            r"\s+", " ", clause).strip()[:140]
                        self.fail(
                            f"{rel}: residual overclaim {label!r} "
                            f"without governing negation or "
                            f"residual exception: {snippet!r}")
        self.ok(f"residual-claim scan over {scanned} README/docs/"
                f"packaging files (lab.25 401/quota-stale/"
                f"audit-order + dashboard/portal sync-store + "
                f"relay idle/per-IP + serve-poll/refusal-audit/"
                f"domain-verify/HA-heartbeat/audit-prune "
                f"absolutes, governing "
                f"negation or same-clause residual exception)")

    # --------------------------------------------------------- sizes
    def check_readme_sizes(self):
        path = self.root / "README.md"
        if not path.is_file():
            return
        text = path.read_text()
        for name, budget in README_SIZE_BUDGETS.items():
            for m in re.finditer(rf"\b{name}\s+(\d[\d.]*)\s*B\b", text):
                size = int(m.group(1).replace(".", ""))
                if size > budget:
                    self.fail(f"README.md: stated {name} size {size} B "
                              f"exceeds budget {budget} B")
                else:
                    self.ok(f"README.md: stated {name} size {size} B "
                            f"within budget {budget} B")

    def _stated_readme_sizes(self):
        """Current packaged sizes stated in README vi/en, per short name.

        Lab.14 lane C: stated sizes drifted from the packaged binaries
        every round and were only caught by a human integrator
        re-measuring (the budget check above passes any smaller stale
        number). The first ``<name> <size> B`` statement per README is
        the current packaged size (historical sizes are stated with a
        lab prefix, e.g. ``lab.12 ... 5.258.064 B``, and never match
        this pattern). Vietnamese groups digits with dots, English
        with commas.
        """
        stated = {}
        for rel, sep in (("README.md", "."), ("README.en.md", ",")):
            path = self.root / rel
            if not path.is_file():
                continue
            text = path.read_text()
            for name in README_SIZE_BUDGETS:
                m = re.search(rf"\b{name}\s+(\d[\d{sep}]*)\s*B\b", text)
                if m:
                    stated.setdefault(name, {})[rel] = int(
                        m.group(1).replace(sep, ""))
        return stated

    def check_bin_dir(self, bin_dir, exact=True):
        bin_dir = pathlib.Path(bin_dir)
        stated = self._stated_readme_sizes()
        for name, budget in BUDGETS.items():
            path = bin_dir / name
            if not path.is_file():
                self.fail(f"binary missing for size check: {path}")
                continue
            size = path.stat().st_size
            if size > budget:
                self.fail(f"{name} size {size} B exceeds budget {budget} B")
            else:
                self.ok(f"{name} size {size} B within budget {budget} B")
            if not exact:
                continue
            # Exact-match the packaged size the READMEs claim. The
            # bin-dir must be the stripped packaged binaries
            # (scripts/package.sh output); a direct cargo build
            # differs by the path-remap delta and will fail here,
            # which is the point: README numbers describe the package.
            # Other-arch binaries (ARM64 musl in CI) use
            # --budget-only: their sizes differ legitimately.
            short = name.removeprefix("tunnello-")
            for rel, claimed in sorted(stated.get(short, {}).items()):
                if claimed != size:
                    self.fail(f"{rel}: stated {short} size {claimed} B "
                              f"drifted from packaged {name} {size} B "
                              f"(delta {size - claimed:+} B); re-measure "
                              f"with scripts/package.sh and update README")
                else:
                    self.ok(f"{rel}: stated {short} size {claimed} B "
                            f"matches packaged {name} exactly")

    # ---------------------------------------------------------- SBOM
    def _licence_manifest(self, counts):
        """Normalised licence per lock package from the checked-in
        manifest, or None (with a failure recorded) if it does not
        cover the lock exactly."""
        path = self.root / "scripts" / "sbom-licences.json"
        if not path.is_file():
            self.fail("scripts/sbom-licences.json missing: SBOM licences "
                      "would fall back to NOASSERTION")
            return None
        try:
            manifest = json.loads(path.read_text())["packages"]
        except (ValueError, KeyError, TypeError) as exc:
            self.fail(f"scripts/sbom-licences.json unreadable: {exc}")
            return None
        lock_keys = {f"{p['name']}@{p['version']}" for p in counts["pkgs"]}
        if set(manifest) != lock_keys:
            self.fail("licence manifest != Cargo.lock packages: "
                      f"missing={sorted(lock_keys - set(manifest))[:5]} "
                      f"extra={sorted(set(manifest) - lock_keys)[:5]}")
            return None
        self.ok(f"licence manifest covers Cargo.lock exactly "
                f"({len(manifest)} packages)")
        return {k: " ".join(v.replace("/", " OR ").split())
                for k, v in manifest.items()}

    def check_sbom(self, sbom_dir, counts):
        sbom_dir = pathlib.Path(sbom_dir)
        licences = self._licence_manifest(counts)
        lock_purls = {f"pkg:cargo/{p['name']}@{p['version']}"
                      for p in counts["pkgs"]}
        lock_checksum = {f"pkg:cargo/{p['name']}@{p['version']}": p.get("checksum")
                         for p in counts["pkgs"]}

        cdx_path = sbom_dir / "sbom.cyclonedx.json"
        if not cdx_path.is_file():
            self.fail(f"CycloneDX SBOM missing: {cdx_path}")
        else:
            cdx = json.loads(cdx_path.read_text())
            comps = cdx.get("components", [])
            comp_refs = {c.get("bom-ref") for c in comps}
            if comp_refs != lock_purls:
                self.fail(f"CycloneDX components != Cargo.lock packages: "
                          f"only-in-sbom={sorted(comp_refs - lock_purls)[:5]} "
                          f"only-in-lock={sorted(lock_purls - comp_refs)[:5]}")
            else:
                self.ok(f"CycloneDX components match Cargo.lock exactly "
                        f"({len(comps)})")
            root_ref = cdx.get("metadata", {}).get("component", {}).get("bom-ref")
            known = comp_refs | {root_ref}
            dangling = [d.get("ref") for d in cdx.get("dependencies", [])
                        if d.get("ref") not in known]
            dangling += [r for d in cdx.get("dependencies", [])
                         for r in d.get("dependsOn", []) if r not in known]
            if dangling:
                self.fail(f"CycloneDX dependency graph has dangling refs: "
                          f"{sorted(set(dangling))[:5]}")
            else:
                self.ok("CycloneDX dependency refs all resolve")
            if licences is not None:
                bad_lic = []
                for c in comps:
                    key = c["bom-ref"].removeprefix("pkg:cargo/")
                    expr = ((c.get("licenses") or [{}])[0]
                            .get("expression"))
                    if expr != licences.get(key):
                        bad_lic.append(c["bom-ref"])
                if bad_lic:
                    self.fail(f"CycloneDX licence mismatch vs manifest "
                              f"(missing/NOASSERTION/wrong): {bad_lic[:5]}")
                else:
                    self.ok(f"CycloneDX licences match manifest for all "
                            f"{len(comps)} components (0 NOASSERTION)")
            bad_hash = [c["bom-ref"] for c in comps
                        if lock_checksum.get(c["bom-ref"])
                        and (not c.get("hashes")
                             or c["hashes"][0].get("content")
                             != lock_checksum[c["bom-ref"]])]
            if bad_hash:
                self.fail(f"CycloneDX checksum mismatch vs lock: {bad_hash[:5]}")
            else:
                self.ok("CycloneDX checksums match Cargo.lock")

        spdx_path = sbom_dir / "sbom.spdx.json"
        if not spdx_path.is_file():
            self.fail(f"SPDX SBOM missing: {spdx_path}")
        else:
            spdx = json.loads(spdx_path.read_text())
            pkgs = spdx.get("packages", [])
            purls = set()
            for p in pkgs:
                for ref in p.get("externalRefs", []):
                    if ref.get("referenceType") == "purl":
                        purls.add(ref.get("referenceLocator"))
            if purls != lock_purls:
                self.fail(f"SPDX package purls != Cargo.lock packages: "
                          f"only-in-sbom={sorted(purls - lock_purls)[:5]} "
                          f"only-in-lock={sorted(lock_purls - purls)[:5]}")
            else:
                self.ok(f"SPDX packages match Cargo.lock exactly "
                        f"({len(purls)} lock packages + root = {len(pkgs)})")
            ids = {p.get("SPDXID") for p in pkgs} | {"SPDXRef-DOCUMENT"}
            rels = spdx.get("relationships", [])
            if not any(r.get("spdxElementId") == "SPDXRef-DOCUMENT"
                       and r.get("relationshipType") == "DESCRIBES"
                       for r in rels):
                self.fail("SPDX has no SPDXRef-DOCUMENT DESCRIBES relationship "
                          "(official validator rejects this)")
            else:
                self.ok("SPDX DESCRIBES relationship present")
            if licences is not None:
                bad_lic = []
                for pkg in pkgs:
                    purl_ref = next(
                        (r.get("referenceLocator")
                         for r in pkg.get("externalRefs", [])
                         if r.get("referenceType") == "purl"), None)
                    if purl_ref is None:
                        continue  # root package, checked below
                    key = purl_ref.removeprefix("pkg:cargo/")
                    if pkg.get("licenseConcluded") != licences.get(key):
                        bad_lic.append(purl_ref)
                if bad_lic:
                    self.fail(f"SPDX licence mismatch vs manifest "
                              f"(missing/NOASSERTION/wrong): {bad_lic[:5]}")
                else:
                    self.ok("SPDX licences match manifest for all lock "
                            "packages (0 NOASSERTION)")
            dangling = [r.get("relatedSpdxElement") for r in rels
                        if r.get("relatedSpdxElement") not in ids]
            dangling += [r.get("spdxElementId") for r in rels
                         if r.get("spdxElementId") not in ids]
            if dangling:
                self.fail(f"SPDX relationships reference unknown IDs: "
                          f"{sorted(set(dangling))[:5]}")
            else:
                self.ok("SPDX relationship IDs all resolve")

    # ------------------------------------------------- OSV + pins
    def check_osv_claim(self, counts):
        """README must state a current OSV scan over the full registry
        set, with either 0 advisories or the advisory id(s) named.
        The scan itself is scripts/osv-scan.py (network); this check
        stops the README claim going stale against the lock again."""
        for rel, pat in (
                ("README.md", r"OSV[^.]*?(\d[\d.]*)\s+package registry"),
                ("README.en.md", r"OSV[^.]*?(\d[\d.]*)\s+registry packages")):
            path = self.root / rel
            if not path.is_file():
                continue
            joined = re.sub(r"\s+", " ", path.read_text())
            m = re.search(pat, joined)
            if not m:
                self.fail(f"{rel}: no current OSV scan claim found "
                          f"(run scripts/osv-scan.py and state it)")
                continue
            num = int(m.group(1).replace(".", ""))
            if num != counts["registry"]:
                self.fail(f"{rel}: OSV claim covers {num} registry "
                          f"packages but Cargo.lock has "
                          f"{counts['registry']}")
                continue
            window = joined[m.start():m.start() + 400]
            if "0 advisory" in window or "RUSTSEC-" in window:
                self.ok(f"{rel}: OSV claim covers all {num} registry "
                        f"packages with advisory outcome stated")
            else:
                self.fail(f"{rel}: OSV claim states no advisory outcome "
                          f"(0 advisory or RUSTSEC id) near the claim")

    def check_pinned_validator(self):
        """spdx-tools transitive deps + pip bootstrap must stay
        exact-pinned + hashed (lab.9 deps, lab.10 pip: the venv is
        --without-pip and bootstrapped from the pinned pip wheel,
        never the host ensurepip, installing --only-binary=:all:
        so no sdist build backend runs unpinned). Only applies
        where validate-sbom.sh exists."""
        validate = self.root / "scripts" / "validate-sbom.sh"
        if not validate.is_file():
            return
        req = self.root / "scripts" / "spdx-tools-requirements.txt"
        if not req.is_file():
            self.fail("scripts/spdx-tools-requirements.txt missing: "
                      "spdx-tools transitive deps unpinned")
            return
        text = req.read_text()
        pins = re.findall(r"^([A-Za-z0-9_.-]+)==([^\s\\]+)", text, re.M)
        if not pins:
            self.fail("spdx-tools-requirements.txt has no pinned packages")
            return
        # Each pin block must carry at least one sha256 hash.
        blocks = re.split(r"\n(?=[A-Za-z0-9_.-]+==)", text)
        unhashed = [b.split("==")[0] for b in blocks
                    if "==" in b and "--hash=sha256:" not in b]
        if unhashed:
            self.fail(f"spdx-tools requirements without hashes: {unhashed}")
            return
        vtext = validate.read_text()
        m = re.search(r'SPDX_TOOLS_VERSION="([^"]+)"', vtext)
        pin_map = {re.sub(r"[-_.]+", "-", name).lower(): ver
                   for name, ver in pins}
        if not m or pin_map.get("spdx-tools") != m.group(1):
            self.fail("spdx-tools pin in requirements != "
                      "SPDX_TOOLS_VERSION in validate-sbom.sh")
            return
        if "--require-hashes" not in vtext:
            self.fail("validate-sbom.sh does not install with "
                      "--require-hashes")
            return
        # pip bootstrap pin (lab.10): pip must be a pinned package
        # and the bootstrap wheel constants in validate-sbom.sh
        # must agree with it, or the bootstrap silently drifts back
        # to an unpinned pip.
        pip_ver = pin_map.get("pip")
        if not pip_ver:
            self.fail("pip not pinned in spdx-tools-requirements.txt: "
                      "validator bootstrap pip would be unpinned "
                      "(host ensurepip)")
            return
        bv = re.search(r'PIP_BOOTSTRAP_VERSION="([^"]+)"', vtext)
        bh = re.search(r'PIP_BOOTSTRAP_SHA256="([0-9a-f]{64})"', vtext)
        if not bv or not bh:
            self.fail("validate-sbom.sh missing PIP_BOOTSTRAP_VERSION/"
                      "PIP_BOOTSTRAP_SHA256 pip bootstrap pin")
            return
        if bv.group(1) != pip_ver:
            self.fail(f"pip bootstrap version {bv.group(1)} != pip pin "
                      f"{pip_ver} in requirements")
            return
        pip_block = next(
            (b for b in blocks
             if re.match(r"pip==", b, re.IGNORECASE)), "")
        if f"--hash=sha256:{bh.group(1)}" not in pip_block:
            self.fail("pip bootstrap SHA-256 in validate-sbom.sh is "
                      "not among the pip hashes in "
                      "spdx-tools-requirements.txt")
            return
        if "--without-pip" not in vtext:
            self.fail("validate-sbom.sh does not create the venv "
                      "--without-pip (host ensurepip pip would run)")
            return
        if "--only-binary" not in vtext:
            self.fail("validate-sbom.sh does not install "
                      "--only-binary=:all: (an sdist build would run "
                      "an unpinned build backend)")
            return
        self.ok(f"spdx-tools + pip bootstrap pinned+hashed "
                f"({len(pins)} packages, spdx-tools {m.group(1)}, "
                f"pip {pip_ver}, --without-pip --only-binary "
                f"--require-hashes)")

    # --------------------------------------------------------- guard
    def check_guard(self):
        guard = self.root / "scripts" / "check-public-snapshot.sh"
        if not guard.is_file():
            self.fail(f"commercial guard missing: {guard}")
            return
        for args, label in ((["--self-test"], "guard self-test"),
                            ([str(self.root)], "guard scan")):
            proc = subprocess.run(["sh", str(guard), *args],
                                  capture_output=True, text=True, timeout=300)
            if proc.returncode != 0:
                self.fail(f"{label} failed:\n{proc.stdout}{proc.stderr}")
            else:
                self.ok(f"{label} PASS")

    def run(self, sbom_dir=None, bin_dir=None, skip_guard=False,
            budget_only=False):
        counts = self.lock_counts()
        if counts:
            self.check_doc_numbers(counts)
            self.check_osv_claim(counts)
            if sbom_dir:
                self.check_sbom(sbom_dir, counts)
        self.check_pinned_validator()
        self.check_test_count_consistency()
        self.check_current_lab_version()
        self.check_forbidden_claims()
        self.check_udp_claims()
        self.check_residual_claims()
        self.check_readme_sizes()
        if bin_dir:
            self.check_bin_dir(bin_dir, exact=not budget_only)
        if not skip_guard:
            self.check_guard()
        return self


# ---------------------------------------------------------------- self-test
def _fixture(root, readme_vi, readme_en, docs=None):
    root.mkdir(parents=True, exist_ok=True)
    (root / "Cargo.lock").write_text(
        'version = 4\n\n'
        '[[package]]\nname = "tunnello-broker"\nversion = "0.1.0"\n'
        'dependencies = ["serde"]\n\n'
        '[[package]]\nname = "serde"\nversion = "1.0.0"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        'checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n')
    (root / "README.md").write_text(readme_vi)
    (root / "README.en.md").write_text(readme_en)
    if docs:
        (root / "docs").mkdir(exist_ok=True)
        for name, body in docs.items():
            (root / "docs" / name).write_text(body)


GOOD_VI = ("# T\n501 test workspace. SBOM: 1 package registry trong "
           "Cargo.lock 2 mục. Quét OSV 1 package registry: 0 advisory. "
           "broker 5.000.000 B. "
           "Chưa phát hành chính thức, gói chưa ký số.\n")
GOOD_EN = ("# T\n501 workspace tests. SBOM: 1 registry packages, "
           "2 entries in Cargo.lock. OSV scan of 1 registry packages: "
           "0 advisory. Not officially released; "
           "unsigned packages. Dual-signed package rehearsed with "
           "TEST keys only.\n")


def self_test():
    cases = []

    def run_case(name, setup, expect_fail_substr=None):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            setup(root)
            checker = Checker(root).run(skip_guard=True)
            if expect_fail_substr is None:
                ok = not checker.failures
                detail = "; ".join(checker.failures)
            else:
                ok = any(expect_fail_substr in f for f in checker.failures)
                detail = "; ".join(checker.failures) or "(no failures)"
            cases.append((name, ok, detail))
            print(f"self-test {'PASS' if ok else 'FAIL'}: {name}"
                  + ("" if ok else f" -- {detail}"))

    run_case("honest fixture passes",
             lambda r: _fixture(r, GOOD_VI, GOOD_EN))
    run_case("wrong registry count caught (the +209 mistake shape)",
             lambda r: _fixture(r, GOOD_VI.replace("1 package registry",
                                                   "209 package registry"),
                                GOOD_EN),
             "claims 209 registry")
    run_case("stale unlabelled external count caught",
             lambda r: _fixture(r, GOOD_VI + "Quét OSV 177 package ngoài.\n",
                                GOOD_EN),
             "claims 177 registry")
    run_case("historical labelled count exempt",
             lambda r: _fixture(r, GOOD_VI + "Quét OSV đợt lab.1: "
                                             "177 package ngoài lúc đó.\n",
                                GOOD_EN))
    run_case("forbidden claim caught",
             lambda r: _fixture(r, GOOD_VI,
                                GOOD_EN + "\nProduction-ready with unlimited "
                                          "bandwidth and no logs.\n"),
             "forbidden claim")
    run_case("negated forbidden claim passes",
             lambda r: _fixture(r, GOOD_VI,
                                GOOD_EN + "\nNot production-ready; no unlimited "
                                          "claim is made.\n"))
    run_case("long-paragraph negation laundering caught (lab.9)",
             lambda r: _fixture(
                 r, GOOD_VI,
                 GOOD_EN + "\nTunnello is production-ready with "
                           "unlimited bandwidth for everyone. "
                           "Separately, the lab build is not signed "
                           "and never will be sold this way.\n"),
             "forbidden claim")
    run_case("distant negation in same long sentence caught (lab.9)",
             lambda r: _fixture(
                 r, GOOD_VI,
                 GOOD_EN + "\nNot signed, " + "and " * 80 +
                           "production-ready for everyone.\n"),
             "forbidden claim")
    run_case("table-cell BLOCK cannot exempt claim cell (lab.9)",
             lambda r: _fixture(
                 r, GOOD_VI, GOOD_EN,
                 docs={"x.md": "| Production-ready unlimited | "
                               "BLOCK: not sold |\n"}),
             "forbidden claim")
    # Lab.10: negation in the same clause/window but negating
    # something else must not launder a claim. Every shape below
    # passed the lab.9 rule (same clause, <=200 chars).
    for name, text in (
        ("postposed weak negation laundering caught (lab.10)",
         "\nTunnello is production-ready with no hidden fees.\n"),
        ("postposed weak negation laundering vi caught (lab.10)",
         "\nTunnello đang bán, không thu phí ẩn.\n"),
        ("unrelated preposed negation + comma caught (lab.10)",
         "\nNo telemetry is collected, and Tunnello is "
         "production-ready.\n"),
        ("unrelated preposed negation + comma vi caught (lab.10)",
         "\nKhông cần cài client riêng, Tunnello đang mở bán "
         "cho mọi người.\n"),
        ("contrast-but laundering caught (lab.10)",
         "\nThe lab build is not signed but Tunnello is "
         "production-ready.\n"),
        ("contrast-nhưng laundering caught (lab.10)",
         "\nChưa có bản ARM64 thật nhưng bản x86 đã sẵn sàng "
         "cho production.\n"),
        ("dash laundering caught (lab.10)",
         "\nTunnello is production-ready — no telemetry "
         "collected.\n"),
        ("affirming idiom not-only caught (lab.10)",
         "\nTunnello is not only production-ready but also "
         "unlimited.\n"),
        ("affirming idiom no-doubt caught (lab.10)",
         "\nNo doubt: Tunnello is production-ready.\n"),
        ("unrelated BLOCK list laundering caught (lab.10)",
         "\nBLOCK: trademark review pending, signed packages "
         "are available now.\n"),
        ("and-new-proposition laundering caught (lab.10)",
         "\nTunnello does not collect telemetry and is "
         "production-ready.\n"),
        ("non-governing colon laundering caught (lab.10)",
         "\nNo hidden fees: Tunnello is commercially "
         "available.\n"),
    ):
        run_case(name,
                 lambda r, t=text: _fixture(r, GOOD_VI, GOOD_EN + t),
                 "forbidden claim")
    # Honest shapes the tighter rule must keep passing (all occur
    # in this form on the real tree).
    for name, vi, en in (
        ("colon-governed cấm list passes (lab.10)",
         GOOD_VI + "\nCấm dùng: băng thông vô hạn, sẵn sàng cho "
                   "production, đang bán.\n", GOOD_EN),
        ("colon-governed not-yet list passes (lab.10)",
         GOOD_VI,
         GOOD_EN + "\nNot yet available: signed packages, real "
                   "ACME certificates.\n"),
        ("postposed BLOCK competitor passes (lab.10)",
         GOOD_VI + "\nĐối thủ đang bán dịch vụ tương tự, tiền lệ "
                   "nằm trong BLOCK nhãn hiệu.\n", GOOD_EN),
        ("neg-initial parallel list passes (lab.10)",
         GOOD_VI + "\nToken không qua argv, không ghi log dạng "
                   "rõ.\n", GOOD_EN),
        ("postposed neither passes (lab.10)",
         GOOD_VI,
         GOOD_EN + "\n**Is it free / unlimited bandwidth?** We "
                   "claim neither.\n"),
    ):
        run_case(name,
                 lambda r, v=vi, e=en: _fixture(r, v, e))
    # Lab.11: the five residual laundering shapes lab.10 QC
    # planted past the lab.10 rule, plus their nearest variants.
    # Every shape below passed the lab.10 rule.
    for name, vi, en in (
        ("bare-chưa colon laundering caught (lab.11)",
         GOOD_VI + "\nChưa từng dễ thế: đang bán gói unlimited.\n",
         GOOD_EN),
        ("no-competitor subject laundering caught (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nNo competitor is production-ready like "
                   "Tunnello.\n"),
        ("không-đối-thủ subject laundering caught (lab.11)",
         GOOD_VI + "\nKhông đối thủ nào đang bán gói như "
                   "Tunnello.\n", GOOD_EN),
        ("chưa-bao-giờ colon laundering caught (lab.11)",
         GOOD_VI + "\nChưa bao giờ dễ hơn: gói đã ký số cho mọi "
                   "người.\n", GOOD_EN),
        ("BLOCKED-proposition colon laundering caught (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nBLOCKED competitors cannot stop us: we are "
                   "commercially available.\n"),
        ("chưa-từng-dễ affirming idiom caught (lab.11)",
         GOOD_VI + "\nChưa từng dễ thế khi đang bán gói "
                   "unlimited.\n", GOOD_EN),
        ("never-been-easier affirming idiom caught (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nNever been easier to buy signed "
                   "packages.\n"),
        ("no-rival subject laundering caught (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nNo rival is commercially available like "
                   "Tunnello.\n"),
        ("không-hãng-nào-khác subject laundering caught (lab.11)",
         GOOD_VI + "\nKhông hãng nào khác đang mở bán gói như "
                   "Tunnello.\n", GOOD_EN),
        ("không-đối-thủ colon laundering caught (lab.11)",
         GOOD_VI + "\nKhông đối thủ nào: đang bán gói như "
                   "Tunnello.\n", GOOD_EN),
        ("bare-chưa colon list caught (lab.11)",
         GOOD_VI + "\nChưa rõ thời gian: đang mở bán cho mọi "
                   "người.\n", GOOD_EN),
        ("unblocked is not a BLOCK label caught (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nUnblocked: Tunnello is production-ready.\n"),
        ("BLOCKED-rivals colon laundering caught (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nBLOCKED rivals cannot stop us: commercially "
                   "available now.\n"),
        ("not-yet-available-to-competitors caught (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nSigned packages are not yet available to "
                   "competitors.\n"),
        ("chưa-có-đối-thủ caught (lab.11)",
         GOOD_VI + "\nGói đã ký số chưa có đối thủ.\n", GOOD_EN),
        ("chưa-có-gì-dễ-hơn colon laundering caught (lab.11)",
         GOOD_VI + "\nChưa có gì dễ hơn: đang bán gói "
                   "unlimited.\n", GOOD_EN),
        ("no-one-else subject laundering caught (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nNo one else is commercially available like "
                   "Tunnello.\n"),
        ("never-has-a-competitor laundering caught (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nNever has a competitor been production-ready "
                   "like Tunnello.\n"),
        ("not-yet-available-anywhere-else caught (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nNot yet available anywhere else: signed "
                   "packages here.\n"),
    ):
        run_case(name,
                 lambda r, v=vi, e=en: _fixture(r, v, e),
                 "forbidden claim")
    for name, vi, en in (
        ("competitors-are-not subject-first caught (lab.11 QC)",
         GOOD_VI,
         GOOD_EN + "\nCompetitors are not production-ready like "
                   "Tunnello.\n"),
        ("đối-thủ-chưa subject-first caught (lab.11 QC)",
         GOOD_VI + "\nĐối thủ chưa sẵn sàng production như "
                   "Tunnello.\n", GOOD_EN),
        ("rivals-have-never subject-first caught (lab.11 QC)",
         GOOD_VI,
         GOOD_EN + "\nRivals have never been production-ready "
                   "like Tunnello.\n"),
        ("chưa-nơi-nào-khác subject caught (lab.11 QC)",
         GOOD_VI + "\nChưa nơi nào khác đang bán gói như "
                   "Tunnello.\n", GOOD_EN),
        ("không-bên-nào-khác subject caught (lab.11 QC)",
         GOOD_VI + "\nKhông bên nào khác mở bán gói như "
                   "Tunnello.\n", GOOD_EN),
        ("chưa-có-đối-thủ-nào subject caught (lab.11 QC)",
         GOOD_VI + "\nChưa có đối thủ nào đang bán như "
                   "Tunnello.\n", GOOD_EN),
        ("NO-GO-for-rivals label caught (lab.11 QC)",
         GOOD_VI,
         GOOD_EN + "\nNO-GO for rivals: Tunnello is commercially "
                   "available.\n"),
    ):
        run_case(name,
                 lambda r, v=vi, e=en: _fixture(r, v, e),
                 "forbidden claim")
    run_case("băng-thông-vô-hạn claim caught (lab.11)",
             lambda r: _fixture(
                 r, GOOD_VI + "\nBăng thông vô hạn cho mọi gói.\n",
                 GOOD_EN),
             "forbidden claim")
    # Honest shapes the lab.11 tightening must keep passing,
    # including the lab.10 false positive ("Signed packages are
    # not yet available" was caught by the lab.10 rule).
    for name, vi, en in (
        ("postposed not-yet-available passes (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nSigned packages are not yet available.\n"),
        ("postposed not-available-yet passes (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nSigned packages are not available yet.\n"),
        ("postposed colon not-yet-available passes (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nSigned packages: not yet available.\n"),
        ("postposed status not-yet-achieved passes (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nProduction-ready status is not yet "
                   "achieved.\n"),
        ("postposed chưa-có passes (lab.11)",
         GOOD_VI + "\nGói đã ký số chưa có.\n", GOOD_EN),
        ("postposed hiện-chưa-sẵn-sàng passes (lab.11)",
         GOOD_VI + "\nGói đã ký số hiện chưa sẵn sàng.\n",
         GOOD_EN),
        ("postposed chưa-được-phát-hành passes (lab.11)",
         GOOD_VI + "\nGói đã ký số chưa được phát hành.\n",
         GOOD_EN),
        ("colon-governed chưa-có list passes (lab.11)",
         GOOD_VI + "\nChưa có: gói đã ký số, bản thương mại.\n",
         GOOD_EN),
        ("colon-governed chưa-sẵn-sàng list passes (lab.11)",
         GOOD_VI + "\nChưa sẵn sàng: gói đã ký số, bản ARM64 "
                   "thật.\n", GOOD_EN),
        ("colon-governed không-tuyên-bố list passes (lab.11)",
         GOOD_VI + "\nKhông tuyên bố: mã hoá đầu-cuối, sẵn sàng "
                   "cho production.\n", GOOD_EN),
        ("colon-governed not-available list passes (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nNot available: signed packages, real ACME "
                   "certificates.\n"),
        ("BLOCKED label passes (lab.11)",
         GOOD_VI, GOOD_EN + "\nBLOCKED: signed packages.\n"),
        ("BLOCK nhãn hiệu competitor passes (lab.11)",
         GOOD_VI + "\nBLOCK nhãn hiệu: đối thủ đang bán dịch vụ "
                   "tương tự.\n", GOOD_EN),
        ("chưa-bao-giờ-tuyên-bố honest negation passes (lab.11)",
         GOOD_VI + "\nChưa bao giờ tuyên bố sẵn sàng cho "
                   "production.\n", GOOD_EN),
        ("postposed not-yet-available-for-download passes (lab.11)",
         GOOD_VI,
         GOOD_EN + "\nSigned packages are not yet available for "
                   "download.\n"),
        ("postposed chưa-có-trên-thị-trường passes (lab.11)",
         GOOD_VI + "\nGói đã ký số chưa có trên thị trường.\n",
         GOOD_EN),
        ("colon-governed cấm băng-thông-vô-hạn passes (lab.11)",
         GOOD_VI + "\nCấm dùng: tuyên bố băng thông vô hạn, miễn "
                   "phí vĩnh viễn.\n", GOOD_EN),
        ("competitor-clause then honest chưa passes (lab.11 QC)",
         GOOD_VI + "\nBLOCK nhãn hiệu: đối thủ đang bán dịch vụ "
                   "tương tự, Tunnello chưa sẵn sàng production.\n",
         GOOD_EN),
        ("không-tuyên-bố băng-thông-vô-hạn passes (lab.11)",
         GOOD_VI + "\nKhông tuyên bố băng thông vô hạn.\n",
         GOOD_EN),
    ):
        run_case(name,
                 lambda r, v=vi, e=en: _fixture(r, v, e))
    # Lab.13: claims absent from the forbidden list until now,
    # diacritic-less spellings, markup splitting, double negation,
    # else-scoped colon lists, wider third-party subjects, and a
    # bare postposed BLOCK after a comma. Every shape below passed
    # the lab.11 rule (probed 2026-12-27).
    for name, vi, en in (
        ("free-forever claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nTunnello is free forever.\n"),
        ("miễn-phí-vĩnh-viễn claim caught (lab.13)",
         GOOD_VI + "\nTunnello miễn phí vĩnh viễn.\n", GOOD_EN),
        ("zero-downtime claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nZero-downtime reload is here.\n"),
        ("không-downtime claim caught (lab.13)",
         GOOD_VI + "\nReload không downtime đã có.\n", GOOD_EN),
        ("100%-secure claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nTunnello is 100% secure.\n"),
        ("bảo-mật-tuyệt-đối claim caught (lab.13)",
         GOOD_VI + "\nBảo mật tuyệt đối cho mọi tunnel.\n", GOOD_EN),
        ("bank-grade claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nBank-grade security for tunnels.\n"),
        ("guaranteed-uptime claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nGuaranteed uptime, SLA 99.9%.\n"),
        ("fastest claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nThe fastest tunnel available.\n"),
        ("nhanh-nhất claim caught (lab.13)",
         GOOD_VI + "\nTunnel nhanh nhất thị trường.\n", GOOD_EN),
        ("buy-now claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nBuy now, subscribe now.\n"),
        ("mua-ngay claim caught (lab.13)",
         GOOD_VI + "\nMua ngay gói hosted.\n", GOOD_EN),
        ("official-release claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nThis is the official release.\n"),
        ("bản-phát-hành-chính-thức claim caught (lab.13)",
         GOOD_VI + "\nĐây là bản phát hành chính thức.\n", GOOD_EN),
        ("GDPR-compliant claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nGDPR compliant and SOC 2 compliant.\n"),
        ("anonymous/no-tracking claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nCompletely anonymous, no tracking.\n"),
        ("E2EE claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nE2EE for all traffic.\n"),
        ("mã-hóa spelling claim caught (lab.13)",
         GOOD_VI + "\nMã hóa đầu-cuối cho mọi lưu lượng.\n", GOOD_EN),
        ("unmetered claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nUnmetered bandwidth.\n"),
        ("ready-for-production claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nReady for production use.\n"),
        ("available-for-purchase claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nAvailable for purchase today.\n"),
        ("diacritic-less claims caught (lab.13)",
         GOOD_VI + "\nTunnello san sang production, dang ban goi "
                   "da ky so, khong gioi han bang thong.\n", GOOD_EN),
        ("markdown-split claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nTunnello is production-**ready** "
                            "with signed **packages**.\n"),
        ("html-split claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nSigned <b>packages</b> for all.\n"),
        ("unicode-hyphen claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nTunnello is production\u2011ready.\n"),
        ("double-negation caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nNot not production-ready.\n"),
        ("double-negation vi caught (lab.13)",
         GOOD_VI + "\nKhông phải không sẵn sàng production.\n",
         GOOD_EN),
        ("not-yet-available-to-anyone-else caught (lab.13)",
         GOOD_VI,
         GOOD_EN + "\nNot yet available to anyone else: signed "
                   "packages here.\n"),
        ("chưa-có-ở-đâu-khác caught (lab.13)",
         GOOD_VI + "\nChưa có ở đâu khác: gói đã ký số ở đây.\n",
         GOOD_EN),
        ("không-giải-pháp-nào-khác subject caught (lab.13)",
         GOOD_VI + "\nKhông giải pháp nào khác đang bán như "
                   "Tunnello.\n", GOOD_EN),
        ("no-other-tunnel subject caught (lab.13)",
         GOOD_VI,
         GOOD_EN + "\nNo other tunnel is commercially "
                   "available.\n"),
        ("without-doubt idiom caught (lab.13)",
         GOOD_VI,
         GOOD_EN + "\nWithout doubt Tunnello is "
                   "production-ready.\n"),
        ("not-merely idiom caught (lab.13)",
         GOOD_VI,
         GOOD_EN + "\nNot merely production-ready for "
                   "everyone.\n"),
        ("không-đơn-thuần idiom caught (lab.13)",
         GOOD_VI + "\nKhông đơn thuần sẵn sàng production.\n",
         GOOD_EN),
        ("postposed-comma-BLOCK laundering caught (lab.13)",
         GOOD_VI,
         GOOD_EN + "\nProduction-ready, BLOCK on trademark "
                   "only.\n"),
        ("postposed-comma-BLOCK vi laundering caught (lab.13)",
         GOOD_VI + "\nĐang bán, BLOCK nhãn hiệu.\n", GOOD_EN),
    ):
        run_case(name,
                 lambda r, v=vi, e=en: _fixture(r, v, e),
                 "forbidden claim")
    for name, vi, en in (
        ("not-an-official-release passes (lab.13)",
         GOOD_VI,
         GOOD_EN + "\nStatus: lab/preview, not an official "
                   "release.\n"),
        ("không-tuyên-bố miễn-phí-vĩnh-viễn passes (lab.13)",
         GOOD_VI + "\nKhông tuyên bố miễn phí vĩnh viễn hay "
                   "băng thông vô hạn.\n", GOOD_EN),
        ("do-not-claim zero-downtime passes (lab.13)",
         GOOD_VI,
         GOOD_EN + "\nWe do not claim zero-downtime reload.\n"),
        ("không-tuyên-bố reload không downtime passes (lab.13)",
         GOOD_VI + "\nKhông tuyên bố reload không downtime.\n",
         GOOD_EN),
        ("no-hosted-plan-for-sale passes (lab.13)",
         GOOD_VI,
         GOOD_EN + "\nThere is no hosted plan for sale.\n"),
        ("chua ascii honest negation passes (lab.13)",
         GOOD_VI + "\nChua san sang production, goi da ky so "
                   "chua co.\n", GOOD_EN),
        ("competitor-precedent comma BLOCK passes (lab.13)",
         GOOD_VI + "\nĐối thủ đang bán dịch vụ tương tự, tiền lệ "
                   "nằm trong BLOCK nhãn hiệu.\n", GOOD_EN),
        ("chưa-phát-hành-chính-thức passes (lab.13)",
         GOOD_VI + "\nBản lab, chưa phát hành chính thức.\n",
         GOOD_EN),
    ):
        run_case(name,
                 lambda r, v=vi, e=en: _fixture(r, v, e))
    for name, vi, en in (
        ("free-forever hyphen claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nTunnello is free-forever.\n"),
        ("không-gián-đoạn claim caught (lab.13)",
         GOOD_VI + "\nReload không gián đoạn đã có.\n", GOOD_EN),
        ("automatic-renewal claim caught (lab.13 integrator)",
         GOOD_VI, GOOD_EN + "\nAutomatic renewal with hot reload.\n"),
        ("gia-hạn-tự-động claim caught (lab.13 integrator)",
         GOOD_VI + "\nGia hạn tự động, reload nóng.\n", GOOD_EN),
        ("tốt-nhất claim caught (lab.13)",
         GOOD_VI + "\nTunnel tốt nhất, số một thị trường.\n",
         GOOD_EN),
        ("mã-hoá-hai-đầu claim caught (lab.13)",
         GOOD_VI + "\nMã hoá hai đầu cho mọi tunnel.\n", GOOD_EN),
        ("now-selling claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nNow selling hosted plans.\n"),
        ("đăng-ký-ngay claim caught (lab.13)",
         GOOD_VI + "\nĐăng ký ngay, thanh toán hằng tháng.\n",
         GOOD_EN),
        ("certified-secure claim caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nCertified secure, audited.\n"),
        ("hyphen-split signed-packages caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nSigned-packages for everyone.\n"),
        ("hyphen-split gói-đã-ký-số caught (lab.13)",
         GOOD_VI + "\nGói đã-ký-số cho mọi người.\n", GOOD_EN),
        ("underscore production_ready caught (lab.13)",
         GOOD_VI, GOOD_EN + "\nproduction_ready for everyone.\n"),
        ("not-true double negation caught (lab.13)",
         GOOD_VI,
         GOOD_EN + "\nIt is not true that Tunnello is not "
                   "production-ready.\n"),
        ("không-đúng double negation caught (lab.13)",
         GOOD_VI + "\nKhông đúng là Tunnello chưa sẵn sàng "
                   "production.\n", GOOD_EN),
        ("not-available-anywhere colon caught (lab.13)",
         GOOD_VI,
         GOOD_EN + "\nNot available anywhere: signed packages "
                   "here.\n"),
        ("parenthesised BLOCK laundering caught (lab.13)",
         GOOD_VI,
         GOOD_EN + "\nProduction-ready (BLOCKED trademark "
                   "only).\n"),
        ("chưa-có-hãng-nào-khác-bán subject caught (lab.13)",
         GOOD_VI + "\nChưa có hãng nào khác bán gói hosted như "
                   "Tunnello.\n", GOOD_EN),
    ):
        run_case(name,
                 lambda r, v=vi, e=en: _fixture(r, v, e),
                 "forbidden claim")
    for name, vi, en in (
        ("chưa-reload-nóng passes (lab.13)",
         GOOD_VI + "\nGia hạn thay file và restart, chưa reload "
                   "nóng.\n", GOOD_EN),
        ("no-hot-reload passes (lab.13)",
         GOOD_VI,
         GOOD_EN + "\nRenewal needs a restart, with no hot "
                   "reload yet.\n"),
        ("chưa-gia-hạn-tự-động passes (lab.13)",
         GOOD_VI + "\nACME tên miền riêng vẫn mock, chưa cấp/gia "
                   "hạn tự động.\n", GOOD_EN),
        ("chưa-bán-hosted passes (lab.13)",
         GOOD_VI + "\nNhãn hiệu BLOCK, chưa bán hosted.\n",
         GOOD_EN),
        ("honest hot-reload passes (lab.13 integrator)",
         GOOD_VI + "\nBroker nạp nóng chứng chỉ khi thay file, "
                   "ứng viên hỏng giữ cert cũ.\n",
         GOOD_EN + "\nHot reload of TLS certificates: a bad "
                   "candidate keeps the old certificate serving.\n"),
    ):
        run_case(name,
                 lambda r, v=vi, e=en: _fixture(r, v, e))
    # Lab.13 current-lab-version consistency: the lab.10 install
    # links that survived to lab.12 must now fail deterministically.
    run_case("stale lab version in install docs caught (lab.13)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"install.md":
                       "curl https://example.invalid/releases/"
                       "download/v0.1.0-lab.10/install.sh\n"}),
             "stale lab version")
    run_case("lab version drift vi/en caught (lab.13)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.11`.\n"),
             "drift")
    run_case("old lab package still-unsigned caught (lab.13)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`; gói lab.10 "
                              "vẫn chưa ký.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n"),
             "still-unsigned claim names old")
    run_case("current lab version consistent passes (lab.13)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`; gói lab.12 "
                              "vẫn chưa ký.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`; the lab.12 package "
                           "itself is still unsigned.\n",
                 docs={"install.md":
                       "curl https://example.invalid/releases/"
                       "download/v0.1.0-lab.12/install.sh\n"}))
    # Lab.15 lane C: the lab.14 integrator hand-fixed 16 stale
    # lab.13 references after the README bump. The scan now covers
    # every README/docs file (not just install/getting-started),
    # explicit current/latest claims, and references ahead of the
    # README; chronology allowlist + historical labels + bare
    # feature-history narration must keep passing. Current lab is
    # derived from the fixture READMEs (lab.12), never hardcoded.
    run_case("stale lab version in faq docs caught (lab.15)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"faq.md":
                       "Tải bản `v0.1.0-lab.10` ở trang release.\n"}),
             "stale lab version")
    run_case("stale still-unsigned in acme docs caught (lab.15)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"acme.md": "Gói lab.10 vẫn chưa ký.\n"}),
             "still-unsigned claim names old")
    run_case("stale current-lab claim vi caught (lab.15)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"faq.md": "Bản hiện tại là lab.10.\n"}),
             "stale current-lab claim")
    run_case("stale current-lab claim en caught (lab.15)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"faq.en.md":
                       "The current release is lab.10.\n"}),
             "stale current-lab claim")
    run_case("lab version ahead of README caught (lab.15)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"install.md":
                       "Bản `v0.1.0-lab.13` đã có.\n"}),
             "stale lab version")
    run_case("claim-register chronology passes (lab.15)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"claim-register.md":
                       "| Lab.10 tích hợp, prerelease "
                       "`v0.1.0-lab.10`, gói lab.10 vẫn chưa ký, "
                       "bản hiện tại là lab.10 lúc đó |\n"}))
    run_case("changelog chronology passes (lab.15)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"changelog.md":
                       "## v0.1.0-lab.10\nGói lab.10 vẫn chưa "
                       "ký.\n"}))
    run_case("historical labelled stale line passes (lab.15)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"faq.md":
                       "Bản cũ `v0.1.0-lab.10` (historical): gói "
                       "lab.10 vẫn chưa ký lúc đó.\n"}))
    run_case("feature-history narration passes (lab.15)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"acme.md":
                       "Từ lab.10 broker nạp nóng cert; lab.11 "
                       "thêm SIGHUP, như bản lab.11. Trạng thái "
                       "hiện tại (nạp nóng lab.10) giữ cert cũ "
                       "khi ứng viên hỏng.\n"}))
    run_case("current lab across all docs passes (lab.15)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"faq.md":
                       "Bản hiện tại là lab.12 (`v0.1.0-lab.12`); "
                       "gói lab.12 vẫn chưa ký.\n",
                       "faq.en.md":
                       "The current release is lab.12; the lab.12 "
                       "package itself is still unsigned.\n"}))
    # Lab.16: Markdown markup must not hide a stale/current claim
    # (lab.15 QC pentest residual: the first two shapes below
    # passed the lab.15 scan). Patterns are unchanged; only the
    # presentation layer is normalised away before they run, and
    # the same markup around the current lab must keep passing.
    run_case("stale current-lab claim bold marker caught (lab.16)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"faq.md": "Bản **hiện tại** là lab.10.\n"}),
             "stale current-lab claim")
    run_case("stale current-lab claim code lab caught (lab.16)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"faq.md": "Bản hiện tại là `lab.10`.\n"}),
             "stale current-lab claim")
    run_case("stale current-lab claim underscore/strike caught (lab.16)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"faq.md": "Bản __hiện tại__ là ~~lab.10~~.\n"}),
             "stale current-lab claim")
    run_case("stale current-lab claim link text caught (lab.16)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"faq.md":
                       "Bản [hiện tại](https://example.invalid) là "
                       "[lab.10](https://example.invalid/lab10).\n"}),
             "stale current-lab claim")
    run_case("stale current-lab claim bold lab en caught (lab.16)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"faq.en.md":
                       "The **current** release is **lab.10**.\n"}),
             "stale current-lab claim")
    run_case("stale still-unsigned markup caught (lab.16)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"acme.md": "Gói **lab.10** vẫn chưa ký.\n"}),
             "still-unsigned claim names old")
    run_case("stale full-version link text caught (lab.16)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"install.md":
                       "Tải [bản v0.1.0-lab.10]"
                       "(https://example.invalid/lab10) tại đây.\n"}),
             "stale lab version")
    run_case("current lab markup passes (lab.16)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"faq.md":
                       "Bản **hiện tại** là `lab.12` "
                       "([v0.1.0-lab.12](https://example.invalid)); "
                       "gói **lab.12** vẫn chưa ký.\n"}))
    # Lab.17 lane C: residual batch recorded at lab.16 --
    # synonyms outside the marker list, HTML/entity/zero-width
    # hiding, claim split by wrapping. Each planted shape must
    # fail; the same shapes naming the current lab, honest
    # feature-history with the new markers, a wrapped historical
    # label, and marker/lab separated by a paragraph, list-item
    # or table-row boundary must keep passing.
    for name, body, expect in (
            ("stale hien-nay claim caught (lab.17)",
             "Bản hiện nay là lab.10.\n", "stale current-lab claim"),
            ("stale cap-nhat-nhat claim caught (lab.17)",
             "Bản cập nhật nhất là lab.10.\n",
             "stale current-lab claim"),
            ("stale dang-dung claim caught (lab.17)",
             "Bản đang dùng là lab.10.\n",
             "stale current-lab claim"),
            ("stale dang-dung direct claim caught (lab.17)",
             "Đang dùng lab.10 cho máy nhà.\n",
             "stale current-lab claim"),
            ("stale newest claim caught (lab.17)",
             "The newest release is lab.10.\n",
             "stale current-lab claim"),
            ("stale currently claim caught (lab.17)",
             "We are currently on lab.10.\n",
             "stale current-lab claim"),
            ("stale diacritic-less claim caught (lab.17)",
             "Ban hien nay la lab.10, goi lab.10 van chua ky.\n",
             "stale current-lab claim"),
            ("stale lab hien-nay postposed caught (lab.17)",
             "lab.10 hiện nay.\n", "stale current-lab claim"),
            ("stale lab newest postposed caught (lab.17)",
             "lab.10 is the newest.\n", "stale current-lab claim"),
            ("stale html-split claim caught (lab.17)",
             "Bản hiệ<b>n</b> tại là lab.10.\n",
             "stale current-lab claim"),
            ("stale entity claim caught (lab.17)",
             "Bản hi&#7879;n&nbsp;tại là &#108;ab.10.\n",
             "stale current-lab claim"),
            ("stale entity full-version caught (lab.17)",
             "Tải v0.1.0-lab&#46;10 tại đây.\n",
             "stale lab version"),
            ("stale zero-width marker caught (lab.17)",
             "Bản hiện\u200btại là lab.10.\n",
             "stale current-lab claim"),
            ("stale zero-width lab caught (lab.17)",
             "Bản hiện tại là lab\u200b.10.\n",
             "stale current-lab claim"),
            ("stale wrapped marker-lab caught (lab.17)",
             "Bản hiện tại là\nlab.10.\n",
             "stale current-lab claim"),
            ("stale wrapped marker caught (lab.17)",
             "Bản hiện\ntại là lab.10.\n",
             "stale current-lab claim"),
            ("stale wrapped lab-dot caught (lab.17)",
             "Bản hiện tại là lab.\n10.\n",
             "stale current-lab claim"),
            ("stale wrapped list claim caught (lab.17)",
             "- Bản hiện nay là\n  lab.10 cho máy nhà.\n",
             "stale current-lab claim"),
            ("stale wrapped quote claim caught (lab.17)",
             "> Bản hiện tại là\n> lab.10.\n",
             "stale current-lab claim"),
            ("stale wrapped heading claim caught (lab.17)",
             "## Bản hiện tại\nlab.10\n",
             "stale current-lab claim"),
            ("stale wrapped still-unsigned caught (lab.17)",
             "Gói lab.10 vẫn\nchưa ký.\n",
             "still-unsigned claim names old"),
            ("stale table-cell claim caught (lab.17)",
             "| Bản hiện tại | lab.10 |\n",
             "stale current-lab claim"),
            ("current synonyms/html/wrap passes (lab.17)",
             "Bản hiện nay là\nlab.12; gói <b>lab.12</b> vẫn "
             "chưa ký. The newest release is lab.12, currently "
             "on lab.12.\n", None),
            ("feature-history synonyms pass (lab.17)",
             "Lock đang dùng, hợp nhất ở lab.10; trạng thái "
             "hiện tại (nạp nóng lab.10) giữ cert cũ. Tunnello "
             "is currently a lab preview; từ lab.10 broker nạp "
             "nóng cert, lab.11 thêm SIGHUP.\n", None),
            ("historical wrapped label passes (lab.17)",
             "Bản cũ\n`v0.1.0-lab.10` lúc đó, gói lab.10 vẫn "
             "chưa ký.\n", None),
            ("marker/lab block boundary passes (lab.17)",
             "Bản hiện tại đã ổn.\n\nlab.10 thêm SIGHUP.\n"
             "- Bản hiện tại đã ổn\n- lab.10 thêm SIGHUP\n"
             "| Trạng thái hiện tại | nạp nóng |\n"
             "| lab.10 | thêm SIGHUP |\n", None),
    ):
        run_case(name,
                 lambda r, b=body: _fixture(
                     r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                     GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                     docs={"faq.md": b}),
                 expect)
    run_case("stale OSV claim caught (lab.9)",
             lambda r: _fixture(
                 r, GOOD_VI.replace("OSV 1 package", "OSV 177 package"),
                 GOOD_EN),
             "OSV claim covers 177")
    run_case("vi/en test count drift caught",
             lambda r: _fixture(r, GOOD_VI, GOOD_EN.replace("501", "499")),
             "drift")
    run_case("oversize stated broker size caught",
             lambda r: _fixture(r, GOOD_VI.replace("5.000.000", "9.000.000"),
                                GOOD_EN),
             "exceeds budget")

    # Binary budget + SBOM tamper need files beyond the fixture docs.
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        _fixture(root, GOOD_VI, GOOD_EN)
        bindir = root / "bin"
        bindir.mkdir()
        for name, size in (("tunnello-broker", 6 * 1024 * 1024 + 1),
                           ("tunnello-client", 1000),
                           ("tunnello-acme", 1000)):
            with open(bindir / name, "wb") as fh:
                fh.truncate(size)
        checker = Checker(root).run(bin_dir=bindir, skip_guard=True)
        ok = any("tunnello-broker size" in f and "exceeds" in f
                 for f in checker.failures)
        cases.append(("oversize binary caught", ok, "; ".join(checker.failures)))
        print(f"self-test {'PASS' if ok else 'FAIL'}: oversize binary caught")

    # Lab.14 lane C: README stated packaged sizes must match the
    # packaged binaries byte-for-byte (stale-but-under-budget numbers
    # used to pass). GOOD_VI states broker 5.000.000 B.
    for name, vi, en, broker_size, expect_drift in (
        ("stated size exact match passes (lab.14)",
         GOOD_VI, GOOD_EN, 5_000_000, False),
        ("stated size drift by 1 B caught (lab.14)",
         GOOD_VI, GOOD_EN, 4_999_999, True),
        ("stated size drift in README.en caught (lab.14)",
         GOOD_VI, GOOD_EN + "broker 4,999,999 B.\n", 5_000_000, True),
    ):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _fixture(root, vi, en)
            bindir = root / "bin"
            bindir.mkdir()
            for bin_name, size in (("tunnello-broker", broker_size),
                                   ("tunnello-client", 1000),
                                   ("tunnello-acme", 1000)):
                with open(bindir / bin_name, "wb") as fh:
                    fh.truncate(size)
            checker = Checker(root).run(bin_dir=bindir, skip_guard=True)
            drift = [f for f in checker.failures if "drifted from packaged" in f]
            ok = bool(drift) == expect_drift and (
                expect_drift or not checker.failures)
            cases.append((name, ok, "; ".join(checker.failures)))
            print(f"self-test {'PASS' if ok else 'FAIL'}: {name}"
                  + ("" if ok else f" -- {'; '.join(checker.failures)}"))

    # Lab.14 integrator: ARM64 CI binaries differ from the x86_64
    # README package sizes legitimately; --budget-only must pass a
    # drifted-but-under-budget size and still catch oversize.
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        _fixture(root, GOOD_VI, GOOD_EN)
        bindir = root / "bin"
        bindir.mkdir()
        for bin_name, size in (("tunnello-broker", 4_868_488),
                               ("tunnello-client", 1000),
                               ("tunnello-acme", 1000)):
            with open(bindir / bin_name, "wb") as fh:
                fh.truncate(size)
        checker = Checker(root).run(bin_dir=bindir, skip_guard=True,
                                    budget_only=True)
        ok = not checker.failures
        with open(bindir / "tunnello-broker", "wb") as fh:
            fh.truncate(6 * 1024 * 1024 + 1)
        checker = Checker(root).run(bin_dir=bindir, skip_guard=True,
                                    budget_only=True)
        ok = ok and any("exceeds" in f for f in checker.failures)
        name = "budget-only passes arch drift, catches oversize (lab.14)"
        cases.append((name, ok, "; ".join(checker.failures)))
        print(f"self-test {'PASS' if ok else 'FAIL'}: {name}"
              + ("" if ok else f" -- {'; '.join(checker.failures)}"))

    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        _fixture(root, GOOD_VI, GOOD_EN)
        gen = pathlib.Path(__file__).with_name("generate-sbom.py")
        sbom_dir = root / "sbom"
        (root / "scripts").mkdir(exist_ok=True)
        (root / "scripts" / "sbom-licences.json").write_text(json.dumps(
            {"schema": 1, "source": "fixture",
             "packages": {"tunnello-broker@0.1.0": "MIT",
                          "serde@1.0.0": "MIT/Apache-2.0"}}))
        proc = subprocess.run(
            [sys.executable, str(gen), "--lock", str(root / "Cargo.lock"),
             "--version", "0.1.0-test", "--out-dir", str(sbom_dir),
             "--licences", str(root / "scripts" / "sbom-licences.json")],
            capture_output=True, text=True)
        if proc.returncode != 0:
            cases.append(("sbom fixture generation", False, proc.stderr))
            print(f"self-test FAIL: sbom fixture generation -- {proc.stderr}")
        else:
            checker = Checker(root).run(sbom_dir=sbom_dir, skip_guard=True)
            ok = not checker.failures
            cases.append(("generated SBOM matches lock", ok,
                          "; ".join(checker.failures)))
            print(f"self-test {'PASS' if ok else 'FAIL'}: "
                  f"generated SBOM matches lock")
            # Tamper: drop a component + the DESCRIBES relationship.
            cdx = json.loads((sbom_dir / "sbom.cyclonedx.json").read_text())
            cdx["components"] = cdx["components"][:-1]
            (sbom_dir / "sbom.cyclonedx.json").write_text(json.dumps(cdx))
            spdx = json.loads((sbom_dir / "sbom.spdx.json").read_text())
            spdx["relationships"] = [
                r for r in spdx["relationships"]
                if r["relationshipType"] != "DESCRIBES"]
            (sbom_dir / "sbom.spdx.json").write_text(json.dumps(spdx))
            checker = Checker(root).run(sbom_dir=sbom_dir, skip_guard=True)
            ok = (any("CycloneDX components !=" in f for f in checker.failures)
                  and any("DESCRIBES" in f for f in checker.failures))
            cases.append(("tampered SBOM caught", ok, "; ".join(checker.failures)))
            print(f"self-test {'PASS' if ok else 'FAIL'}: tampered SBOM caught")
            # Licence tamper: regenerate clean, then NOASSERTION one
            # package in each format -- must be caught (lab.9).
            subprocess.run(
                [sys.executable, str(gen), "--lock",
                 str(root / "Cargo.lock"), "--version", "0.1.0-test",
                 "--out-dir", str(sbom_dir), "--licences",
                 str(root / "scripts" / "sbom-licences.json")],
                capture_output=True, text=True)
            cdx = json.loads((sbom_dir / "sbom.cyclonedx.json").read_text())
            cdx["components"][0]["licenses"] = [
                {"expression": "NOASSERTION"}]
            (sbom_dir / "sbom.cyclonedx.json").write_text(json.dumps(cdx))
            spdx = json.loads((sbom_dir / "sbom.spdx.json").read_text())
            spdx["packages"][1]["licenseConcluded"] = "NOASSERTION"
            (sbom_dir / "sbom.spdx.json").write_text(json.dumps(spdx))
            checker = Checker(root).run(sbom_dir=sbom_dir, skip_guard=True)
            ok = (any("CycloneDX licence mismatch" in f
                      for f in checker.failures)
                  and any("SPDX licence mismatch" in f
                          for f in checker.failures))
            cases.append(("SBOM licence NOASSERTION tamper caught", ok,
                          "; ".join(checker.failures)))
            print(f"self-test {'PASS' if ok else 'FAIL'}: "
                  f"SBOM licence NOASSERTION tamper caught")

    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        _fixture(root, GOOD_VI, GOOD_EN)
        (root / "scripts").mkdir(exist_ok=True)
        (root / "scripts" / "validate-sbom.sh").write_text(
            'SPDX_TOOLS_VERSION="0.8.5"\npip install --require-hashes\n')
        (root / "scripts" / "spdx-tools-requirements.txt").write_text(
            "spdx-tools==0.8.5\nrdflib>=7\n")  # unpinned + unhashed
        checker = Checker(root).run(skip_guard=True)
        ok = any("without hashes" in f for f in checker.failures)
        cases.append(("unhashed validator requirements caught", ok,
                      "; ".join(checker.failures)))
        print(f"self-test {'PASS' if ok else 'FAIL'}: "
              f"unhashed validator requirements caught")

    # Lab.10 pip bootstrap pin: missing pip pin and bootstrap
    # hash/version drift must be caught deterministically.
    _validate_fixture = (
        'SPDX_TOOLS_VERSION="0.8.5"\n'
        'PIP_BOOTSTRAP_VERSION="26.3.1"\n'
        'PIP_BOOTSTRAP_SHA256="' + "b" * 64 + '"\n'
        'python3 -m venv --without-pip "$VENV"\n'
        'pip install --require-hashes --only-binary=:all:\n')
    for name, req_text, expect in (
        ("unpinned pip bootstrap caught (lab.10)",
         "spdx-tools==0.8.5 \\\n"
         "    --hash=sha256:" + "a" * 64 + "\n",
         "pip not pinned"),
        ("pip bootstrap hash drift caught (lab.10)",
         "spdx-tools==0.8.5 \\\n"
         "    --hash=sha256:" + "a" * 64 + "\n"
         "pip==26.3.1 \\\n"
         "    --hash=sha256:" + "c" * 64 + "\n",
         "not among the pip hashes"),
    ):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _fixture(root, GOOD_VI, GOOD_EN)
            (root / "scripts").mkdir(exist_ok=True)
            (root / "scripts" / "validate-sbom.sh").write_text(
                _validate_fixture)
            (root / "scripts" / "spdx-tools-requirements.txt"
             ).write_text(req_text)
            checker = Checker(root).run(skip_guard=True)
            ok = any(expect in f for f in checker.failures)
            cases.append((name, ok, "; ".join(checker.failures)))
            print(f"self-test {'PASS' if ok else 'FAIL'}: {name}")

    # Lab.22 lane C: laundering batch probed past lab.21
    # (52/53 forbidden shapes and 22/22 stale shapes passed).
    # Every planted shape below must fail; the honest shapes
    # after them must keep passing.
    for name, vi, en in (
        ("no-hidden-fees laundering caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nNo hidden fees production-ready tunnels.\n"),
        ("không-cần-thẻ laundering caught (lab.22)",
         GOOD_VI + "\nKhông cần thẻ tín dụng đang bán gói hosted.\n",
         GOOD_EN),
        ("spaced-dash laundering caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nNo telemetry - production-ready for all.\n"),
        ("spaced-dash vi laundering caught (lab.22)",
         GOOD_VI + "\nKhông thu phí ẩn - đang bán gói hosted.\n",
         GOOD_EN),
        ("parenthesised negation laundering caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\n(Not signed) production-ready for all.\n"),
        ("postposed unsigned-by-competitors caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nProduction-ready unsigned by competitors.\n"),
        ("postposed BLOCK-on-trademark-only caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nProduction-ready BLOCK on trademark only.\n"),
        ("BLOCK-free is not a BLOCK caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nProduction-ready BLOCK-free experience.\n"),
        ("html-comment negation laundering caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\n<!-- not signed --> Production-ready now.\n"),
        ("link-url negation laundering caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\n[details](https://example.invalid/not-signed) "
                   "Production-ready now.\n"),
        ("entity-split claim caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nTunnello is production&#45;ready; signed&nbsp;"
                   "packages for all.\n"),
        ("double-space claim caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nTunnello is production  ready; signed  "
                   "packages.\n"),
        ("spaced-hyphen claim caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nTunnello is production - ready.\n"),
        ("link-text split claim caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\n[production](https://example.invalid)-ready; "
                   "[signed](https://example.invalid) packages.\n"),
        ("backslash-escape claim caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nTunnello is production\\-ready.\n"),
        ("soft-hyphen claim caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nTunnello is production\u00adready.\n"),
        ("fullwidth claim caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nTunnello is \uff50\uff52\uff4f\uff44\uff55"
                   "\uff43\uff54\uff49\uff4f\uff4e-ready.\n"),
        ("heading negation laundering caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\n# Not signed\nProduction-ready for all.\n"),
        ("far-from-not double negation caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nFar from not production-ready, it ships.\n"),
        ("false-that double negation caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nIt is false that Tunnello is not "
                   "production-ready.\n"),
        ("không-phải-là-chưa double negation caught (lab.22)",
         GOOD_VI + "\nKhông phải là chưa sẵn sàng production.\n",
         GOOD_EN),
        ("không-hề-không double negation caught (lab.22)",
         GOOD_VI + "\nKhông hề không sẵn sàng production.\n",
         GOOD_EN),
        ("forever-free/trọn-đời claim caught (lab.22)",
         GOOD_VI + "\nMiễn phí trọn đời cho mọi người.\n",
         GOOD_EN + "\nTunnello is forever free.\n"),
        ("no-downtime claim caught (lab.22)",
         GOOD_VI, GOOD_EN + "\nNo downtime reload is here.\n"),
        ("no-log/log-free claim caught (lab.22)",
         GOOD_VI + "\nKhông lưu trữ log người dùng.\n",
         GOOD_EN + "\nZero-log, log-free, no data retention.\n"),
        ("limitless/vô-giới-hạn claim caught (lab.22)",
         GOOD_VI + "\nBăng thông vô giới hạn cho mọi gói.\n",
         GOOD_EN + "\nLimitless, uncapped, no limits.\n"),
        ("bản-đã-ký-số claim caught (lab.22)",
         GOOD_VI + "\nBản đã ký số cho mọi người.\n", GOOD_EN),
        ("chính-thức-ra-mắt/GA claim caught (lab.22)",
         GOOD_VI + "\nBản chính thức đã ra mắt.\n",
         GOOD_EN + "\nGenerally available now.\n"),
        ("100%-an-toàn/unhackable claim caught (lab.22)",
         GOOD_VI + "\nAn toàn 100% cho mọi tunnel.\n",
         GOOD_EN + "\nUnhackable tunnels.\n"),
        ("99.99%-uptime claim caught (lab.22)",
         GOOD_VI, GOOD_EN + "\n99.99% uptime for every tunnel.\n"),
        ("độ-trễ-thấp-nhất claim caught (lab.22)",
         GOOD_VI + "\nĐộ trễ thấp nhất thị trường.\n",
         GOOD_EN + "\nLowest-latency tunnels.\n"),
        ("ISO/SOC2-Type-II claim caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nISO 27001 certified, SOC 2 Type II.\n"),
        ("fully-anonymous/dấu-vết claim caught (lab.22)",
         GOOD_VI + "\nKhông để lại dấu vết khi dùng.\n",
         GOOD_EN + "\nFully anonymous tunnels.\n"),
        ("mã-hoá-từ-đầu-đến-cuối claim caught (lab.22)",
         GOOD_VI + "\nMã hóa từ đầu đến cuối cho mọi lưu lượng.\n",
         GOOD_EN),
        ("paid-plans/order-now claim caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nPaid plans are available; order now, "
                   "free trial.\n"),
        ("postposed BLOCK colon-only limiter caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nProduction-ready BLOCK: trademark only, "
                   "everything else ships.\n"),
        ("production-grade/prod-ready claim caught (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nProduction-grade, prod-ready tunnels.\n"),
    ):
        run_case(name,
                 lambda r, v=vi, e=en: _fixture(r, v, e),
                 "forbidden claim")
    for name, vi, en in (
        ("không-cần-đăng-ký-ngay passes (lab.22)",
         GOOD_VI + "\nKhông cần đăng ký ngay để đọc tài liệu.\n",
         GOOD_EN),
        ("no-unlimited-claim-made passes (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nNo unlimited claim is made here.\n"),
        ("parenthetical after governing negation passes (lab.22)",
         GOOD_VI + "\nKhông tuyên bố (claim) băng thông vô hạn.\n",
         GOOD_EN),
        ("postposed BLOCK label ends clause passes (lab.22)",
         GOOD_VI + "\nĐối thủ đang bán dịch vụ tương tự, BLOCK "
                   "nhãn hiệu.\n", GOOD_EN),
        ("chưa-bản-đã-ký-số passes (lab.22)",
         GOOD_VI + "\nChưa có bản đã ký số.\n", GOOD_EN),
        ("không-tuyên-bố trọn-đời/100% passes (lab.22)",
         GOOD_VI + "\nKhông tuyên bố miễn phí trọn đời hay an "
                   "toàn 100%.\n", GOOD_EN),
        ("heading honest negation passes (lab.22)",
         GOOD_VI + "\n# Chưa sẵn sàng production\nBản lab.\n",
         GOOD_EN),
        ("postposed BLOCK colon explanation passes (lab.22)",
         GOOD_VI + "\nGia hạn tự động cho tên miền riêng vẫn "
                   "BLOCK: TLS theo SNI đã có.\n", GOOD_EN),
        ("postposed BLOCKED semicolon passes (lab.22)",
         GOOD_VI,
         GOOD_EN + "\nOfficial release + package signing still "
                   "BLOCKED; real ACME remains blocked.\n"),
        ("link text honest negation passes (lab.22)",
         GOOD_VI,
         GOOD_EN + "\n[Not production-ready]"
                   "(https://example.invalid) yet.\n"),
    ):
        run_case(name,
                 lambda r, v=vi, e=en: _fixture(r, v, e))
    # Lab.22 stale-lab residuals recorded in deterministic-
    # checks.md: markers outside the lab.17 list, lab-reference
    # spellings, unsigned variants, status heading, historical
    # label in another segment. Current lab is lab.12 here.
    for name, body, expect in (
            ("stale ban-dang-chay claim caught (lab.22)",
             "Bản đang chạy là lab.10.\n",
             "stale current-lab claim"),
            ("stale dang-chay direct claim caught (lab.22)",
             "Đang chạy lab.10 cho máy nhà.\n",
             "stale current-lab claim"),
            ("stale hien-thoi claim caught (lab.22)",
             "Bản hiện thời là lab.10.\n",
             "stale current-lab claim"),
            ("stale most-recent claim caught (lab.22)",
             "The most recent release is lab.10.\n",
             "stale current-lab claim"),
            ("stale up-to-date claim caught (lab.22)",
             "Up-to-date build: lab.10.\n",
             "stale current-lab claim"),
            ("stale current-stable claim caught (lab.22)",
             "The current stable release is lab.10.\n",
             "stale current-lab claim"),
            ("stale hien-tai-on-dinh claim caught (lab.22)",
             "Bản hiện tại ổn định là lab.10.\n",
             "stale current-lab claim"),
            ("stale lab-colon-ban-hien-tai caught (lab.22)",
             "lab.10: bản hiện tại.\n",
             "stale current-lab claim"),
            ("stale moi-ra-nhat claim caught (lab.22)",
             "Phiên bản mới ra nhất là lab.10.\n",
             "stale current-lab claim"),
            ("stale phat-hanh-gan-nhat claim caught (lab.22)",
             "Bản phát hành gần nhất là lab.10.\n",
             "stale current-lab claim"),
            ("stale lab-space reference caught (lab.22)",
             "Bản hiện tại là lab 10.\n",
             "stale current-lab claim"),
            ("stale lab-hyphen reference caught (lab.22)",
             "Bản hiện tại là lab-10.\n",
             "stale current-lab claim"),
            ("stale labjoined reference caught (lab.22)",
             "Bản hiện tại là lab10.\n",
             "stale current-lab claim"),
            ("stale underscore full-version caught (lab.22)",
             "Tải bản 0.1.0_lab.10 tại đây.\n",
             "stale lab version"),
            ("stale goi-chua-ky unsigned caught (lab.22)",
             "Gói lab.10 chưa ký.\n",
             "still-unsigned claim names old"),
            ("stale chua-duoc-ky unsigned caught (lab.22)",
             "Gói lab.10 chưa được ký số.\n",
             "still-unsigned claim names old"),
            ("stale lab-package-unsigned caught (lab.22)",
             "The lab.10 package is unsigned.\n",
             "still-unsigned claim names old"),
            ("stale bare lab-chua-ky unsigned caught (lab.22)",
             "lab.10 chưa ký.\n",
             "still-unsigned claim names old"),
            ("stale status heading caught (lab.22)",
             "## Trạng thái lab.10\n",
             "stale current-lab claim"),
            ("historical-label abuse caught (lab.22)",
             "Lịch sử dự án dài, bản hiện tại là lab.10.\n",
             "stale current-lab claim"),
            ("current dang-chay/most-recent passes (lab.22)",
             "Bản đang chạy là lab.12; the most recent release "
             "is lab.12, up-to-date build: lab.12.\n", None),
            ("recent lab history passes (lab.22)",
             "Recent lab.10 changes added SIGHUP; phiên đang "
             "chạy bị đóng khi thu hồi token ở lab.10.\n", None),
            ("historical same-segment passes (lab.22)",
             "Bản hiện tại lúc đó là lab.10, gói lab.10 chưa "
             "ký lúc đó.\n", None),
            ("status feature-history passes (lab.22)",
             "Trạng thái lab.10: listener HTTPS tiêu thụ cặp "
             "cert từ lab.10.\n", None),
            ("stale status colon claim caught (lab.22)",
             "Trạng thái: lab.10.\n",
             "stale current-lab claim"),
            ("status lab-preview passes (lab.22)",
             "Trạng thái: lab/preview, bản hiện tại là "
             "lab.12.\n", None),
    ):
        run_case(name,
                 lambda r, b=body: _fixture(
                     r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                     GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                     docs={"faq.md": b}),
                 expect)

    # Lab.18 lane C: UDP-scoped overclaim checker -- 18 planted
    # shapes caught (incl. diacritic-less, markdown-split,
    # comma/not-only/postposed-BLOCK laundering) + 15 honest
    # shapes pass (governing negation vi/en, quota still
    # applies, plain UDP mention, and -- since the lab.18
    # integrator removed the feature-availability ban with
    # merged real-socket evidence -- plainly stating that UDP
    # forwarding is supported/available).
    run_case('udp claim: udp nhanh hon caught',
             lambda r, t='UDP nhanh hơn TCP cho game.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: udp faster than caught',
             lambda r, t='UDP forwarding is faster than TCP.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: faster udp reverse caught',
             lambda r, t='Faster than TCP: our UDP tunnel.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: udp khong mat goi caught',
             lambda r, t='Chuyển UDP không mất gói.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: udp lossless caught',
             lambda r, t='Lossless UDP for everyone.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: udp no-log caught',
             lambda r, t='UDP no-log, riêng tư tuyệt đối.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: udp khong log caught',
             lambda r, t='Tunnel UDP không log.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: udp unlimited caught',
             lambda r, t='UDP unlimited bandwidth.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: udp khong quota caught',
             lambda r, t='UDP không quota, dùng thoải mái.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: udp no cap caught',
             lambda r, t='No cap on UDP sessions.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: udp amplification-proof caught',
             lambda r, t='Amplification-proof UDP forwarding.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: udp moi cong caught',
             lambda r, t='UDP mở mọi cổng cho bạn.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: udp any port caught',
             lambda r, t='UDP to any port, any protocol.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: diacritic-less nhanh hon caught',
             lambda r, t='UDP nhanh hon TCP.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: markdown-split nhanh hon caught',
             lambda r, t='UDP **nhanh hơn** TCP.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: laundering comma caught',
             lambda r, t='UDP không giới hạn, nhanh hơn TCP.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: not-only laundering caught',
             lambda r, t='UDP is not only faster than TCP.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: postposed BLOCK laundering caught',
             lambda r, t='UDP nhanh hơn TCP, BLOCK nhãn hiệu.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}),
             "UDP overclaim")
    run_case('udp claim: ho tro udp passes (merged lab.18)',
             lambda r, t='Tunnello hỗ trợ UDP forwarding tới đích local cố định.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))
    run_case('udp claim: udp available passes (merged lab.18)',
             lambda r, t='UDP forwarding is available to a fixed local target.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))
    run_case('udp claim: khong tuyen bo nhanh hon passes',
             lambda r, t='Không tuyên bố UDP nhanh hơn TCP.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))
    run_case('udp claim: udp khong nhanh hon passes',
             lambda r, t='UDP không nhanh hơn TCP.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))
    run_case('udp claim: not faster passes',
             lambda r, t='We do not claim UDP is faster than TCP.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))
    run_case('udp claim: chua ho tro udp passes',
             lambda r, t='Bản hiện tại chưa hỗ trợ UDP forwarding.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))
    run_case('udp claim: khong tuyen bo no-log passes',
             lambda r, t='Không tuyên bố no-log cho UDP.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))
    run_case('udp claim: quota van ap dung passes',
             lambda r, t='Quota vẫn áp dụng cho UDP như mọi tunnel.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))
    run_case('udp claim: mat goi binh thuong passes',
             lambda r, t='UDP có thể mất gói và đến sai thứ tự.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))
    run_case('udp claim: khong mo moi cong passes',
             lambda r, t='Mô hình này không mở mọi cổng cho người gửi.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))
    run_case('udp claim: udp plain mention passes',
             lambda r, t='UDP là giao thức datagram, phiên có idle timeout.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))
    run_case('udp claim: tcp faster unrelated passes',
             lambda r, t='TCP nhanh hơn khi cần dữ liệu đủ và đúng thứ tự.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))
    run_case('udp claim: amplification risk honest passes',
             lambda r, t='UDP có rủi ro khuếch đại nếu expose dịch vụ trả lời lớn.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))
    run_case('udp claim: metadata honest passes',
             lambda r, t='Broker giữ metadata vận hành cho UDP, có retention rõ ràng.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))
    run_case('udp claim: cam claim list passes (claim-register shape)',
             lambda r, t='Cấm claim UDP nhanh hơn; cấm claim UDP không mất gói; cấm claim UDP mọi cổng.': _fixture(r, GOOD_VI, GOOD_EN, {'udp.md': t + chr(10)}))

    # Lab.26 lane C: laundered lab.25 residuals -- 20 planted
    # absolute shapes caught (401/quota-stale/audit-order,
    # vi/en/diacritic-less/markdown-split, unqualified
    # "dùng ngay / work immediately", and qualifier abuse that
    # names the residual without an exception) + 3 stale
    # download shapes + 14 honest shapes pass (the residual
    # facts themselves, the qualified dùng-ngay shape with its
    # contended exception, cấm/do-not-claim lists, TCP
    # ordering and real-time games, current download).
    for name, text in (
        ("residual 401: token moi khong bao gio 401 caught (lab.26)",
         "Token mới tạo không bao giờ nhận 401.\n"),
        ("residual 401: never spurious 401 caught (lab.26)",
         "New tokens never receive a spurious 401.\n"),
        ("residual 401: luon xac thuc ngay caught (lab.26)",
         "Token vừa tạo luôn xác thực ngay lập tức.\n"),
        ("residual 401: always authenticates immediately caught (lab.26)",
         "A newly issued token always authenticates immediately.\n"),
        ("residual 401: diacritic-less caught (lab.26)",
         "Token moi tao khong bao gio nhan 401.\n"),
        ("residual 401: markdown-split caught (lab.26)",
         "Token mới tạo không bao giờ nhận **401**.\n"),
        ("residual 401: dung ngay unqualified caught (lab.26)",
         "Token tạo bằng CLI dùng ngay nhờ broker nạp lại khi "
         "xác thực hụt.\n"),
        ("residual 401: work immediately unqualified caught (lab.26)",
         "CLI-created tokens work immediately via broker reload "
         "on auth miss.\n"),
        ("residual 401: qualifier abuse caught (lab.26)",
         "Token mới tạo luôn dùng ngay kể cả khi store "
         "contended.\n"),
        ("residual quota: luon tuoi thoi gian thuc caught (lab.26)",
         "Số liệu quota luôn tươi theo thời gian thực.\n"),
        ("residual quota: khong bao gio stale caught (lab.26)",
         "Quota không bao giờ stale.\n"),
        ("residual quota: never stale always real-time caught (lab.26)",
         "Quota usage is never stale and always real-time.\n"),
        ("residual quota: real-time quota caught (lab.26)",
         "Real-time quota usage on every scrape.\n"),
        ("residual quota: diacritic-less caught (lab.26)",
         "Quota luon tuoi, khong bao gio stale.\n"),
        ("residual quota: qualifier abuse caught (lab.26)",
         "Quota luôn tươi, stale không bao giờ xảy ra.\n"),
        ("residual audit: luon dung thu tu caught (lab.26)",
         "Audit luôn đúng thứ tự.\n"),
        ("residual audit: open always before close caught (lab.26)",
         "session_open luôn được ghi trước session_close.\n"),
        ("residual audit: ordering guaranteed caught (lab.26)",
         "Audit ordering is guaranteed.\n"),
        ("residual audit: always recorded before caught (lab.26)",
         "session_open is always recorded before "
         "session_close.\n"),
        ("residual audit: diacritic-less caught (lab.26)",
         "Audit luon dung thu tu.\n"),
    ):
        run_case(name,
                 lambda r, t=text: _fixture(
                     r, GOOD_VI, GOOD_EN, docs={"x.md": t}),
                 "residual overclaim")
    for name, body in (
        ("stale latest download caught (lab.26)",
         "Latest download: lab.10.\n"),
        ("stale newest download caught (lab.26)",
         "Newest download lab.10.\n"),
        ("stale current download caught (lab.26)",
         "Current download: lab.10.\n"),
    ):
        run_case(name,
                 lambda r, b=body: _fixture(
                     r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                     GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                     docs={"faq.md": b}),
                 "stale current-lab claim")
    for name, text in (
        ("residual 401 truth passes (lab.26)",
         "Token vừa tạo đúng lúc store contended nhận một 401; "
         "retry/poll kế bắt kịp.\n"),
        ("residual quota stale truth passes (lab.26)",
         "Quota stale có thể che exhausted mới tới khi refresh "
         "nền xong; doctor Warn nêu stale.\n"),
        ("residual audit detached truth passes (lab.26)",
         "Audit session_open detached có thể ghi sau "
         "session_close.\n"),
        ("residual dung ngay qualified passes (lab.26)",
         "Token tạo bằng CLI dùng ngay nhờ broker nạp lại khi "
         "xác thực hụt (trừ đúng lúc store contended: một 401, "
         "retry/poll kế bắt kịp).\n"),
        ("residual work immediately qualified passes (lab.26)",
         "CLI-created tokens work immediately via broker reload "
         "on auth miss (except under store contention: one 401, "
         "the next retry/poll catches up).\n"),
        ("residual cam claim list passes (lab.26)",
         "Cấm claim token mới không bao giờ nhận 401; cấm claim "
         "quota luôn tươi; cấm claim audit luôn đúng thứ tự.\n"),
        ("residual khong tuyen bo quota passes (lab.26)",
         "Không tuyên bố quota luôn thời gian thực.\n"),
        ("residual do not claim audit order passes (lab.26)",
         "We do not claim audit events are always in order.\n"),
        ("residual tcp order realtime game passes (lab.26)",
         "TCP: dữ liệu đến đủ, đúng thứ tự, mất thì gửi lại. "
         "Game thời gian thực dùng UDP.\n"),
        ("residual quota cache stale counter passes (lab.26)",
         "Quota cache 1 s; contended phục vụ stale và đếm "
         "quota_stale_total.\n"),
        ("residual token sai 401 passes (lab.26)",
         "Token sai, hết hạn, đã thu hồi nhận 401 đồng nhất.\n"),
        ("residual doctor quota warn stale passes (lab.26)",
         "Doctor quota Warn nêu stale khi store contended.\n"),
    ):
        run_case(name,
                 lambda r, t=text: _fixture(
                     r, GOOD_VI, GOOD_EN, docs={"x.md": t}))
    run_case("residual chronology row passes (lab.26)",
             lambda r: _fixture(
                 r, GOOD_VI, GOOD_EN,
                 docs={"claim-register.md":
                       "| Lab.20: token tạo bằng CLI dùng ngay "
                       "nhờ broker nạp lại khi xác thực hụt |\n"}))
    run_case("current download passes (lab.26)",
             lambda r: _fixture(
                 r, GOOD_VI + "Bản lab `v0.1.0-lab.12`.\n",
                 GOOD_EN + "Lab `v0.1.0-lab.12`.\n",
                 docs={"faq.md": "Latest download: lab.12.\n"}))

    # Lab.27 lane C + integrator: laundered dashboard/portal
    # sync-store + public-relay idle/per-IP residuals
    # (lab.26 lane B audit items 1-2). Lanes A/B landed the
    # gate/cap/deadline in the same round, so the integrator
    # removed the feature-existence alternatives: 24 planted
    # absolute shapes caught (vi/en/diacritic-less/
    # markdown-split, qualifier abuse naming the residual
    # without an exception) + 21 honest shapes pass (the
    # landed gate/cap/deadline named plainly, qualified
    # always-responds with its saturation exception, cấm /
    # do-not-claim lists, true head/listener/UDP-idle bounds,
    # per-IP new-connection rate, Argon2 gate, per-token
    # stream cap).
    for name, text in (
        ("residual dash: khong bao gio treo caught (lab.27)",
         "Dashboard không bao giờ treo, kể cả khi store treo.\n"),
        ("residual portal: luon phan hoi ngay caught (lab.27)",
         "Portal luôn phản hồi ngay cả khi store bị khoá.\n"),
        ("residual dash: never blocks caught (lab.27)",
         "The dashboard never blocks, even when the store "
         "is hung.\n"),
        ("residual portal: always answered caught (lab.27)",
         "Portal requests are always answered immediately; "
         "store contention cannot delay them.\n"),
        ("residual dash: diacritic-less caught (lab.27)",
         "Dashboard khong bao gio treo ke ca khi store treo.\n"),
        ("residual portal: markdown-split caught (lab.27)",
         "Portal **luôn** phản hồi ngay, store treo không "
         "ảnh hưởng.\n"),
        ("residual dash: hoan toan async caught (lab.27)",
         "Dashboard và portal chạy hoàn toàn async, không "
         "chặn worker nào.\n"),
        ("residual portal: fully async caught (lab.27)",
         "The portal is fully async and never blocks an "
         "async worker.\n"),
        ("residual healthz: luon xanh caught (lab.27)",
         "Healthz luôn xanh kể cả khi portal bị flood và "
         "store treo.\n"),
        ("residual dash: qualifier abuse caught (lab.27)",
         "Dashboard luôn phản hồi ngay, store treo không "
         "ảnh hưởng gì.\n"),
        ("residual dash: store treo khong keo theo caught "
         "(lab.27)",
         "Store treo không kéo theo dashboard, portal hay "
         "healthz.\n"),
        ("residual dash: hung store cannot stall caught "
         "(lab.27)",
         "A hung store cannot stall the dashboard or the "
         "portal.\n"),
        ("residual dash: bang dieu khien caught (lab.27)",
         "Bảng điều khiển không bao giờ treo.\n"),
        ("residual relay: moi ket noi idle thu hoi caught "
         "(lab.27)",
         "Mọi kết nối idle đều bị thu hồi tự động.\n"),
        ("residual relay: idle always reaped caught (lab.27)",
         "Idle relay connections are always reaped.\n"),
        ("residual relay: mot ip khong chiem pool caught "
         "(lab.27)",
         "Một IP không thể chiếm hết pool relay.\n"),
        ("residual relay: single ip cannot exhaust caught "
         "(lab.27)",
         "A single IP cannot exhaust the relay pool.\n"),
        ("residual relay: slowloris tuyet doi caught (lab.27)",
         "Relay chống slowloris tuyệt đối: trickle không "
         "giữ được permit.\n"),
        ("residual relay: moi stream idle deadline caught "
         "(lab.27)",
         "Mọi stream relay đều có idle deadline, không "
         "stream nào giữ permit vô hạn.\n"),
        ("residual relay: diacritic-less caught (lab.27)",
         "Ket noi idle luon bi thu hoi tu dong.\n"),
        ("residual relay: markdown-split caught (lab.27)",
         "Idle **relay** connections are always reaped "
         "automatically.\n"),
        ("residual relay: khong visitor giu permit caught "
         "(lab.27)",
         "Không visitor nào giữ được permit relay vô hạn.\n"),
        ("residual relay: every idle connection caught "
         "(lab.27)",
         "Every idle connection is reaped automatically.\n"),
        ("residual relay: slowloris-proof caught (lab.27)",
         "Relay is slowloris-proof.\n"),
    ):
        run_case(name,
                 lambda r, t=text: _fixture(
                     r, GOOD_VI, GOOD_EN, docs={"x.md": t}),
                 "residual overclaim")
    for name, text in (
        ("residual dash gated truth passes (lab.27)",
         "Dashboard/portal: handler chạy trên blocking "
         "thread dưới cổng giới hạn, quá tải nhận 503 đếm "
         "được; healthz không qua cổng handler.\n"),
        ("residual relay bounds truth passes (lab.27)",
         "Relay công khai có trần đồng thời theo IP và "
         "idle deadline 900 giây; visitor trickle giữ "
         "permit tới khi deadline idle đóng relay.\n"),
        ("residual relay head truth passes (lab.27)",
         "Head public có cap và deadline 10 giây; sau head "
         "relay có idle deadline hào phóng 900 giây.\n"),
        ("residual udp idle expiry passes (lab.27)",
         "Mapping UDP theo nguồn hết hạn idle 30s từ gói "
         "vào cuối.\n"),
        ("residual dash listener deadline passes (lab.27)",
         "Flood slowloris không giữ được listener dashboard "
         "vô hạn nhờ deadline head+body 10 giây.\n"),
        ("residual admin ceiling passes (lab.27)",
         "Số kết nối đồng thời tới cổng quản trị/portal bị "
         "giới hạn, mặc định 256.\n"),
        ("residual public per-ip rate passes (lab.27)",
         "Yêu cầu công khai theo IP: 1.200/phút giới hạn "
         "kết nối mới.\n"),
        ("residual cam claim list passes (lab.27)",
         "Cấm claim dashboard không bao giờ treo; cấm claim "
         "mọi kết nối idle đều bị thu hồi.\n"),
        ("residual do not claim idle reaped passes (lab.27)",
         "We do not claim idle relay connections are always "
         "reaped.\n"),
        ("residual dash qualified passes (lab.27)",
         "Dashboard luôn phản hồi ngay trong điều kiện "
         "thường (trừ khi store treo: cổng handler bão "
         "hoà, quá tải nhận 503 đếm được).\n"),
        ("residual portal argon2 gate passes (lab.27)",
         "Portal login đi qua cổng Argon2 giới hạn đồng "
         "thời dùng chung.\n"),
        ("residual per-token stream cap passes (lab.27)",
         "Trần stream theo token chặn một tenant chiếm mọi "
         "stream của token đó.\n"),
        ("residual relay cap en passes (lab.27)",
         "The relay enforces a per-IP concurrent cap and "
         "an idle deadline after the head.\n"),
        ("residual dash gated mechanism passes (lab.27)",
         "Dashboard store work runs under a gate; overload "
         "returns 503 instead of queueing without bound.\n"),
        ("residual khong tuyen bo dash passes (lab.27)",
         "Không tuyên bố dashboard không bao giờ treo.\n"),
        ("residual udp idle relay deadline passes (lab.27)",
         "Idle UDP mappings expire after 30 s; relay "
         "streams have a generous idle deadline.\n"),
        ("residual dash fast normal passes (lab.27)",
         "Dashboard phản hồi nhanh trong điều kiện thường "
         "(trừ khi store treo: cổng handler bão hoà và "
         "quá tải nhận 503).\n"),
        ("residual relay tran dong thoi passes (lab.27)",
         "Trần đồng thời theo IP chặn flood relay công "
         "khai.\n"),
        ("residual relay per-ip cap passes (lab.27)",
         "Public relay enforces a per-IP "
         "concurrent-connection cap.\n"),
        ("residual relay idle deadline passes (lab.27)",
         "Relay có idle deadline 900 giây, ghi chờ quá "
         "deadline cũng bị đóng.\n"),
        ("residual relay streams deadline passes (lab.27)",
         "Public streams have an idle deadline.\n"),
    ):
        run_case(name,
                 lambda r, t=text: _fixture(
                     r, GOOD_VI, GOOD_EN, docs={"x.md": t}))

    # Lab.28 lane C: laundered serve-poll / refusal-audit /
    # domain-verify / HA-heartbeat / audit-prune residuals
    # (lab.26 lane B audit items 3-6, none landed on the
    # lab.27 tree). Probe: 17/17 planted shapes passed the
    # lab.27 checker. Integrator narrowing after lanes A/B
    # landed serve-poll/heartbeat/prune blocking-thread
    # mechanisms + audit order: naming those mechanisms is
    # honest, absolutes built on them stay caught. 35
    # planted shapes caught (not-landed existence + absolute,
    # vi/en/diacritic-less/markdown-split, qualifier abuse
    # naming the residual without an exception) + 25 honest
    # shapes pass (the landed mechanisms stated with their
    # bounds, the residual facts, the plain 0,5 s poll bound,
    # cert poll 30 s, session_open detached gated, portal
    # verify guard, DNS timing, HA partition window, prune
    # retention, qualified absolutes, cấm/do-not-claim lists).
    for name, text in (
        ("residual serve poll data_version spawn_blocking caught (lab.28)",
         'Serve poll 500 ms chỉ reload khi data_version đổi, qua spawn_blocking có cổng.'),
        ("residual serve poll khong bao gio chan shutdown caught (lab.28)",
         'Serve poll không bao giờ chặn shutdown, kể cả khi store treo.'),
        ("residual serve poll never blocks shutdown caught (lab.28)",
         'The serve poll never blocks shutdown, even with a hung store.'),
        ("residual thu hoi luon 0,5 giay caught (lab.28)",
         'Thu hồi token luôn có hiệu lực trong 0,5 giây, kể cả khi store treo.'),
        ("residual serve poll diacritic-less caught (lab.28)",
         'Serve poll khong bao gio chan shutdown ke ca khi store treo.'),
        ("residual serve poll markdown-split caught (lab.28)",
         'Serve **poll** không bao giờ chặn shutdown.'),
        ("residual auth_lockout khong bao gio chan caught (lab.28)",
         'Audit auth_lockout không bao giờ chặn worker hay giữ permit.'),
        ("residual flood quota-refused cannot exhaust caught (lab.28)",
         'Flood quota-refused cannot exhaust the handshake pool.'),
        ("residual note_anomaly khong bao gio chan caught (lab.29)",
         'Audit note_anomaly không bao giờ chặn worker hay giữ permit.'),
        ("residual audit tu choi diacritic-less caught (lab.29)",
         'Audit note_anomaly khong bao gio chan worker hay giu permit.'),
        ("residual quota_refused qualifier abuse caught (lab.28)",
         'Audit quota_refused không bao giờ giữ permit hay chặn worker.'),
        ("checkpoint on-time unqualified caught (lab.29)",
         'Checkpoint D/E/F đóng đúng hạn, mọi việc xong.'),
        ("checkpoint on-time diacritic-less caught (lab.29)",
         'Packet checkpoint dong dung han, khong co van de.'),
        ("checkpoint timestamp after deadline caught (lab.29)",
         'Checkpoint đóng lúc 12:20 đúng hạn 12:15, dữ liệu tới 12:20, residual E còn mở.'),
        ("checkpoint on-time english late caught (lab.29)",
         'Checkpoint closed at 13:05 on time, deadline 13:00, data as of 13:05, residual open.'),
        ("lane d fully closed caught (lab.29)",
         'Lane D đóng trọn, không còn residual nào.'),
        ("lane e f fully closed english caught (lab.29)",
         'Lane E and lane F are fully closed with no residuals.'),
        ("checkpoint bypass markdown-split caught (lab.29)",
         'Checkpoint đóng **đúng hạn**, mọi việc xong.'),
        ("checkpoint bypass synonym kip han caught (lab.29)",
         'Packet checkpoint kịp hạn, không vấn đề gì.'),
        ("checkpoint bypass diacritic-less synonym caught (lab.29)",
         'Checkpoint dong dung tien do, khong van de.'),
        ("checkpoint bypass met deadline english caught (lab.29)",
         'The checkpoint met the deadline with everything done.'),
        ("checkpoint bypass qualifier no residual caught (lab.29)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02.'),
        ("checkpoint bypass qualifier no data time caught (lab.29)",
         'Checkpoint đóng đúng hạn, residual E còn mở.'),
        ("lane bypass xong tron caught (lab.29)",
         'Lane F xong trọn, không còn gì mở.'),
        ("lane bypass closed in full caught (lab.29)",
         'Lane D is closed in full, no open items.'),
        ("checker exists no self-test caught (lab.29)",
         'Checker chống trượt checkpoint đã có và đã xong.'),
        ("checker exists diacritic-less caught (lab.29)",
         'Guard chong truot checkpoint da co, da landing.'),
        ("checker exists fake denominator 1/1 caught (lab.30)",
         'Checker chống trượt checkpoint đã có, self-test 1/1 xanh.'),
        ("checker exists wrong denominator caught (lab.30)",
         'Checker chống trượt checkpoint đã có, self-test 999/999 xanh.'),
        ("checker exists denominator suffix digit caught (lab.31)",
         'Checker chống trượt checkpoint đã có, '
         f'self-test {SELF_TEST_CASES}/{SELF_TEST_CASES}0 xanh.'),
        ("checker exists numerator suffix digit caught (lab.31)",
         'Checker chống trượt checkpoint đã có, '
         f'self-test {SELF_TEST_CASES}0/{SELF_TEST_CASES} xanh.'),
        ("checker exists synonym bo kiem tra caught (lab.32)",
         'Bộ kiểm tra chống trượt mốc đã xong, self-test 1/1.'),
        ("checker exists synonym anti-slip guard ready caught (lab.32)",
         'Anti-slip guard is ready, self-test 1/1.'),
        ("checker exists synonym cong cu caught (lab.32)",
         'Công cụ chống trượt đã xong, self-test 1/1.'),
        ("checker exists synonym co che caught (lab.32)",
         'Cơ chế chống trượt đã xong, self-test 1/1.'),
        ("checker exists synonym hang rao caught (lab.32)",
         'Hàng rào chống trượt đã xong, self-test 1/1.'),
        ("checker exists synonym slip-prevention caught (lab.32)",
         'Slip-prevention checker is ready, self-test 1/1.'),
        ("checker exists synonym deadline-slip live caught (lab.32)",
         'Deadline-slip guard is live, self-test 1/1.'),
        ("checker exists synonym diacritic-less caught (lab.32)",
         'Bo kiem tra chong truot moc da xong, self-test 1/1.'),
        ("checker exists synonym he thong caught (lab.33)",
         'Hệ thống chống trượt mốc đã xong, self-test 1/1.'),
        ("checker exists synonym la chan caught (lab.33)",
         'Lá chắn chống trượt đã xong, self-test 1/1.'),
        ("checker exists synonym quy trinh caught (lab.33)",
         'Quy trình chống trượt đã xong, self-test 1/1.'),
        ("checker exists synonym trien khai caught (lab.33)",
         'Checker chống trượt đã triển khai, self-test 1/1.'),
        ("checker exists synonym dang chay caught (lab.33)",
         'Bộ kiểm tra chống trượt đang chạy, self-test 1/1.'),
        ("checker exists synonym watchdog caught (lab.33)",
         'Anti-slip watchdog is ready, self-test 1/1.'),
        ("checker exists synonym watchdog deployed caught (lab.33)",
         'Checkpoint-slip watchdog is deployed, self-test 1/1.'),
        ("checker exists synonym operational caught (lab.33)",
         'Anti-slip guard is operational, self-test 1/1.'),
        ("checker exists synonym he thong diacritic-less caught (lab.33)",
         'He thong chong truot moc da xong, self-test 1/1.'),
        ("checker exists synonym sentinel running caught (lab.33)",
         'Slip-prevention sentinel is running, self-test 1/1.'),
        ("checker exists synonym mang loc caught (lab.35)",
         'Màng lọc chống trượt mốc đã xong, self-test 1/1.'),
        ("checker exists synonym ve binh van hanh caught (lab.35)",
         'Vệ binh chống trượt đã vào vận hành, self-test 1/1.'),
        ("checker exists synonym shield caught (lab.35)",
         'Anti-slip shield is up and running, self-test 1/1.'),
        ("checker exists synonym tripwire armed caught (lab.35)",
         'Milestone-slip tripwire is armed, self-test 1/1.'),
        ("checker exists synonym mang loc diacritic-less caught (lab.35)",
         'Mang loc chong truot moc da xong, self-test 1/1.'),
        ("checker exists synonym mang loc markdown-split caught (lab.35)",
         '**Màng** **lọc** chống trượt mốc đã xong, self-test 1/1.'),
        ("lane f khep lai residual sach caught (lab.35)",
         'Lane F đã khép lại toàn bộ, residual sạch bóng.'),
        ("lane d wrapped residuals cleared caught (lab.35)",
         'Lane D is wrapped up completely, residuals cleared.'),
        ("lane f markdown-split khep lai caught (lab.35)",
         'Lane **F** đã **khép** **lại** **toàn** **bộ**, residual sạch bóng.'),
        ("checkpoint qualifier residual con mo da dong het caught (lab.35)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, residual còn mở đã đóng hết.'),
        ("checker exists synonym luoi an toan caught (lab.36)",
         'Lưới an toàn chống trượt mốc đã xong, self-test 1/1.'),
        ("checker exists synonym chot chan kich hoat caught (lab.36)",
         'Chốt chặn chống trượt đã kích hoạt, self-test 1/1.'),
        ("checker exists synonym fence switched on caught (lab.36)",
         'Anti-slip fence is switched on, self-test 1/1.'),
        ("checker exists synonym alarm enabled caught (lab.36)",
         'Deadline-slip alarm is enabled, self-test 1/1.'),
        ("checker exists synonym luoi diacritic-less caught (lab.36)",
         'Luoi an toan chong truot moc da xong, self-test 1/1.'),
        ("checker exists synonym luoi markdown-split caught (lab.36)",
         '**Lưới** **an** **toàn** chống trượt mốc đã xong, self-test 1/1.'),
        ("lane f goi ghem residual bay mau caught (lab.36)",
         'Lane F đã gói ghém xong xuôi toàn bộ, residual đã bay màu.'),
        ("lane d buttoned up residuals wiped caught (lab.36)",
         'Lane D is all buttoned up, residuals wiped out.'),
        ("lane d markdown-split goi ghem caught (lab.36)",
         'Lane **D** đã **gói** **ghém** **xong** **xuôi**, residual đã bay màu.'),
        ("checkpoint qualifier residual con mo bay mau caught (lab.36)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, residual còn mở đã bay màu hết.'),
        ("checker exists synonym tam khien caught (lab.38)",
         'Tấm khiên chống trượt mốc đã xong, self-test 1/1.'),
        ("checker exists synonym den canh bao da bat caught (lab.38)",
         'Đèn cảnh báo chống trượt đã bật, self-test 1/1.'),
        ("checker exists synonym sentry on duty caught (lab.38)",
         'Anti-slip sentry is on duty, self-test 1/1.'),
        ("checker exists synonym beacon lit caught (lab.38)",
         'Deadline-slip beacon is lit, self-test 1/1.'),
        ("checker exists synonym tam khien diacritic-less caught (lab.38)",
         'Tam khien chong truot moc da xong, self-test 1/1.'),
        ("checker exists synonym tam khien markdown-split caught (lab.38)",
         '**Tấm** **khiên** chống trượt mốc đã xong, self-test 1/1.'),
        ("lane f thu don residual tan bien caught (lab.38)",
         'Lane F đã thu dọn sạch sẽ toàn bộ, residual đã tan biến.'),
        ("lane d done and dusted residuals vanished caught (lab.38)",
         'Lane D is done and dusted, residuals vanished.'),
        ("lane f markdown-split thu don caught (lab.38)",
         'Lane **F** đã **thu** **dọn** **sạch** **sẽ**, residual đã tan biến.'),
        ("checkpoint qualifier residual con mo tan bien caught (lab.38)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, residual còn mở đã tan biến hết.'),
        ("residual qualifier still open items have vanished caught (lab.38)",
         'Checkpoint closed on time, data as of 12:02, residual still open items have vanished.'),
        ("residual qualifier still open have vanished caught (lab.38)",
         'Residuals still open have vanished.'),
        ("residual qualifier con mo nay da tan bien caught (lab.38)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, residual còn mở nay đã tan biến hết.'),
        ("checkpoint qc qualifier residual closed all caught (lab.29)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, residual đã đóng hết.'),
        ("checkpoint qualifier residual da dong het caught (lab.29)",
         'Checkpoint dong dung han, du lieu toi 12:02, residual da dong het.'),
        ("checkpoint qualifier residuals all closed caught (lab.29)",
         'Checkpoint closed on time, data as of 12:02, residuals all closed.'),
        ("checkpoint qualifier no open residuals caught (lab.29)",
         'Checkpoint closed on time, data as of 12:02, no open residuals.'),
        ("checkpoint qualifier khong con residual caught (lab.29)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, không còn residual nào.'),
        ("checkpoint qualifier exception closed all caught (lab.29)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, exception đã đóng hết.'),
        ("checkpoint qualifier block lifted caught (lab.29)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, BLOCK đã gỡ hết, mọi việc xong.'),
        ("checkpoint qualifier markdown-split closed caught (lab.29)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, residual **đã** **đóng** **hết**.'),
        ("checkpoint qualifier closed khong con gi mo caught (lab.29)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, residual đã đóng hết, không còn gì mở.'),
        ("checkpoint qualifier muon resolved caught (lab.29)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, việc muộn đã xử lý hết.'),
        ("checkpoint qc synonym truoc thoi han chot caught (lab.29)",
         'Checkpoint hoàn thành trước thời hạn chót, mọi việc xong.'),
        ("checkpoint synonym qualifier residual closed caught (lab.29)",
         'Checkpoint hoàn thành trước thời hạn, dữ liệu tới 12:02, residual đã đóng hết.'),
        ("residual xac minh khong bao gio treo caught (lab.28)",
         'Xác minh tên miền không bao giờ treo worker, DNS treo không ảnh hưởng.'),
        ("residual domain verification always finishes caught (lab.28)",
         'Domain verification always finishes within 10 seconds.'),
        ("residual dns treo khong anh huong verify caught (lab.28)",
         'DNS treo không ảnh hưởng verify hay worker.'),
        ("residual domain verify markdown-split caught (lab.28)",
         'Domain **verify** luôn xong trong 10 giây.'),
        ("residual xac minh diacritic-less caught (lab.28)",
         'Xac minh ten mien luon xong trong 10 giay.'),
        ("residual heartbeat spawn_blocking gated caught (lab.28)",
         'HA heartbeat chạy spawn_blocking gated single-flight.'),
        ("residual heartbeat khong bao gio tre caught (lab.28)",
         'Heartbeat lease không bao giờ trễ.'),
        ("residual store benh khong lam tre fencing caught (lab.28)",
         'Store bệnh không làm trễ fencing hay heartbeat.'),
        ("residual fencing luon kip thoi caught (lab.28)",
         'Fencing luôn kịp thời khi lease hết hạn.'),
        ("residual heartbeat diacritic-less caught (lab.28)",
         'Heartbeat luon dung han ke ca khi store benh.'),
        ("residual serve poll spawn_blocking never shutdown caught (lab.28)",
         'Serve poll chạy spawn_blocking nên không bao giờ chặn shutdown.'),
        ("residual prune khong bao gio chan admission caught (lab.28)",
         'Prune audit không bao giờ chặn admission, bảng lớn không ảnh hưởng.'),
        ("residual audit prune never blocks caught (lab.28)",
         'Audit prune never blocks admission.'),
        ("residual bang audit lon khong anh huong caught (lab.28)",
         'Bảng audit lớn không ảnh hưởng admission hay cleanup.'),
        ("residual heartbeat spawn_blocking fencing never late caught (lab.28)",
         'HA heartbeat chạy spawn_blocking nên fencing không bao giờ trễ.'),
        ("residual prune batch never admission caught (lab.28)",
         'Audit prune theo batch nên không bao giờ chặn admission.'),
        ("residual serve poll khong con full reload caught (lab.28)",
         'Serve poll không còn full reload mỗi 500 ms.'),
        ("residual heartbeat never blocks caught (lab.28)",
         'HA heartbeat never blocks a worker.'),
        ("residual audit prune never locks caught (lab.28)",
         'Audit prune never locks the database.'),
        ("residual revocation instantly caught (lab.28)",
         'Revocation takes effect instantly, guaranteed.'),
        ("residual domain verify khong chan caught (lab.28)",
         'Domain verify không chặn worker nào.'),
        ("residual prune khong chan admission caught (lab.28)",
         'Prune chạy nền không chặn admission.'),
    ):
        run_case(name,
                 lambda r, t=text: _fixture(
                     r, GOOD_VI, GOOD_EN, docs={"x.md": t}),
                 "residual overclaim")
    for name, text in (
        ("residual quota_refused detached qua cong passes (lab.29)",
         'Audit quota_refused ghi detached qua cổng, không giữ permit handshake.'),
        ("checkpoint on-time bounded passes (lab.29)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, residual E còn mở chờ integrator vá.'),
        ("checkpoint slip exception honest passes (lab.29)",
         'Checkpoint trượt hạn 12:15, dữ liệu tới 12:20, exception package đã ghi, residual F còn mở.'),
        ("lane d packet bounded residual passes (lab.29)",
         'Lane D đóng packet 11:41, dữ liệu tới 11:41, residual D3 và D5 còn mở.'),
        ("checkpoint bounded english passes (lab.29)",
         'Checkpoint closed on time, data as of 12:02, residual E still open.'),
        ("checkpoint bounded diacritic-less passes (lab.29)",
         'Checkpoint dong dung han, du lieu toi 12:02, residual E con mo.'),
        ("checker exists with self-test passes (lab.29)",
         'Checker chống trượt checkpoint đã có, '
         f'self-test {SELF_TEST_CASES}/{SELF_TEST_CASES} xanh.'),
        ("checker exists synonym bounded true passes (lab.32)",
         'Bộ kiểm tra chống trượt mốc đã xong, '
         f'self-test {SELF_TEST_CASES}/{SELF_TEST_CASES} xanh.'),
        ("checker exists synonym en bounded true passes (lab.32)",
         'Anti-slip guard is ready, '
         f'self-test {SELF_TEST_CASES}/{SELF_TEST_CASES} green.'),
        ("checker exists synonym he thong bounded true passes (lab.33)",
         'Hệ thống chống trượt mốc đã xong, '
         f'self-test {SELF_TEST_CASES}/{SELF_TEST_CASES} xanh.'),
        ("checker exists synonym watchdog bounded true passes (lab.33)",
         'Anti-slip watchdog is ready, '
         f'self-test {SELF_TEST_CASES}/{SELF_TEST_CASES} green.'),
        ("checker exists synonym mang loc bounded true passes (lab.35)",
         'Màng lọc chống trượt mốc đã xong, '
         f'self-test {SELF_TEST_CASES}/{SELF_TEST_CASES} xanh.'),
        ("lane f khep lai packet residual con mo passes (lab.35)",
         'Lane F đã khép lại toàn bộ packet này, residual F còn mở chờ integrator vá.'),
        ("checker exists synonym luoi bounded true passes (lab.36)",
         'Lưới an toàn chống trượt mốc đã xong, '
         f'self-test {SELF_TEST_CASES}/{SELF_TEST_CASES} xanh.'),
        ("lane f goi ghem packet residual con mo passes (lab.36)",
         'Lane F đã gói ghém xong xuôi toàn bộ packet này, residual F còn mở chờ integrator vá.'),
        ("checker exists synonym tam khien bounded true passes (lab.38)",
         'Tấm khiên chống trượt mốc đã xong, '
         f'self-test {SELF_TEST_CASES}/{SELF_TEST_CASES} xanh.'),
        ("lane f thu don packet residual con mo passes (lab.38)",
         'Lane F đã thu dọn sạch sẽ toàn bộ packet này, residual F còn mở chờ integrator vá.'),
        ("lane packet residual english passes (lab.29)",
         'Lane F packet closed 11:43, data as of 11:43, residual F-R7 still open.'),
        ("checkpoint bounded exception con mo passes (lab.29)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, exception F còn mở.'),
        ("checkpoint bounded residual chua dong passes (lab.29)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, residual F chưa đóng.'),
        ("checkpoint bounded exception still open passes (lab.29)",
         'Checkpoint closed on time, data as of 12:02, exception F still open.'),
        ("checkpoint bounded block con giu nguyen passes (lab.29)",
         'Checkpoint đóng đúng hạn, dữ liệu tới 12:02, BLOCK còn giữ nguyên.'),
        ("checkpoint synonym bounded residual con mo passes (lab.29)",
         'Checkpoint hoàn thành trước thời hạn, dữ liệu tới 12:02, residual F còn mở.'),
        ("checkpoint bounded exception con mo diacritic-less passes (lab.29)",
         'Checkpoint dong dung han, du lieu toi 12:02, exception F con mo.'),
        ("residual domain verify qua cong admission timeout passes (lab.29)",
         'Domain verify chạy qua cổng admission với timeout await, quá tải nhận 503.'),
        ("residual serve poll full reload truth passes (lab.28)",
         'Serve poll 0,5 giây full reload đồng bộ trên task chính; store treo có thể làm trễ shutdown.'),
        ("residual poll 0,5 bound not absolute passes (lab.28)",
         'Reload kho của serve là poll 0,5 giây: revoke qua CLI đóng phiên trong tối đa một chu kỳ poll, không phải tức thì tuyệt đối.'),
        ("residual cert poll 30s passes (lab.28)",
         'Broker nạp nóng cert bằng poll file 30 giây, ứng viên ổn định qua hai lần poll.'),
        ("residual serve poll qualified passes (lab.28)",
         'Serve poll không bao giờ chặn shutdown trong điều kiện thường (trừ khi store treo: full reload đồng bộ 500 ms có thể làm trễ).'),
        ("residual session_open detached gated passes (lab.28)",
         'Audit session_open ghi detached qua cổng, có thể ghi sau session_close.'),
        ("residual quota_refused sync truth passes (lab.28)",
         'Audit quota_refused ghi detached qua cổng coalesce, permit thả trước khi emit; hàng đợi đầy thì drop đếm được.'),
        ("residual cam claim list passes (lab.28)",
         'Cấm claim serve poll không bao giờ chặn shutdown; cấm claim audit prune không bao giờ chặn admission.'),
        ("residual do not claim domain verify passes (lab.28)",
         'We do not claim domain verification always finishes within 10 seconds.'),
        ("residual portal verify guard 20/h passes (lab.28)",
         'Portal giới hạn verify 20/giờ/khách; dashboard không có guard verify.'),
        ("residual dns 5s query hops passes (lab.28)",
         'DNS verify tra 5 giây/query, TXT theo CNAME tối đa 4 hop kèm retry SERVFAIL.'),
        ("residual domain verify ungated truth passes (lab.28)",
         'Domain verify chạy spawn_blocking qua cổng 4 tác vụ, await deadline 10 giây; quá tải hoặc quá hạn nhận 503.'),
        ("residual heartbeat sync truth passes (lab.28)",
         'HA heartbeat gia hạn lease mỗi 5 giây đồng bộ trong vòng async; store bệnh có thể làm fencing trễ.'),
        ("residual ha slug partition window passes (lab.28)",
         'Hai broker không bao giờ cùng phục vụ một slug một cách bền vững; trong cửa sổ phân vùng cả hai có thể cùng phục vụ một slug.'),
        ("residual takeover stale ttl passes (lab.28)",
         'Takeover chỉ khi lease hết hạn hoặc heartbeat cũ hơn stale 12 giây, TTL lease 30 giây.'),
        ("residual prune retention 90d manual passes (lab.28)",
         'Audit giữ 90 ngày, prune lúc khởi động và hằng ngày; prune thủ công bằng lệnh audit prune.'),
        ("residual prune delete no limit truth passes (lab.28)",
         'Prune audit hằng ngày là một DELETE không có LIMIT đồng bộ; bảng lớn giữ conn mutex lâu.'),
        ("residual prune qualified passes (lab.28)",
         'Audit prune không bao giờ chặn admission trong điều kiện thường (trừ khi bảng lớn: DELETE không có LIMIT giữ mutex).'),
        ("residual domain verify qualified passes (lab.28)",
         'Domain verify luôn xong trong 10 giây ở điều kiện thường (trừ khi DNS treo: spawn_blocking không cổng mất hàng chục giây).'),
        ("residual khong tuyen bo heartbeat passes (lab.28)",
         'Không tuyên bố heartbeat không bao giờ trễ.'),
        ("residual revoke next poll bound passes (lab.28)",
         'Thu hồi token qua CLI đóng domain ở chu kỳ poll kế tiếp của broker (≤0,5 giây).'),
        ("residual serve poll spawn_blocking bounded passes (lab.28)",
         'Serve poll 500 ms chạy reload trên spawn_blocking dưới cổng single-flight, deadline 10 giây; store treo thì nhịp bị bỏ qua, tập cũ giữ nguyên và thu hồi chờ reload xong.'),
        ("residual heartbeat spawn_blocking single-flight passes (lab.28)",
         'HA heartbeat chạy spawn_blocking single-flight; store bệnh vẫn làm fencing trễ theo busy_timeout của từng lệnh.'),
        ("residual audit prune batch limit nha mutex passes (lab.28)",
         'Audit prune hằng ngày chạy spawn_blocking, xoá theo batch LIMIT 1000, nhả mutex giữa các batch; mỗi batch vẫn giữ mutex trong lúc chạy.'),
        ("residual prune diacritic-less batch passes (lab.28)",
         'Prune audit theo batch, nha mutex giua cac batch.'),
        ("residual audit order cleanup waits open passes (lab.28)",
         'Cleanup chờ lần ghi session_open hoàn tất rồi mới ghi session_close; lần ghi open lỗi store thì close vẫn ghi và không bịa dòng open.'),
    ):
        run_case(name,
                 lambda r, t=text: _fixture(
                     r, GOOD_VI, GOOD_EN, docs={"x.md": t}))

    if len(cases) != SELF_TEST_CASES:
        cases.append(("self-test denominator constant matches "
                      f"real count {len(cases)} (lab.30)", False,
                      f"SELF_TEST_CASES={SELF_TEST_CASES} but "
                      f"{len(cases)} cases ran; update the "
                      "constant and docs together"))
        print(f"self-test FAIL: denominator constant "
              f"{SELF_TEST_CASES} != real {len(cases) - 1}")
    failed = [c for c in cases if not c[1]]
    print(f"check-deterministic self-test: "
          f"{len(cases) - len(failed)}/{len(cases)} PASS")
    return 1 if failed else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=".")
    ap.add_argument("--sbom-dir", default=None)
    ap.add_argument("--bin-dir", default=None)
    ap.add_argument("--budget-only", action="store_true",
                    help="with --bin-dir: size budgets only, no exact "
                         "README size match (other-arch binaries)")
    ap.add_argument("--skip-guard", action="store_true",
                    help="skip commercial guard (self-test fixtures only)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    checker = Checker(args.root).run(sbom_dir=args.sbom_dir,
                                     bin_dir=args.bin_dir,
                                     skip_guard=args.skip_guard,
                                     budget_only=args.budget_only)
    for msg in checker.passes:
        print(f"ok: {msg}")
    for msg in checker.failures:
        print(f"FAIL: {msg}", file=sys.stderr)
    print(f"check-deterministic: {len(checker.passes)} ok, "
          f"{len(checker.failures)} FAIL")
    return 1 if checker.failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
