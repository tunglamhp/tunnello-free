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
    shape plus the honest shapes that must keep passing.
  * the commercial guard (scripts/check-public-snapshot.sh) runs
    with its self-test, and binary size budgets (broker/acme 6 MiB,
    client 3 MiB — same numbers as scripts/ci-arm64.sh) are checked
    on real binaries when --bin-dir is given and on the sizes stated
    in README otherwise.

Usage:
  scripts/check-deterministic.py [--root .] [--sbom-dir dist/sbom]
                                 [--bin-dir dist/arm64] [--skip-guard]
  scripts/check-deterministic.py --self-test

Exit 0 = all checks pass, 1 = a check failed (each failure printed),
2 = usage/IO error. --self-test plants each mistake in a fixture and
proves the check catches it, plus proves honest negated/historical
text passes.
"""
import argparse
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib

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
    (r"production[- ]ready", "production-ready"),
    (r"sẵn sàng (cho )?production", "sẵn sàng production"),
    (r"\bunlimited\b", "unlimited"),
    (r"không giới hạn", "không giới hạn (unlimited)"),
    (r"băng thông vô hạn", "băng thông vô hạn (unlimited bandwidth)"),
    (r"\bno logs?\b|\bzero logs?\b", "no/zero logs"),
    (r"không (lưu|ghi) log", "không lưu/ghi log"),
    (r"officially released", "officially released"),
    (r"đã phát hành chính thức", "đã phát hành chính thức"),
    (r"(?<![\w-])signed (packages?|releases?|binaries)", "signed packages/releases"),
    (r"gói đã ký( số)?\b", "gói đã ký số"),
    (r"end[- ]to[- ]end encrypt", "end-to-end encryption"),
    (r"mã hoá đầu[- ]cuối", "mã hoá đầu-cuối"),
    (r"commercially available", "commercially available"),
    (r"đang bán\b|mở bán\b", "đang/mở bán"),
]
NEGATION = re.compile(
    # BLOCK needs a word boundary (lab.11): "Unblocked: ..." and
    # "BLOCKED competitors cannot stop us: ..." must not read as a
    # BLOCK label; BLOCKED as a whole word still counts.
    r"chưa|không|\bBLOCK(?:ED)?\b|\bNO-GO\b|\bnot\b|\bno\b|never|"
    r"without|pending|"
    r"chặn|đừng|cấm|tránh|avoid|forbidden|prohibited|must not|do not|"
    r"isn'?t|aren'?t|unsigned|chưa ký|neither|not yet",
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
    r"not only|not just|no doubt|no longer|no wonder|"
    r"không chỉ|chẳng những|"
    r"chưa (từng|bao giờ) (dễ|nhanh|tốt|đơn giản|thuận tiện|rẻ|"
    r"mượt|ổn định)|"
    r"không gì (dễ|tốt|nhanh) hơn|"
    r"(chưa|không|chẳng) có gì (dễ|tốt|nhanh) hơn|"
    r"never (been )?(easier|faster|better|simpler|cheaper|smoother)",
    re.IGNORECASE)
# Words that start a new proposition: a negation on the other side
# of one of these is negating that proposition, not this claim
# ("not signed but production-ready", "không thu phí và đang bán",
# "production-ready -- no telemetry"). "yet" is deliberately NOT a
# boundary: "not yet available: signed packages" is honest.
PROPOSITION_BOUNDARY = re.compile(
    r"—|–|\bbut\b|\bhowever\b|\balthough\b|\band\b|"
    r"nhưng|tuy nhiên|mặc dù|mà còn|mà là|\bvà\b", re.IGNORECASE)
# Markers strong enough to exempt when they come AFTER the claim
# ("... đang bán ... (tiền lệ nằm trong BLOCK nhãn hiệu)",
# "unlimited bandwidth?** We claim neither"). A weak postposed
# negation ("production-ready with no hidden fees", "đang bán
# không thu phí ẩn") negates the following noun, not the claim.
STRONG_POSTPOSED = {"block", "blocked", "no-go", "neither", "cấm",
                    "forbidden", "prohibited", "unsigned", "chưa ký"}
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
    r"không (tuyên bố|dùng|bán|mở bán|phát hành|ký)",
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
    r"^\s*(?:competitors?|rivals?|alternatives?|other vendors?|"
    r"other providers?|đối thủ|hãng khác|nhà cung cấp khác|"
    r"dịch vụ khác|sản phẩm khác|bên khác)\b[^,;:]*$",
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
    r"other (?:vendors?|providers?|products?|services?|companies)|"
    r"đối thủ|hãng (?:nào )?khác|nhà cung cấp khác|"
    r"dịch vụ khác|sản phẩm khác|bên khác|người khác|"
    r"người nào khác|ai khác|"
    r"ai nào khác|nơi nào khác|bên nào khác|nơi khác|chỗ khác)\b",
    re.IGNORECASE)
SUBJECT_NEGATIONS = {"no", "not", "never", "không", "chưa"}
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
    r"đạt được)"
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
                if line.lstrip().startswith("|"):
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
        neg_initial = claim_text.startswith(("không", "no ", "zero"))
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
                    and neg.group(0).lower() in ("not", "not yet", "chưa")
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
                            r"anywhere else|elsewhere|nơi khác|"
                            r"chỗ khác", head, re.IGNORECASE)):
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
            if "," in between and not colon_list and not neg_initial \
                    and not (strong and not before):
                continue  # comma starts a new proposition/list item
            if not before and not strong and not neg_initial:
                continue  # weak postposed negation negates what follows
            return True
        return False

    def check_forbidden_claims(self):
        files = [self.root / "README.md", self.root / "README.en.md"]
        docs = self.root / "docs"
        if docs.is_dir():
            files += sorted(docs.glob("*.md"))
        scanned = 0
        for path in files:
            if not path.is_file():
                continue
            rel = str(path.relative_to(self.root))
            if rel in FORBIDDEN_SCAN_EXCLUDE:
                continue
            scanned += 1
            for clause in self._clauses(path.read_text()):
                for pat, label in FORBIDDEN:
                    for m in re.finditer(pat, clause, re.IGNORECASE):
                        if self._claim_exempt(clause, m):
                            continue
                        snippet = re.sub(r"\s+", " ", clause).strip()[:140]
                        self.fail(f"{rel}: forbidden claim {label!r} without "
                                  f"governing negation/BLOCK: "
                                  f"{snippet!r}")
        self.ok(f"forbidden-claim scan over {scanned} README/docs files "
                f"(governing negation, <={NEGATION_MAX_DISTANCE} chars, "
                f"proposition-boundary aware)")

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

    def check_bin_dir(self, bin_dir):
        bin_dir = pathlib.Path(bin_dir)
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

    def run(self, sbom_dir=None, bin_dir=None, skip_guard=False):
        counts = self.lock_counts()
        if counts:
            self.check_doc_numbers(counts)
            self.check_osv_claim(counts)
            if sbom_dir:
                self.check_sbom(sbom_dir, counts)
        self.check_pinned_validator()
        self.check_test_count_consistency()
        self.check_forbidden_claims()
        self.check_readme_sizes()
        if bin_dir:
            self.check_bin_dir(bin_dir)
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

    failed = [c for c in cases if not c[1]]
    print(f"check-deterministic self-test: "
          f"{len(cases) - len(failed)}/{len(cases)} PASS")
    return 1 if failed else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=".")
    ap.add_argument("--sbom-dir", default=None)
    ap.add_argument("--bin-dir", default=None)
    ap.add_argument("--skip-guard", action="store_true",
                    help="skip commercial guard (self-test fixtures only)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    checker = Checker(args.root).run(sbom_dir=args.sbom_dir,
                                     bin_dir=args.bin_dir,
                                     skip_guard=args.skip_guard)
    for msg in checker.passes:
        print(f"ok: {msg}")
    for msg in checker.failures:
        print(f"FAIL: {msg}", file=sys.stderr)
    print(f"check-deterministic: {len(checker.passes)} ok, "
          f"{len(checker.failures)} FAIL")
    return 1 if checker.failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
