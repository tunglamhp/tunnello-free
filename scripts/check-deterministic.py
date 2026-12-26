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
    in README/docs except in a paragraph that negates/blocks them
    (chưa/không/BLOCK/NO-GO/not/no/never/...).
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
# docs/claim-register.md BLOCK rows). A paragraph containing one of
# these passes only if the same paragraph also negates/blocks it.
FORBIDDEN = [
    (r"production[- ]ready", "production-ready"),
    (r"sẵn sàng (cho )?production", "sẵn sàng production"),
    (r"\bunlimited\b", "unlimited"),
    (r"không giới hạn", "không giới hạn (unlimited)"),
    (r"\bno logs?\b|\bzero logs?\b", "no/zero logs"),
    (r"không (lưu|ghi) log", "không lưu/ghi log"),
    (r"officially released", "officially released"),
    (r"đã phát hành chính thức", "đã phát hành chính thức"),
    (r"(?<!un)signed (packages?|releases?|binaries)", "signed packages/releases"),
    (r"gói đã ký( số)?\b", "gói đã ký số"),
    (r"end[- ]to[- ]end encrypt", "end-to-end encryption"),
    (r"mã hoá đầu[- ]cuối", "mã hoá đầu-cuối"),
    (r"commercially available", "commercially available"),
    (r"đang bán\b|mở bán\b", "đang/mở bán"),
]
NEGATION = re.compile(
    r"chưa|không|BLOCK|NO-GO|not\b|never|without|pending|"
    r"chặn|đừng|must not|do not|isn'?t|aren'?t|unsigned|chưa ký|neither",
    re.IGNORECASE,
)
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
            text = path.read_text()
            # Paragraph = blank-line block; table rows are their own
            # paragraph so a BLOCK in another row cannot exempt a row.
            blocks = []
            for chunk in re.split(r"\n\s*\n", text):
                for line in chunk.splitlines():
                    if line.lstrip().startswith("|"):
                        blocks.append(line)
                blocks.append("\n".join(
                    l for l in chunk.splitlines()
                    if not l.lstrip().startswith("|")))
            for block in blocks:
                if not block.strip():
                    continue
                for pat, label in FORBIDDEN:
                    for m in re.finditer(pat, block, re.IGNORECASE):
                        # Negation must come from OUTSIDE the claim
                        # itself: "không giới hạn" / "no logs" contain
                        # their own negation word and must still fail,
                        # while "Không mã hoá đầu-cuối" passes.
                        rest = block[:m.start()] + block[m.end():]
                        if NEGATION.search(rest):
                            continue
                        snippet = re.sub(r"\s+", " ", block).strip()[:140]
                        self.fail(f"{rel}: forbidden claim {label!r} without "
                                  f"negation/BLOCK in paragraph: {snippet!r}")
        self.ok(f"forbidden-claim scan over {scanned} README/docs files")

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
    def check_sbom(self, sbom_dir, counts):
        sbom_dir = pathlib.Path(sbom_dir)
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
            dangling = [r.get("relatedSpdxElement") for r in rels
                        if r.get("relatedSpdxElement") not in ids]
            dangling += [r.get("spdxElementId") for r in rels
                         if r.get("spdxElementId") not in ids]
            if dangling:
                self.fail(f"SPDX relationships reference unknown IDs: "
                          f"{sorted(set(dangling))[:5]}")
            else:
                self.ok("SPDX relationship IDs all resolve")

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
            if sbom_dir:
                self.check_sbom(sbom_dir, counts)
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
           "Cargo.lock 2 mục. broker 5.000.000 B. "
           "Chưa phát hành chính thức, gói chưa ký số.\n")
GOOD_EN = ("# T\n501 workspace tests. SBOM: 1 registry packages, "
           "2 entries in Cargo.lock. Not officially released; "
           "unsigned packages.\n")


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
        proc = subprocess.run(
            [sys.executable, str(gen), "--lock", str(root / "Cargo.lock"),
             "--version", "0.1.0-test", "--out-dir", str(sbom_dir)],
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
