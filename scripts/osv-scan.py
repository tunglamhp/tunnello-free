#!/usr/bin/env python3
"""Scan every registry package in Cargo.lock against OSV.dev (lab.9).

The README carried a lab.1 OSV result (177 external packages) long
after the lock grew to 336 registry packages; lab.8 labelled it
historical, lab.9 re-runs the scan over the full current set and
this script makes that repeatable:

  scripts/osv-scan.py [--lock Cargo.lock] [--json out.json]
                      [--allow-advisory RUSTSEC-YYYY-NNNN ...]

Queries api.osv.dev /v1/querybatch (ecosystem crates.io, exact
locked versions), then fetches each advisory's summary. Exit 0 =
no advisories, or every advisory found was explicitly allowed with
--allow-advisory (recorded, with reason, in docs/claim-register.md
-- allowing is a conscious act, never a default). Exit 1 = an
unallowed advisory exists. Exit 2 = usage/network/IO error: a scan
that could not run must never read as a clean scan.

Note the scope: OSV matches the lockfile. A package can be in the
lock yet not compiled (optional dependency whose feature is off);
that distinction is for the claim register to state with cargo-tree
evidence, not for this script to guess.
"""
import argparse
import datetime
import json
import pathlib
import sys
import time
import tomllib
import urllib.request

API = "https://api.osv.dev/v1"


def opener():
    # Respect http(s)_proxy from the environment (CI/sandbox egress
    # proxies); urllib does not apply them unless told to.
    return urllib.request.build_opener(
        urllib.request.ProxyHandler(urllib.request.getproxies()))


def _request_json(op, req):
    # Egress proxies and OSV both drop connections occasionally;
    # retry a few times, then fail closed (exit 2), never "clean".
    last = None
    for attempt, delay in enumerate((0, 2, 5)):
        if delay:
            time.sleep(delay)
        try:
            with op.open(req, timeout=60) as resp:
                return json.load(resp)
        except Exception as exc:  # noqa: BLE001 - retried, then raised
            last = exc
    raise last


def post_json(op, url, payload):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json",
                 "User-Agent": "tunnello-osv-scan"})
    return _request_json(op, req)


def get_json(op, url):
    req = urllib.request.Request(
        url, headers={"User-Agent": "tunnello-osv-scan"})
    return _request_json(op, req)


def scan(lock_path):
    pkgs = tomllib.loads(pathlib.Path(lock_path).read_text())["package"]
    registry = [p for p in pkgs if "source" in p]
    op = opener()
    results = []
    queries = [{"package": {"name": p["name"], "ecosystem": "crates.io"},
                "version": p["version"]} for p in registry]
    for i in range(0, len(queries), 100):
        data = post_json(op, f"{API}/querybatch",
                         {"queries": queries[i:i + 100]})
        batch = data.get("results")
        if not isinstance(batch, list) or len(batch) != len(queries[i:i + 100]):
            raise RuntimeError(f"OSV querybatch returned "
                               f"{len(batch) if isinstance(batch, list) else 'no'} "
                               f"results for {len(queries[i:i + 100])} queries")
        results.extend(batch)
    findings = []
    for pkg, res in zip(registry, results):
        for vuln in res.get("vulns") or []:
            detail = get_json(op, f"{API}/vulns/{vuln['id']}")
            informational = None
            for affected in detail.get("affected", []):
                informational = (affected.get("database_specific") or {}).get(
                    "informational") or informational
            findings.append({
                "package": pkg["name"],
                "version": pkg["version"],
                "id": vuln["id"],
                "summary": detail.get("summary", ""),
                "informational": informational,
            })
    return len(registry), findings


def verdict(findings, allowed):
    """(exit_code, unallowed) -- pure, so --self-test can plant cases."""
    unallowed = [f for f in findings if f["id"] not in allowed]
    return (1 if unallowed else 0), unallowed


def self_test():
    cases = []

    def check(name, cond):
        cases.append(cond)
        print(f"osv-scan self-test {'PASS' if cond else 'FAIL'}: {name}")

    clean = []
    code, un = verdict(clean, set())
    check("clean scan exits 0", code == 0 and un == [])
    finding = [{"package": "chrono", "version": "0.4.46",
                "id": "RUSTSEC-2026-0543", "summary": "unmaintained",
                "informational": "unmaintained"}]
    code, un = verdict(finding, set())
    check("unallowed advisory exits 1", code == 1 and len(un) == 1)
    code, un = verdict(finding, {"RUSTSEC-2026-0543"})
    check("explicitly allowed advisory exits 0", code == 0 and un == [])
    code, un = verdict(finding, {"RUSTSEC-0000-0000"})
    check("allowing a different id does not exempt", code == 1)
    print(f"osv-scan self-test: {sum(cases)}/{len(cases)} PASS")
    return 0 if all(cases) else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lock", default="Cargo.lock")
    ap.add_argument("--json", default=None, help="also write JSON report")
    ap.add_argument("--allow-advisory", action="append", default=[],
                    metavar="ID",
                    help="advisory id recorded in the claim register")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    if not pathlib.Path(args.lock).is_file():
        print(f"osv-scan: lockfile not found: {args.lock}", file=sys.stderr)
        return 2
    try:
        scanned, findings = scan(args.lock)
    except Exception as exc:  # noqa: BLE001 - any failure is not-clean
        print(f"osv-scan: scan failed (not a clean result): {exc}",
              file=sys.stderr)
        return 2
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    allowed = set(args.allow_advisory)
    print(f"osv-scan: date={today} registry_packages={scanned} "
          f"advisories={len(findings)}")
    for f in findings:
        tag = "allowed-recorded" if f["id"] in allowed else "UNALLOWED"
        info = f" informational={f['informational']}" if f["informational"] else ""
        print(f"osv-scan: {f['package']} {f['version']} {f['id']} "
              f"[{tag}]{info} {f['summary']}")
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(
            {"date": today, "registry_packages": scanned,
             "findings": findings,
             "allowed": sorted(allowed)}, indent=2) + "\n")
    code, _ = verdict(findings, allowed)
    if code:
        print("osv-scan: FAIL (unallowed advisory; patch or record it "
              "in docs/claim-register.md and pass --allow-advisory)",
              file=sys.stderr)
    else:
        print("osv-scan: OK")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
