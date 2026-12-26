#!/usr/bin/env python3
"""Generate CycloneDX 1.5 + SPDX 2.3 SBOMs from Cargo.lock (lab.8/9).

Scope (deterministic, checked by scripts/check-deterministic.py):
  * CycloneDX: one component per Cargo.lock package (registry +
    workspace), root application in metadata.component, and a
    dependency graph whose every ref resolves to a component or the
    root (no dangling workspace refs — the lab.7 ad-hoc generator
    emitted those).
  * SPDX: one package per Cargo.lock package plus one root package,
    SPDXRef-DOCUMENT DESCRIBES the root, root DEPENDS_ON the
    workspace crates, and every package DEPENDS_ON its resolved
    Cargo.lock dependencies. The lab.7 SPDX file had no DESCRIBES
    relationship and failed the official SPDX validator
    (spdx-tools/pyspdxtools): "there must be at least one
    relationship SPDXRef-DOCUMENT DESCRIBES ...".

Licences (lab.9): Cargo.lock carries no licence data, so expressions
come from scripts/sbom-licences.json -- the licence each crate
declares in its manifest, extracted from `cargo metadata` by
scripts/refresh-sbom-licences.py. The manifest must cover the lock
exactly (missing/extra entry = hard error, never a silent
NOASSERTION); --allow-noassertion exists only for fixtures and says
so loudly. Legacy Cargo slash expressions ("MIT/Apache-2.0") are
normalised to SPDX "MIT OR Apache-2.0" (Cargo's historical meaning
of "/"); unknown licence ids are refused rather than emitted for a
validator or a lawyer to trip over. Checksums come from Cargo.lock.

Timestamp: $SOURCE_DATE_EPOCH if set, else current UTC. The
serialNumber / documentNamespace derive from the lockfile hash and
version, so regenerating from the same lock is byte-stable apart
from the timestamp.

Usage:
  scripts/generate-sbom.py [--lock Cargo.lock] [--version 0.1.0-lab.9]
                           [--out-dir dist/sbom]
                           [--licences scripts/sbom-licences.json]
                           [--allow-noassertion]
Prints machine-readable counts; exit 0 on success, 2 on usage/IO error.
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import sys
import tomllib

ROOT_NAME = "tunnello"
ROOT_LICENCE = "MIT"

# SPDX licence/exception ids this workspace actually uses. A new id
# appearing after a dependency bump must be added here consciously
# (and eyeballed in the claim register), not flow through unchecked.
KNOWN_LICENCE_IDS = {
    "Apache-2.0", "BSD-1-Clause", "BSD-2-Clause", "BSD-3-Clause",
    "CDLA-Permissive-2.0", "ISC", "LGPL-2.1-or-later", "MIT",
    "MPL-2.0", "Unicode-3.0", "Unlicense", "Zlib",
    "LLVM-exception",  # exception id, after WITH
}


def normalise_licence(expr, key):
    """Cargo manifest licence -> SPDX expression, or refuse."""
    if not expr or not isinstance(expr, str):
        raise ValueError(f"no licence for {key}")
    # Legacy Cargo syntax: "/" meant OR ("MIT/Apache-2.0").
    norm = expr.replace("/", " OR ")
    norm = " ".join(norm.split())
    for token in norm.replace("(", " ").replace(")", " ").split():
        if token in ("AND", "OR", "WITH"):
            continue
        if token not in KNOWN_LICENCE_IDS:
            raise ValueError(
                f"unknown licence id {token!r} in {expr!r} for {key}; "
                f"verify it is a real SPDX id, then add it to "
                f"KNOWN_LICENCE_IDS")
    return norm


def load_licences(path, pkgs, allow_noassertion):
    """name@version -> normalised SPDX expression for every lock pkg."""
    keys = {f"{p['name']}@{p['version']}" for p in pkgs}
    if allow_noassertion:
        print("generate-sbom: WARNING --allow-noassertion: licences "
              "NOT asserted (fixture/emergency only)", file=sys.stderr)
        return {k: "NOASSERTION" for k in keys}
    lic_path = pathlib.Path(path)
    if not lic_path.is_file():
        raise ValueError(
            f"licence manifest not found: {lic_path} "
            f"(refresh it with scripts/refresh-sbom-licences.py)")
    try:
        data = json.loads(lic_path.read_text())
        manifest = data["packages"]
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError(f"bad licence manifest {lic_path}: {exc}")
    have = set(manifest)
    if have != keys:
        raise ValueError(
            "licence manifest does not match Cargo.lock: "
            f"missing={sorted(keys - have)[:5]} "
            f"extra={sorted(have - keys)[:5]}; refresh it with "
            "scripts/refresh-sbom-licences.py")
    return {k: normalise_licence(manifest[k], k) for k in keys}


def purl(pkg):
    return f"pkg:cargo/{pkg['name']}@{pkg['version']}"


def load_lock(path):
    raw = pathlib.Path(path).read_bytes()
    lock = tomllib.loads(raw.decode())
    pkgs = lock["package"]
    workspace = [p for p in pkgs if "source" not in p]
    registry = [p for p in pkgs if "source" in p]
    return raw, pkgs, workspace, registry


def resolve_deps(pkgs):
    """Map each package purl -> sorted dependency purls from the lock.

    Cargo.lock dependency strings are "name", "name version" or
    "name version (source)". Unresolvable entries are a hard error:
    silently dropping an edge would make the SBOM lie by omission.
    """
    by_name = {}
    for p in pkgs:
        by_name.setdefault(p["name"], []).append(p)
    graph = {}
    for p in pkgs:
        refs = []
        for dep in p.get("dependencies", []):
            parts = dep.split(" ")
            name = parts[0]
            cands = by_name.get(name, [])
            if len(parts) > 1:
                cands = [c for c in cands if c["version"] == parts[1]]
            if len(cands) != 1:
                raise SystemExit(
                    f"generate-sbom: cannot resolve dependency {dep!r} "
                    f"of {p['name']} {p['version']} ({len(cands)} candidates)"
                )
            refs.append(purl(cands[0]))
        graph[purl(p)] = sorted(set(refs))
    return graph


def timestamp():
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        dt = datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc)
    else:
        dt = datetime.datetime.now(datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_cyclonedx(pkgs, workspace, graph, version, lock_hash, ts, licences):
    root_ref = f"pkg:cargo/{ROOT_NAME}@{version}"
    components = []
    for p in sorted(pkgs, key=lambda x: (x["name"], x["version"])):
        comp = {
            "type": "library",
            "bom-ref": purl(p),
            "name": p["name"],
            "version": p["version"],
            "purl": purl(p),
            "licenses": [{"expression":
                          licences[f"{p['name']}@{p['version']}"]}],
            "properties": [
                {"name": "tunnello:workspace", "value": str("source" not in p).lower()}
            ],
        }
        if p.get("source"):
            comp["properties"].append({"name": "tunnello:source", "value": p["source"]})
        if p.get("checksum"):
            comp["hashes"] = [{"alg": "SHA-256", "content": p["checksum"]}]
        components.append(comp)
    dependencies = [
        {"ref": root_ref, "dependsOn": sorted(purl(p) for p in workspace)}
    ]
    for p in sorted(pkgs, key=lambda x: (x["name"], x["version"])):
        dependencies.append({"ref": purl(p), "dependsOn": graph[purl(p)]})
    h = lock_hash
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{h[:8]}-{h[8:12]}-5{h[13:16]}-a{h[17:20]}-{h[20:32]}",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": [
                {
                    "vendor": "Tunnello",
                    "name": "scripts/generate-sbom.py (Cargo.lock parser)",
                    "version": "3",
                }
            ],
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": ROOT_NAME,
                "version": version,
                "licenses": [{"expression": ROOT_LICENCE}],
            },
            "properties": [{"name": "tunnello:cargo-lock-sha256", "value": lock_hash}],
        },
        "components": components,
        "dependencies": dependencies,
    }


def build_spdx(pkgs, workspace, graph, version, lock_hash, ts, licences):
    def spdx_id(pkg):
        # SPDX IDs allow only [a-zA-Z0-9.-]: sanitise "_" in names
        # and "+" build metadata in versions (wasi 0.11.1+wasi-...,
        # caught by the official validator in lab.8). Collision is
        # checked by the caller.
        raw = f"{pkg['name']}-{pkg['version']}"
        return "SPDXRef-Package-" + "".join(
            ch if ch.isalnum() or ch in ".-" else "-" for ch in raw)

    id_by_purl = {purl(p): spdx_id(p) for p in pkgs}
    if len(set(id_by_purl.values())) != len(pkgs):
        raise SystemExit("generate-sbom: SPDX package ID collision")
    root_id = "SPDXRef-Package-tunnello-root"
    packages = [
        {
            "name": ROOT_NAME,
            "SPDXID": root_id,
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": ROOT_LICENCE,
            "licenseDeclared": ROOT_LICENCE,
            "supplier": "NOASSERTION",
        }
    ]
    for p in sorted(pkgs, key=lambda x: (x["name"], x["version"])):
        sp = {
            "name": p["name"],
            "SPDXID": spdx_id(p),
            "versionInfo": p["version"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": licences[f"{p['name']}@{p['version']}"],
            "licenseDeclared": licences[f"{p['name']}@{p['version']}"],
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": purl(p),
                }
            ],
        }
        if p.get("checksum"):
            sp["checksums"] = [
                {"algorithm": "SHA256", "checksumValue": p["checksum"]}
            ]
        packages.append(sp)
    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relatedSpdxElement": root_id,
            "relationshipType": "DESCRIBES",
        }
    ]
    for p in sorted(workspace, key=lambda x: x["name"]):
        relationships.append(
            {
                "spdxElementId": root_id,
                "relatedSpdxElement": spdx_id(p),
                "relationshipType": "DEPENDS_ON",
            }
        )
    for p in sorted(pkgs, key=lambda x: (x["name"], x["version"])):
        for dep_ref in graph[purl(p)]:
            relationships.append(
                {
                    "spdxElementId": spdx_id(p),
                    "relatedSpdxElement": id_by_purl[dep_ref],
                    "relationshipType": "DEPENDS_ON",
                }
            )
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{ROOT_NAME}-{version}",
        "documentNamespace": f"https://tunnello.top/sbom/{version}/{lock_hash[:16]}",
        "creationInfo": {
            "created": ts,
            "creators": ["Tool: scripts/generate-sbom.py (Cargo.lock parser)"],
        },
        "packages": packages,
        "relationships": relationships,
        "hasExtractedLicensingInfos": [],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lock", default="Cargo.lock")
    ap.add_argument("--version", default=None,
                    help="default: workspace version from Cargo.toml next to the lock")
    ap.add_argument("--out-dir", default="dist/sbom")
    ap.add_argument("--licences",
                    default=str(pathlib.Path(__file__).with_name(
                        "sbom-licences.json")),
                    help="licence manifest (default: next to this script)")
    ap.add_argument("--allow-noassertion", action="store_true",
                    help="assert NOASSERTION licences (fixtures only)")
    args = ap.parse_args(argv)

    lock_path = pathlib.Path(args.lock)
    if not lock_path.is_file():
        print(f"generate-sbom: lockfile not found: {lock_path}", file=sys.stderr)
        return 2
    version = args.version
    if not version:
        cargo_toml = lock_path.parent / "Cargo.toml"
        try:
            data = tomllib.loads(cargo_toml.read_text())
            version = data["workspace"]["package"]["version"]
        except Exception as exc:  # noqa: BLE001 - report, do not guess
            print(f"generate-sbom: cannot read version from {cargo_toml}: {exc}",
                  file=sys.stderr)
            return 2

    raw, pkgs, workspace, registry = load_lock(lock_path)
    lock_hash = hashlib.sha256(raw).hexdigest()
    graph = resolve_deps(pkgs)
    ts = timestamp()
    try:
        licences = load_licences(args.licences, pkgs,
                                 args.allow_noassertion)
    except ValueError as exc:
        print(f"generate-sbom: {exc}", file=sys.stderr)
        return 2
    cdx = build_cyclonedx(pkgs, workspace, graph, version, lock_hash, ts,
                          licences)
    spdx = build_spdx(pkgs, workspace, graph, version, lock_hash, ts,
                      licences)

    out = pathlib.Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    cdx_path = out / "sbom.cyclonedx.json"
    spdx_path = out / "sbom.spdx.json"
    cdx_path.write_text(json.dumps(cdx, indent=2) + "\n")
    spdx_path.write_text(json.dumps(spdx, indent=2) + "\n")

    print(f"lock_packages={len(pkgs)} workspace={len(workspace)} registry={len(registry)}")
    print(f"cyclonedx_components={len(cdx['components'])} file={cdx_path} "
          f"sha256={hashlib.sha256(cdx_path.read_bytes()).hexdigest()}")
    print(f"spdx_packages={len(spdx['packages'])} file={spdx_path} "
          f"sha256={hashlib.sha256(spdx_path.read_bytes()).hexdigest()}")
    asserted = sum(1 for v in licences.values() if v != "NOASSERTION")
    print(f"licences_asserted={asserted} "
          f"licences_noassertion={len(licences) - asserted}")
    print(f"cargo_lock_sha256={lock_hash}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
