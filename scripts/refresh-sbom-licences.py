#!/usr/bin/env python3
"""Refresh scripts/sbom-licences.json from `cargo metadata` (lab.9).

Cargo.lock carries no licence data, so lab.8 SBOMs asserted
NOASSERTION for every package. The licence each crate declares in
its own manifest is available from cargo metadata; this script
extracts exactly name@version -> licence expression (no local paths,
no other metadata) into the checked-in manifest that
scripts/generate-sbom.py consumes. Run it whenever Cargo.lock
changes:

  cargo metadata --format-version 1 --offline > /tmp/metadata.json
  scripts/refresh-sbom-licences.py /tmp/metadata.json

Exit 0 on success, 2 on usage/IO/missing-licence error. A package
without a declared licence is a hard error, never silently
NOASSERTION: a human must look at that crate first.
"""
import datetime
import json
import pathlib
import sys


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print(__doc__.splitlines()[0], file=sys.stderr)
        print("usage: refresh-sbom-licences.py <cargo-metadata.json>",
              file=sys.stderr)
        return 2
    try:
        meta = json.loads(pathlib.Path(argv[0]).read_text())
    except (OSError, ValueError) as exc:
        print(f"refresh-sbom-licences: cannot read metadata: {exc}",
              file=sys.stderr)
        return 2
    packages = {}
    missing = []
    for pkg in meta.get("packages", []):
        key = f"{pkg['name']}@{pkg['version']}"
        licence = pkg.get("license")
        if not licence:
            missing.append(key)
        elif key in packages and packages[key] != licence:
            print(f"refresh-sbom-licences: conflicting licence for {key}",
                  file=sys.stderr)
            return 2
        else:
            packages[key] = licence
    if missing:
        print("refresh-sbom-licences: packages without a declared "
              f"licence: {sorted(missing)}", file=sys.stderr)
        return 2
    if not packages:
        print("refresh-sbom-licences: metadata has no packages",
              file=sys.stderr)
        return 2
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    out = {
        "schema": 1,
        "source": (
            f"cargo metadata --format-version 1 --offline ({today}): "
            "license field declared in each crate manifest; workspace "
            "crates MIT. Refresh with scripts/refresh-sbom-licences.py "
            "whenever Cargo.lock changes; generate-sbom.py refuses "
            "missing/extra entries."
        ),
        "packages": dict(sorted(packages.items())),
    }
    dest = pathlib.Path(__file__).with_name("sbom-licences.json")
    dest.write_text(json.dumps(out, indent=1) + "\n")
    print(f"sbom-licences: {len(packages)} packages -> {dest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
