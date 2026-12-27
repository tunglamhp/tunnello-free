# Dependency licences — practical distribution obligations

[Tiếng Việt](licences.md)

Source: `scripts/sbom-licences.json` at the lab.13 lock (unchanged
since lab.10) — real licences for
all 333/333 `Cargo.lock` entries (326 registry packages + 7
workspace crates), from the licence field declared in each crate
manifest via `cargo metadata`; the official SBOM validators PASS.
The SBOM shipped with the lab build (CycloneDX 333 components +
SPDX 338 packages) is the distribution reference.

This page is practical operating information, **not a legal
conclusion and not legal advice**. Licences have not been legally
reviewed crate by crate; the BLOCK stands — a lawyer must review
before any commercial/hosted step. The SBOM covers the whole
`Cargo.lock`, not each binary: before distributing, check which
crates actually compile into each binary (broker/client/acme) —
per-binary reachability has not been measured yet.

## MPL-2.0 — 5 crates, no alternative branch

| Crate | Version | Expression |
|---|---|---|
| crypto-glue | 0.2.3 | MPL-2.0 |
| webauthn-rs | 0.6.3 | MPL-2.0 |
| webauthn-rs-core | 0.6.3 | MPL-2.0 |
| webauthn-rs-proto | 0.6.3 | MPL-2.0 |
| webauthn-attestation-ca | 0.6.3 | MPL-2.0 |

Practical obligations when distributing a binary containing these
crates (MPL-2.0 file-level copyleft, in short):

- Keep the MPL files' licence/copyright notices; ship the MPL-2.0
  text and notices in the distribution package (notices file).
- Recipients must be told where the MPL files'/crates' source is and
  be able to get the exact version used (point to crates.io / the
  shipped SBOM); modifications to MPL files stay under MPL-2.0 and
  their source must be published when distributing.
- The rest of the product (MIT core) is not pulled wholesale under
  strong copyleft, provided the MPL obligations above are met for
  the MPL part — a lawyer must confirm this before any sale.
- MPL includes a patent grant with a patent-litigation termination
  clause; it grants no trademark rights.

## LGPL-2.1-or-later — only one branch of an OR expression

| Crate | Version | Expression |
|---|---|---|
| r-efi | 5.3.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later |
| r-efi | 7.2.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later |

Practical approach: take r-efi under MIT or Apache-2.0, record that
choice in the distribution notices file, and keep the corresponding
copyright/licence notices; once that branch is chosen, LGPL
obligations are not operated for this crate (a lawyer should confirm
how the choice is recorded). Also verify whether r-efi actually
lands in the shipped Linux binaries or only sits in the lock for
other targets — no claim either way until measured per binary.

## The rest of the licence landscape (333 entries)

MIT OR Apache-2.0: 168 (+50 in reverse order, +11 legacy slash
syntax, +1 "Apache-2.0 / MIT"); MIT: 43 (including the 7 workspace
crates); Unicode-3.0: 18 (+1 AND combination); Unlicense OR MIT: 11;
Apache-2.0: 6; MPL-2.0: 5; CDLA-Permissive-2.0: 3; Apache-2.0 WITH
LLVM-exception OR Apache-2.0 OR MIT: 3; Apache-2.0 OR ISC OR MIT: 3;
r-efi (OR including LGPL): 2; ISC: 2; BSD-2-Clause OR Apache-2.0 OR
MIT: 2; one each of Zlib OR Apache-2.0 OR MIT, MIT OR Apache-2.0 OR
BSD-1-Clause, BSD-3-Clause, Apache-2.0 AND ISC. Total 333.

## Binary distribution checklist (practical, pending lawyer review)

- THIRD-PARTY-NOTICES in the package: name/version/licence/notices
  for every crate actually in the binary.
- MPL-2.0 + MIT/Apache-2.0 licence texts in the package.
- A way to get the exact source of the 5 MPL crates as used.
- The MIT/Apache-2.0 choice for r-efi recorded in the notices.
- CycloneDX/SPDX SBOM in the package, as in the lab.13 build.
- No use of upstream trademarks.
- Unsigned status (`signed=0 signed2=0`) stated separately — it is
  unrelated to licences and lifts no signing/trademark/hosted BLOCK.
