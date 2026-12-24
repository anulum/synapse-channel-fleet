<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — security policy and private-delivery dispositions
-->

# Security Policy

## Supported versions

The current `0.15.2` enterprise line receives security fixes. Older lines are
not maintained; upgrade to the current release. Each release carries
`cle.json`, a lifecycle document in the Common Lifecycle Enumeration (ECMA-428)
that states this for machines: the release's `released` event and, from the
same moment, `endOfSupport` for every earlier version under the
`current-release` support definition.

Python 3.11 or newer is required. CI qualifies stable CPython 3.11 through
3.15 against the exact Core dependency (`synapse-channel==0.99.81`).
The [Fleet threat model](docs/THREAT_MODEL.md) describes deployment trust
boundaries, security controls and residual risks.

## Reporting a vulnerability

Please report security issues privately — do **not** open a public issue.

- Email `protoscience@anulum.li` with `[SECURITY]` in the subject.
- Authorised repository holders may also open a private GitHub Security
  Advisory on this repository.

Expect an acknowledgement within 72 hours and, for a confirmed vulnerability, a
remediation plan and target timeline aligned with severity.

A live `/.well-known/security.txt` endpoint is **not** claimed as published for
this privately delivered product; public security-contact publication remains
held for explicit owner authorisation.

## Security advisories

A confirmed vulnerability in Fleet itself is published as a GitHub repository
security advisory when its fix is released. Each advisory carries:

- **Severity in CVSS v4.0:** the full vector and the base score (CVSS-B), and
  the threat-adjusted score (CVSS-BT) when exploitation is known.
- **An SSVC decision** on CISA's tree, with the four decision points it rests
  on: exploitation, automatable, technical impact, and mission and well-being,
  and the outcome Track, Track\*, Attend or Act.
- **The affected and fixed versions** as package URL version ranges for
  `pkg:github/anulum/synapse-channel-fleet`, the same component the release
  SBOM, VEX and lifecycle documents name.

The fixing release also carries the advisory as a CSAF document beside its
VEX document, covered by `SHA256SUMS` and the release's provenance. The document
is made from a reviewed entry in `security/advisories.json`, which states the
CVSS vectors and the four SSVC points. The release build works out the CVSS v3.1
score and the SSVC decision itself, and refuses an entry or a document that the
published schemas do not accept. The document is named
`synapse-fleet-ghsa-xxxx-xxxx-xxxx.json` after its advisory.

CSAF 2.0 is the ratified OASIS Standard and has no CVSS v4.0 or SSVC fields, so
until CSAF 2.1 is approved the document carries the CVSS v4.0 vector and the
SSVC decision in its notes, beside the CVSS v3.1 score CSAF 2.0 can hold; it
moves to CSAF 2.1's own fields once that version is an OASIS Standard. The VEX
document covers the shipped dependencies, so a vulnerability in Fleet itself is
stated by its advisory and CSAF document. No advisory has been published so far,
so the register is empty and no release carries such a document yet.

## Vulnerability exploitability (VEX)

Each release's `vex.cdx.json` states, for every known vulnerability of a
component the release installs, whether the release is affected. The release
workflow audits the runtime lock with pip-audit when it builds the release; a
reported vulnerability ships only with a reviewed analysis in
`security/vex-analyses.json` (`not_affected` with its CycloneDX
justification, `false_positive` or `resolved`), and the document names each
one's aliases and refers to its component in the release SBOM. An empty
`vulnerabilities` list means that no vulnerability was known for any shipped
component when the release was built. The document is covered by
`SHA256SUMS` and the release's SLSA provenance like every other file.

## Offline artefact verification

SYNAPSE Fleet is distributed to licensees as GitHub releases of signed version
tags, and never on PyPI or any other package index. A release carries the
wheel (`.whl`), the deterministic repacked source distribution (`.tar.gz`), the
CycloneDX SBOM of what the release installs (`sbom.cdx.json`), its
CycloneDX VEX document (`vex.cdx.json`), its lifecycle document
(`cle.json`), the provenance input
(`provenance-input.json`), `SHA256SUMS`, and a Sigstore bundle of SLSA
provenance signed by `sbom.yml`, whose signature is recorded in the public
Sigstore transparency log. Verify every file before installation:

1. **Artefact digests (`SHA256SUMS`):** `sha256sum --check --strict SHA256SUMS`
   in the directory holding the downloaded files.
2. **SLSA provenance:** verify each file against the release's bundle, the
   signing workflow, the tag and a GitHub-hosted runner:

   ```bash
   gh attestation verify synapse_channel_fleet-0.15.2-py3-none-any.whl \
     --repo anulum/synapse-channel-fleet \
     --bundle synapse-channel-fleet-v0.15.2-provenance.sigstore.json \
     --signer-workflow anulum/synapse-channel-fleet/.github/workflows/sbom.yml \
     --source-ref refs/tags/v0.15.2 \
     --deny-self-hosted-runners
   ```

3. **Offline DSSE v1 Ed25519 provenance:** When a private delivery includes a
   signed DSSE v1 envelope (`application/vnd.in-toto+json`), verify it offline
   against the operator-pinned Ed25519 public key before installation:

   ```bash
   python tools/build_provenance_input.py \
     --verify-dsse dist/provenance-input.dsse.json \
     --verification-key release-signing.pub
   ```

   Verification fails closed on symlinked or oversized inputs, duplicate JSON
   keys, non-finite JSON constants, algorithm or key-identifier mismatches,
   duplicate signature key identifiers, invalid Ed25519 signatures, and
   non-SLSA v1 payloads.
4. **Deterministic source archive boundary:** `tools/repack_sdist.py` normalises
   archive timestamps, permissions, ownership, and ordering while refusing
   symlinks, path traversal, case/Unicode collisions, and forbidden internal,
   private, runtime, or secret paths (`docs/internal/`, `.git/`, `.venv/`,
   `.coordination/`, `.env*`, `*.pid`, `*.key`, `*.pem`, `*.db`, `*.sqlite*`).
   As documented in [`docs/ci-supply-chain.md`](docs/ci-supply-chain.md), the
   source distribution intentionally retains the public regression tests
   (`tests/*.py`), public tools (`tools/*.py`), and maintained workflows
   (`.github/workflows/*.yml`) so recipients can run the workflow-contract and
   regression suite from an unpacked source archive.

## Private-delivery release-integrity dispositions

Every standard repository release-integrity row is accounted for explicitly
below; no row is silently omitted.

| Checklist row | Disposition | Reason | Activation condition |
| --- | --- | --- | --- |
| `release-workflow` | Active (GitHub releases; no package index, owner decision 2026-12-15) | For a pushed version tag, `sbom.yml` builds and reproduces the payload, signs SLSA provenance for it, verifies every file, and creates the GitHub release. `tools/check_licence_boundary.py` forbids `pypa/gh-action-pypi-publish`, `twine upload` and `packages: write` in every workflow, allows `gh release` only in `sbom.yml`, `contents: write` only there and in `docs.yml`, and `id-token: write` only in `sbom.yml`, `scorecard.yml`, `docs.yml` and `ci.yml`. | PyPI and registry trusted publishing stay off; the owner decided against a package index. |
| `package-identity` | Enforced (proprietary private boundary) | `pyproject.toml` declares `license = "LicenseRef-SYNAPSE-Enterprise"`, `Private :: Do Not Upload`, and `license-files = ["LICENSE", "LICENSES/*.txt"]`, verified in CI alongside `REUSE.toml` (`version = 1`, `precedence = "closest"`). | Retained permanently for proprietary builds; revisited only if the owner authorises a separate public distribution tier. |
| `citation` | Active (Zenodo archive of each GitHub release, owner decision 2026-12-17) | Zenodo's GitHub integration archives each GitHub release under the metadata in `.zenodo.json`: public metadata and files, Zenodo's licence entry `other-closed` (Other (Not Open)) for the proprietary licence, a description naming `LicenseRef-SYNAPSE-Enterprise`, and no claimed DOI; Zenodo assigns the DOI. `CITATION.cff` and `codemeta.json` name the concept DOI 10.5281/zenodo.25324835, which resolves to the newest release. The product is licensed under signed enterprise agreements and is not published to a package index. | Active since 0.15.1. |
| `security-response` | Active (public repository, private reporting) | Private reporting via `protoscience@anulum.li` (`[SECURITY]`) and authorised repository advisories is documented here; live `/.well-known/security.txt` is not claimed published. | Owner authorisation to publish a live web `/.well-known/security.txt` endpoint. |
| `source-distribution` | Active (regression-support sdist + fail-closed private exclusion) | `MANIFEST.in` retains `tests/*.py`, `tools/*.py`, `.github/workflows/*.yml`, `SECURITY.md`, `REUSE.toml`, and `NOTICE.md` while pruning `docs/internal`, and `tools/repack_sdist.py` fails closed on any internal, private, or secret member. | Reassessed only if the recipient verification contract stops testing unpacked source archives. |
