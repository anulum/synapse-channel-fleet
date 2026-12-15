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

The current `0.14.0` enterprise line receives security fixes. Older lines are
not maintained; upgrade to the current privately delivered release.

Python 3.11 or newer is required. CI qualifies stable CPython 3.11 through
3.15 against the exact Core dependency (`synapse-channel==0.99.78`).
The [Fleet threat model](docs/threat-model.md) describes deployment trust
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

## Offline artefact verification

SYNAPSE Fleet is distributed exclusively through private enterprise channels
and never publishes to public PyPI, public GitHub Releases, or public
transparency logs. Recipients verify every delivered candidate offline:

1. **Artefact digests (`SHA256SUMS`):** Verify the SHA-256 digests of the
   delivered wheel (`.whl`), deterministic repacked source distribution
   (`.tar.gz`), CycloneDX dependency SBOM (`sbom.cdx.json`), and provenance
   input (`provenance-input.json`).
2. **Offline DSSE v1 Ed25519 provenance:** When a private delivery includes a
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
3. **Deterministic source archive boundary:** `tools/repack_sdist.py` normalises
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
| `release-workflow` | Not applicable (private delivery) | `tools/check_licence_boundary.py` forbids `pypa/gh-action-pypi-publish`, `twine upload`, `gh release`, `id-token: write`, `packages: write`, and `contents: write`. Artefacts are built in isolated hash-locked environments and delivered privately with offline DSSE v1 Ed25519 signing. | Explicit owner authorisation to enable hosted publication and registry trusted publishing. |
| `package-identity` | Enforced (proprietary private boundary) | `pyproject.toml` declares `license = "LicenseRef-SYNAPSE-Enterprise"`, `Private :: Do Not Upload`, and `license-files = ["LICENSE", "LICENSES/*.txt"]`, verified in CI alongside `REUSE.toml` (`version = 1`, `precedence = "closest"`). | Retained permanently for proprietary builds; revisited only if the owner authorises a separate public distribution tier. |
| `citation` | Deferred (no public `CITATION.cff` or `.zenodo.json`) | The product is privately delivered under signed enterprise agreements rather than publicly archived on Zenodo or public registries. | Explicit owner authorisation of a public release and archival DOI workflow. |
| `security-response` | Active (public repository, private reporting) | Private reporting via `protoscience@anulum.li` (`[SECURITY]`) and authorised repository advisories is documented here; live `/.well-known/security.txt` is not claimed published. | Owner authorisation to publish a live web `/.well-known/security.txt` endpoint. |
| `source-distribution` | Active (regression-support sdist + fail-closed private exclusion) | `MANIFEST.in` retains `tests/*.py`, `tools/*.py`, `.github/workflows/*.yml`, `SECURITY.md`, `REUSE.toml`, and `NOTICE.md` while pruning `docs/internal`, and `tools/repack_sdist.py` fails closed on any internal, private, or secret member. | Reassessed only if the recipient verification contract stops testing unpacked source archives. |
