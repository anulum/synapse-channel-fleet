<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# CI and private supply-chain contract

Fleet separates independent release responsibilities instead of hiding them
inside one privileged workflow. Every third-party action is pinned to a full
commit SHA, workflow permissions default to none, and each job grants only the
access it needs.

| Workflow | Sole responsibility |
| --- | --- |
| `ci.yml` | Ruff, strict MyPy, workflow-contract validation, and the Python 3.10–3.13 package suite with the 95% coverage gate. |
| `compatibility.yml` | Build and install a Fleet wheel beside exact Core 0.99.5 and diagnostic Core 0.99.4. |
| `security.yml` | Bandit, hash-locked dependency audit, Gitleaks, ShellCheck, and typos. |
| `licence.yml` | REUSE compliance and the proprietary no-publication boundary. |
| `supply-chain.yml` | Build the sdist and wheel, smoke-install the wheel, generate the SBOM, digests, and unsigned provenance input. |
| `codeql.yml` | Least-privilege Python CodeQL analysis. |

The quality job applies strict MyPy to the package, all three CI tools, and
their dedicated tests. The supply-chain job creates a fresh virtual
environment from the hash-locked tools graph before it builds. The build uses
`--no-isolation` inside that environment so PEP 517 cannot resolve a second,
unreviewed dependency graph.

## Hash-locked environments

The human-edited inputs live in `.github/requirements/*.in`. Their paired
`.txt` files pin the complete transitive graph and every accepted distribution
hash. CI installs external Python dependencies only with `--require-hashes`.
The local Fleet source or built wheel is then installed with `--no-deps`, so
package metadata cannot initiate an unreviewed resolution.

- `requirements-test.txt` binds the exact Core 0.99.5 product environment.
- `requirements-core-nminus1.txt` binds the diagnostic Core 0.99.4
  environment. Fleet's wheel metadata remains pinned to 0.99.5; the diagnostic
  validator is the only accepted check in this intentionally inconsistent
  environment.
- `requirements-tools.txt` extends the current product environment with the
  SBOM, audit, and REUSE tools.

Regenerate a lock from the repository root with a Python 3.10-compatible
universal resolution:

```bash
uv pip compile \
  --python-version 3.10 \
  --universal \
  --generate-hashes \
  --no-header \
  --no-emit-package pip \
  .github/requirements/requirements-test.in \
  --output-file .github/requirements/requirements-test.txt
```

Use the corresponding input and output names for the other two locks. Review
the full diff, retain the proprietary SPDX header, and run the focused
contract tests before proposing the update.

Dependency installation has exactly three bounded attempts. Tests, scans,
builds, validators, and publication-boundary checks are never retried.

## Artifact evidence

The supply-chain job uploads one private CI artifact containing:

- the Fleet wheel and source distribution;
- a CycloneDX JSON dependency SBOM;
- `SHA256SUMS` for every uploaded evidence file; and
- `provenance-input.json`, a deterministic in-toto Statement v1 carrying a
  SLSA provenance v1 predicate.

The provenance input binds the source repository, ref, commit, workflow, runner
and Python version, every built subject digest, and the exact released Core
0.99.5 wheel digest already verified by RC02. The builder creates the file
owner-only and refuses symlinks, duplicate artifact names, oversized files,
malformed hashes, and replacement of an existing output.

`provenance-input.json` is deliberately **unsigned input**, not an attestation
and not release provenance. A later authorized private-delivery ceremony must
sign or attest the exact candidate and bind the delivery channel. CI has no
`id-token: write`, package-write, release, Twine, or PyPI publication
permission.

## Focused maintenance checks

Run only the checks for this CI contract on a loaded workstation:

```bash
python tools/check_ci_contract.py .
python tools/check_licence_boundary.py .
pytest -q \
  tests/test_build_provenance_input.py \
  tests/test_check_ci_contract.py \
  tests/test_check_licence_boundary.py \
  --cov=tools --cov-branch --cov-fail-under=100
```

Hosted repository CI owns the exhaustive package suite and multi-version
execution.
