<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Validation

This document says how Fleet is tested, which gates a change must clear and
where the evidence of each qualification is kept. It claims nothing beyond
those records.

## Test suite

- `tests/` holds unit tests, real-runtime profiles against throwaway local Core
  hubs, property tests, stateful property tests of the sync daemon's peer
  schedule, the peer journal's whole lifecycle and licence issue, trust and
  time, reviewed snapshots of the operator reports, and a fuzz target.
  Time and remote transports are
  injected where practical; cases that need external hosts or hardware are
  gated and say so.
- CI runs the package suite on CPython 3.11 to 3.15 on Linux, split into
  shards, and enforces an aggregate line-and-branch coverage floor of
  **95.71 %** (`fail_under` in `pyproject.toml`). The Windows-specific locking,
  handle and custody tests run natively on a Windows runner. The union of all
  five Linux ledgers with that Windows ledger, for the same commit, is held to
  **100 %**: every statement and branch of the package runs on Linux or on the
  native Windows runner, and code that only runs on Windows counts where Windows
  ran it. The repository tooling in `tools/` is held to **100 %** branch
  coverage separately.
- No floor ever falls.

Run the static gates locally with `python tools/preflight.py`. The tests run
in hosted CI on every push; a full local run is `python -m pytest`.

## CI gates

Every workflow and its sole responsibility is listed in the
[CI and supply-chain guide](docs/ci-supply-chain.md). In short:

| Gate | Workflow |
| --- | --- |
| Ruff, strict mypy, pyright, the docstring consistency budget (pydoclint), the workflow contract, the API break gate, Semgrep, the package suite and the coverage floor | `ci.yml` |
| The exact Core release and the diagnostic Core matrix | `compatibility.yml` |
| Declared dependency floors | `dependency-compatibility.yml` |
| Bandit, lock audits, OSV-Scanner, Gitleaks, Actionlint, Zizmor, ShellCheck, typos and the action-pin check | `security-audit.yml` |
| REUSE and the proprietary no-publication boundary | `licence.yml` |
| Package build, SBOM, provenance input, reproducible digests and, for a version tag, the signed SLSA provenance and the verified GitHub release | `sbom.yml` |
| CodeQL | `codeql.yml` |
| YAML, Markdown, TOML and prose hooks | `pre-commit.yml` |
| Strict documentation build with its WCAG 2.2 AA audit | `docs.yml` |
| Links in tracked Markdown | `link-check.yml` |
| Published OpenSSF Scorecard of the default branch | `scorecard.yml` |
| Weekly mutation kill rates of the licence gate (floor 76/77) and journal codec (27/28) | `mutation.yml` |
| Lean proofs of the journal replay, their axioms and the conformance table | `formal.yml` |
| The package suite on Linux ARM64 and free-threaded CPython 3.14t | `platforms.yml` |
| The commit message policy on every pushed commit, forward from its introduction | `commit-trailers.yml` |
| Every failed or cancelled run of main repaired by a later run of the same workflow, branch and event | `actions-history-audit.yml` |
| Coverage-guided fuzzing of licences and peer journals, and the Hypothesis journal fuzz target at fifty times its examples | `clusterfuzzlite.yml` |
| Dependency review of pull requests | `dependency-review.yml` |

The workflow contract (`tools/check_ci_contract.py`) holds every workflow to
pinned actions, least privilege, hosted runners and its required commands, so
a gate cannot be weakened without failing CI.

## Qualification records

- [Cross-hub validation](docs/cross-hub-validation.md) records which exact
  packages, hosts, routes and cases were qualified across physical machines,
  and what was not.
- [Core compatibility](docs/core-compatibility.md) records the exact Core
  release, its digest, the diagnostic test window and the immutable evidence
  profiles.
- The cross-hub demonstrations ([demo evidence](docs/cross-hub-demo-evidence.md),
  [dependency unblock](docs/cross-hub-dependency-unblock.md),
  [federated trace](docs/cross-hub-otel-federated-trace.md) and
  [partition drill](docs/cross-hub-partition-drill.md)) each name the build and
  the run they report.

## What is not validated

The package's declared status is alpha. macOS is not supported yet; its
support is planned. [ROADMAP.md](ROADMAP.md) lists the work that closes
these gaps.
