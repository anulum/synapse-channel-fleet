<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Roadmap

Fleet is being brought to one common repository profile for our published
projects, in five waves. Each wave lands as one train with hosted CI green before the next
starts. Dates are not promised; the order is.

## Wave 1: currency and truth (in progress)

- Admit the current Core release (done: Core 0.99.84).
- Describe the repository as public to read and proprietary (done).
- The governance, development and architecture files the profile requires
  (done in this wave: issue and pull request templates, `.gitattributes`,
  Dependabot, `Makefile`, `requirements-dev.txt`, `tools/preflight.py`,
  `ARCHITECTURE.md`, ADR 0001, `VALIDATION.md`, this roadmap).
- The pre-commit, SBOM and security-audit workflows under the profile's names.
- Signed commits, with signatures required on `main`.
- The release: a signed version tag becomes a GitHub release with SLSA Build
  L2 provenance and a Sigstore bundle, never a package index (done; owner
  decision 2026-12-15).
- Release 0.15.0.

## Wave 2: test strength

- Line and branch coverage to 100 % for every module (done: the combined Linux
  and native Windows union covers 18,563 of 18,563 statements and branches and
  is gated at 100 %, with real behaviour only).
- Stateful property tests for the sync daemon, journal partitions and licence
  state (done: the sync daemon's peer schedule across outages and restarts, the
  peer journal lifecycle, and licence issue, trust and time); reviewed snapshot
  tests for the operator reports (done).
- Continuous fuzzing of the existing fuzz target and of licence parsing (done:
  ClusterFuzzLite with Atheris, and the Hypothesis target at fifty times its
  examples weekly), and mutation testing of licence verification and journal
  code with recorded kill-rate floors (done: 76 of 77 and 27 of 28 mutants).

## Wave 3: CI breadth

- ARM64 and free-threaded CPython lanes for the threaded daemon (done:
  `platforms.yml` runs both on every push and pull request, and weekly).
- macOS support (planned, owner decision 2026-12-17). The first macOS runs
  showed what a port needs: the writer identity mutex is a Linux abstract
  Unix socket, which macOS lacks, and every writer admission failed on it;
  descriptor checks read `/proc/self/fd`; durable journal writes need
  `F_FULLFSYNC`, because `fsync` on macOS does not reach the disk; and the
  kernel-denial tests use strace and seccomp. A port is a design of its own,
  and the lane returns with that design.
- Commit-trailer and workflow-history audits, pyright and docstring checks
  (done: `commit-trailers.yml`, `actions-history-audit.yml`, pyright in the
  checks job, and docstrings held by Ruff pydocstyle and a pydoclint budget).
- The pydoclint budget (done: from 410 findings in 13 rules to 72 in two on
  2026-12-17; the 72 are raises pydoclint cannot see, kept as a floor by the
  owner's decision).

## Wave 4: release supply chain

- SLSA Build L3: the signer moves into a reusable workflow once an
  Actionlint release accepts GitHub's `$/` call syntax.
- Release documents beside the SLSA provenance (done): the SBOM describes the
  installed release with a package URL on every component and on the root, a
  CycloneDX VEX document states every known vulnerability of a shipped
  component, and an ECMA-428 lifecycle document states the support policy.
- The security advisory format: CVSS v4.0, an SSVC decision and a CSAF document
  beside the VEX (format fixed in `SECURITY.md`; no advisory yet).
- Changelog news fragments with towncrier, and Hadolint over every tracked
  container build recipe (done).
- Conformance attestations beside those documents.
- Not applicable, with the reason: a container image scan, since Fleet
  publishes no image (its only Dockerfile builds the CI fuzzing image, which
  Hadolint lints); operational CRA vulnerability handling, until the owner sets
  the deployable-and-sellable trigger for Fleet (owner decision of 2026-12-06
  for repositories in development). PyPI and download metrics do not apply:
  Fleet is never published
  to a package index (owner decision 2026-12-15). Zenodo archives each GitHub
  release with a DOI under the licence entry Other (Not Open) (owner decisions
  2026-12-17).

## Wave 5: standards and proofs

- Compliance and practices documents, Cyber Resilience Act handling and a
  readiness record, and machine-checked proofs of the invariants the
  documentation claims.
