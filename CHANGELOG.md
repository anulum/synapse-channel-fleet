<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — change history
-->

# Changelog

## [Unreleased]

Changes not yet released are news fragments in
[`changelog.d/`](changelog.d/README.md); at a release, `towncrier build`
writes them here as the new version's section.

<!-- towncrier release notes start -->

## [0.15.2] - 2026-12-20

### Added

- **Changelog news fragments with towncrier.** Unreleased changes are now news
  fragments in `changelog.d/`, one file per change named `+<slug>.<type>.md`
  with one of the Keep a Changelog types, and towncrier 26.9.0, added to the
  tools lock, writes them into this file at a release under the start marker,
  through `changelog.d/template.md.j2`, in the style of the earlier sections.
  `tools/check_changelog_fragments.py` checks every fragment's name and text and
  the start marker as a commit hook and in the `checks` job, and with
  `--release` that a release has built them; `sbom.yml` renders them on every
  push and runs the release check for a tag. `tools/check_api_breaks.py` also
  reads `changed` and `removed` fragments as declarations of a public API
  break, and refuses a fragment that is not UTF-8. The `assurance` group's
  virtualenv pin now matches the 21.17.5 the tools lock already held.
- **Every release carries a CycloneDX VEX document.** `vex.cdx.json` sits
  beside `sbom.cdx.json` in the release, covered by `SHA256SUMS` and the SLSA
  provenance. The release workflow audits the runtime lock with pip-audit, and
  `tools/build_release_vex.py` states every reported vulnerability of a shipped
  component with its reviewed analysis from `security/vex-analyses.json`, its
  aliases and a BOM-Link to the component in the SBOM, which now has a serial
  number derived from the release. A vulnerability without exactly one analysis,
  an analysis in a state a release may not ship with, a stale analysis, or an
  audit that does not cover exactly the SBOM's components stops the release;
  both documents are validated against the CycloneDX 1.6 schema. `SECURITY.md`
  explains how to read the document.
- **Every release carries a lifecycle document (ECMA-428).** `cle.json`, in the
  Common Lifecycle Enumeration 1.0.0, states the support policy of `SECURITY.md`
  for machines: a `released` event for the version and, from the same moment,
  `endOfSupport` for every earlier version under the `current-release` support
  definition. `tools/build_release_cle.py` writes it from the version, the
  release tags reachable from the commit and the commit's time; the release
  workflow validates it against the CLE 1.0.0 schema, downloaded and checked
  against its pinned SHA-256, and covers it with `SHA256SUMS` and the SLSA
  provenance like every release file.
- **Hadolint lints every container build recipe.** The security audit
  installs Hadolint 2.16.1 with the other pinned scanners, checked against its
  SHA-256 before it is made executable, and `tools/run_hadolint.sh` lints every
  tracked Dockerfile and Containerfile, in any directory and under any case, at
  Hadolint's strictest threshold, `style`. Its JSON report and exit status are
  kept as scan evidence and classified as clean, findings or did-not-run like
  the other scanners, and the workflow contract requires the step. The
  ClusterFuzzLite build image's Dockerfile, the only one tracked, has no
  finding.
- **The security advisory format is fixed.** `SECURITY.md` now says what every
  Fleet security advisory carries: the CVSS v4.0 vector with the base and, where
  exploitation is known, the threat-adjusted score; an SSVC decision on CISA's
  tree with its four decision points; and the affected and fixed versions as
  ranges of `pkg:github/anulum/synapse-channel-fleet`, the component the release
  SBOM, VEX and lifecycle documents name. The fixing release carries the
  advisory as a CSAF document beside its VEX; CSAF 2.0 holds the CVSS v4.0 vector
  and the SSVC decision in its notes until CSAF 2.1, which has fields for both,
  is an OASIS Standard.

### Fixed

- **The release SBOM describes what a release installs.** It was generated from
  the test lock, so it listed the test and lint tools (bandit, build, mypy and
  others) as if Fleet shipped them, and it had no root component. The release
  workflow now installs the wheel into an environment without pip against
  `.github/requirements/requirements-runtime.txt`, a new hash lock of the
  package's runtime dependencies at the test lock's versions, which the
  security audit checks with pip-audit like every lock. `cyclonedx-py
  environment` describes that environment with Fleet as the root, and
  `tools/finish_release_sbom.py` names the root
  `pkg:github/anulum/synapse-channel-fleet@v<version>`, adds the repository as
  its VCS reference, and refuses an SBOM whose root is not the release or whose
  components lack their own `pkg:pypi` package URLs. The smoke test runs in the
  same environment, so it proves the runtime lock is enough.
- **Zenodo records Fleet under a closed licence.** The 0.15.1 archive was
  published open access under CC BY 4.0, Zenodo's default, because
  `.zenodo.json` named no licence and Zenodo's GitHub integration ignored
  `"access_right": "closed"`. Fleet is proprietary
  (`LicenseRef-SYNAPSE-Enterprise`). `.zenodo.json` now names Zenodo's
  licence entry `other-closed` (Other (Not Open)), states the access Zenodo
  gives the archive (`open`, as the source is public to read on GitHub), and
  its description says that reading the source grants no right to use it. The
  0.15.1 record itself is corrected in Zenodo by its owner.

## [0.15.1] - 2026-12-17

### Added

- **The documentation site is published.** After the strict build and the
  WCAG 2.2 AA audit pass on a push to main, `docs.yml` keeps the site as a
  GitHub Pages artifact and a `deploy` job publishes it, holding only
  `pages: write` and `id-token: write`. Pull requests still build and audit the
  site and publish nothing. The CI contract and the licence boundary allow the
  Pages actions and the OIDC token in `docs.yml` alone and hold the deploy job
  to the audited site of main.
- **Repository status at a glance.** The README opens with badges for CI,
  CodeQL, fuzzing, the security audit, the link check, the documentation build
  and the published OpenSSF Scorecard result, with the licence, the commercial
  contact, the supported Python versions and Ruff. The funding file lists the
  same sponsorship routes as the open-source core next to the commercial
  contact, so the repository page shows them.
- **Docstring consistency budget.** pydoclint 0.12.0 joins the test lock, and
  `tools/check_docstring_budget.py` counts its findings over `src` per rule,
  with the options in `[tool.pydoclint]` (numpy style, short docstrings
  skipped), against the ceilings in `tools/docstring_budget.toml`: 410
  findings in 13 rules at its start. A rise fails, and so does an unrecorded fall, so
  the ceilings only come down; there is no list of excused findings. The
  checks job and a pre-commit hook run it, the workflow contract requires it,
  and its tests reach 100 % of its lines and branches with real pydoclint runs.
  Ruff's pydocstyle rules keep public docstring coverage at 100 %. Together
  they meet the amended Tier 0 row C23, which no longer names interrogate.

- **pyright as a second type checker.** The checks job runs pyright 1.1.414 in
  standard mode over the package, installed by `npm ci` from the integrity-hashed
  lock in `.github/pyright/`, with no install scripts; Dependabot proposes its
  updates monthly. Its 23 first findings were fixed without a change in
  behaviour: `Protocol` members now end in `...`; the Windows API object
  declares the attributes it loads only on Windows, and a failed open is
  converted to an integer before `check_boolean` judges it, so a failed handle
  is never passed on; a probe failure
  carries its literal kind; the journal merkle command keeps the receipt's view
  in its own branch; and the native input path returns the opened descriptor.
- **Weekly audit of the workflow history of main.**
  `actions-history-audit.yml` lists the latest 500 runs of main with a
  read-only token and fails on any failed or cancelled run that no later run
  of the same workflow, branch and event repaired, and on any run whose
  identity is ambiguous. The classifier, `tools/audit_github_actions_history.py`,
  comes from SYNAPSE CHANNEL with its tests and is measured in the complete
  tools coverage gate.
- **Forward-only audit of pushed commit messages.** `commit-trailers.yml`
  runs the commit message policy (Conventional Commits subject, one `Seat:` and
  one authorship trailer, no vendor attribution trailers, no internal
  coordination identifiers in the body) on every commit a push or pull request
  brings, and weekly on everything since the audit was introduced. The CI
  contract registers it.
- **Linux ARM64 and free-threaded CPython lanes.** `platforms.yml` runs the
  whole package suite on Linux ARM64 (CPython 3.14) and on free-threaded
  CPython 3.14t with the GIL held off and checked once Fleet and its runtime
  dependencies are imported, on every push to main, every pull request, weekly
  and on dispatch, with Harden-Runner on every lane. The CI wheel install
  computes the wheel digest in Python, so it needs no `sha256sum`. macOS
  support is planned: a first macOS lane showed that the port is its own
  piece of work (the writer identity mutex is a Linux abstract Unix socket,
  descriptor checks read `/proc/self/fd`, durable journal writes need
  `F_FULLFSYNC`, and the kernel-denial tests use strace and seccomp), so the
  owner decided to treat macOS as planned and the lane was removed.
  `ROADMAP.md` records what the port needs.
- **Stateful property test of the sync daemon's peer schedule.** A Hypothesis
  state machine drives two scripted peers through publishing, outages and
  recoveries, time, cycles (also exactly at a peer's due time) and restarts
  through the real `run` loop, and after every step holds the daemon to a
  model: the mirror equals the events published before each peer's last
  success, consecutive and earlier failures follow every outcome and restart,
  the next attempt is the poll interval or the exponential backoff, and the
  next cycle delay is the time to the earliest due peer. Planted defects (lost
  earlier failures, a backoff off by one second, a due check off by one, a
  restart that keeps the failure run) are found.
- **Stateful property test of licence issue, trust and time.** A Hypothesis
  state machine issues licences with any of four keys, trusts and revokes keys,
  lets time pass, sets the clock at the exact 300 s skew edges of issue and
  expiry, resizes the fleet and tampers with the signed file, and after every
  step holds `verify_licence` on the real files to an independent model of the
  licence rules, including the exact scope of an accepted licence. Planted
  defects (an ignored revocation, an expiry or issue check off by one second,
  a hub limit off by one) are found.
- **Mutation floors recorded at 76/77 and 27/28.** The first hosted mutation
  run killed 70 of 77 licence gate mutants and 25 of 28 journal codec mutants.
  New tests kill the meaningful survivors: a licensee named in non-ASCII text
  verifies against the issuer's UTF-8 signature, a licence issued at the epoch
  without expiry verifies, a verified licence is immutable, unavailable and
  unreadable files name the operating-system reason, NaN and infinity cannot
  be signed, class metadata is never a known event kind, and the journal line
  is pinned as sorted, compact, ASCII-escaped JSON. The two remaining
  survivors are equivalent mutants, documented in `tools/mutation_targets.toml`.
- **Reviewed snapshots of operator reports.** The ops report, fleet health,
  the observed view (with and without a checkpoint), the incident timeline and
  the journal recovery line are compared with exact text in `tests/snapshots/`,
  so a change in wording, order or spacing fails with a unified diff.
  `FLEET_UPDATE_SNAPSHOTS=1` regenerates them for review; the workflow contract
  refuses the variable in CI, and a snapshot no test names fails. The helper
  needs no new dependency.
- **Continuous fuzzing of licences and peer journals.**
  `tools/fuzz_fleet_inputs.py` is an Atheris harness whose first byte picks a
  licence file, a trust store, a JSON object it signs before verification (to
  reach the scope checks behind the signature) or a peer journal, which must
  survive encoding and decoding unchanged. `clusterfuzzlite.yml` fuzzes changed
  code on pull requests, main on every push and everything weekly, and the
  weekly run also runs the Hypothesis journal fuzz target at fifty times its
  examples (`FLEET_FUZZ_SCALE`). The build image is pinned by digest and
  installs only from the hash lock, which the workflow contract now enforces.
- **Mutation gate with recorded kill-rate floors.** `tools/mutation_gate.py`
  mutates every comparison, boolean operator, `not` and boolean constant of a
  target module in a disposable copy of `src/` and runs the target's tests
  against each mutant in a fresh interpreter. The tests must pass on the
  unmutated copy first, and only pytest's own failing-test status counts as a
  kill, so a crash cannot pass for one. `mutation.yml` runs it weekly and on
  demand for the licence gate and the journal codec, against the floors in
  `tools/mutation_targets.toml` (recorded at 76/77 and 27/28 below). The tool
  is measured in the complete tools coverage gate.
- **The workflow contract refuses unregistered workflows.** A workflow file
  that `tools/check_ci_contract.py` does not register used to run without any
  of its checks; the contract now refuses it, and registers `mutation.yml` in a
  third trigger class: on a schedule and on dispatch, never on push or pull
  request.
- **Stateful property test of the peer journal.** A Hypothesis state machine
  drives two peer mirrors through batches (empty ones included), refused stale
  batches, forced seals, global checkpoints and restarts in any order, and after
  every step holds each mirror to the accepted batches: the same events, a
  cursor at the last sequence and a healthy report. A planted defect in
  `read_events` is found with a minimal failing sequence.
- **Native Windows refusal tests.** `tests/test_native_windows_refusals_platforms.py`
  runs, on a real Windows kernel in the native custody job, the 28 lines and 14
  branches that only Windows executes and no custody suite reached: a missing
  drive, intermediate directories created with owner custody, a target that is
  a directory, a journal past its bound, the native claim-forward status errors,
  a lock or receipt write without progress, an unclosable process handle, and a
  read-only flag or owner custody lost during a read. Each refusal is shown to
  release its handles. The shard workflow validator requires the file in the
  native selection.
- **Tests for the native boundary's defences.** A scripted NT syscall boundary
  over real record bytes, ACL memory, descriptors and identities drives the
  refusals of `nt_file_ops`, `nt_file_security`, `nt_file_api` and the native
  claim-forward status protocol that a real kernel never reaches. With two
  safe-input tests they close 79 of 121 uncovered lines and branches: CI run
  49680745805 measures 99.7737 % combined coverage, and the floor rises to
  99.77 %.
- **Combined Linux and Windows coverage gate.** `tools/ci_coverage_ledger.py
  combine` joins the five Linux interpreter ledgers with the native Windows
  ledger of the same commit, binds each to the checked-out source (the Windows
  ledger through the CRLF form of each file), counts a line or branch covered
  when any platform executed it, and holds the union to a floor that only
  rises, first 99.77 % and now 100 % (below). CI runs it in
  `timing-history` and retains the combined ledger; the shard workflow
  validator requires the step, its floor and its commit. Code that runs only on
  Windows had counted as missing in every Linux profile.

### Changed

- **Each GitHub release is archived on Zenodo with a DOI.** The owner
  decided on 2026-12-17 that Fleet's releases get an archival DOI. Zenodo's
  GitHub integration archives every GitHub release under `.zenodo.json`:
  public metadata, closed-access files, no licence of its own and no claimed
  DOI. The metadata no longer says there is no deposit and no DOI, and
  `SECURITY.md` and `ROADMAP.md` record the decision. `CITATION.cff` names the
  DOI once Zenodo has minted it. PyPI and download metrics still do not apply.
- **Tool locks raised.** uv 0.13.15 in the dependency-compatibility lock (its
  lock keeps setuptools 84.2.1 and colorama on Windows), virtualenv 21.17.5 in the
  config-lint and tools locks, and diffoscope 342 in the reproducibility lock.
- **Docstrings agree with their signatures, and the pydoclint budget falls
  from 410 to 72.** `[tool.pydoclint]` sets `check-arg-defaults`: a defaulted
  argument is documented as `type, default=value`, and pydoclint checks both
  against the signature, so a documented default can no longer drift from the
  code. Every parameter and single-entry return type now carries the
  signature's exact annotation; combined entries such as `a, b : int` are
  split, each with its own description; the arguments and return values that
  were undocumented gain entries; and the thirteen classes that documented
  their constructor in `__init__` document it in the class docstring, as
  numpydoc asks, with the constructor's notes and raised errors carried over.
  Argument, argument-type, argument-order, return-type, return-section and
  constructor-docstring findings reach zero. Every exception a function raises
  directly and lets escape is now documented, so undocumented raises reach zero
  and mismatched raises fall from 37 to 20; exceptions raised and caught inside
  a function are not documented as escaping. Every dataclass documents its
  fields under `Attributes`, with each field's annotation and default, so the
  class-attribute findings reach zero. The 72 findings left are raises that
  pydoclint cannot see: exceptions documented where they propagate from a
  callee, raised through a variable or a factory, or raised and caught inside
  the function.
- **Tools follow the raised group environment.** The owner approved raising
  the group environment to the versions Dependabot proposed. Ruff 0.17.7
  (with its pre-commit hook), Hypothesis 6.173.2, pytest-asyncio 1.5.0 and
  types-PyYAML 6.0.12.20261206 move in `pyproject.toml`, the test, tools and
  dependency-compatibility locks and `pylock.toml`; pip 26.3.1, idna 3.22 and
  platformdirs 4.14.10 move wherever the tools, docs, config-lint and
  release-validation locks carry them. Each lock was recompiled with its
  documented command under exact constraints, and nothing else changed. Ruff
  0.17.7 passes on the whole tree. The diagnostic Core 0.99.5 lock keeps its
  own versions. cryptography (50.0.2) and python-dateutil (2.9.0.post0) stay
  where the group holds them: another repository of the group declares
  cryptography below 51, and botocore requires python-dateutil below 3.
- **Semgrep 1.189.0.** The isolated Semgrep lock is regenerated for the
  newest release with the command in its header. Its graph moves pywin32 to
  312, sse-starlette to 4.0.1, uvicorn to 0.58.0, protobuf to 7.37.0, urllib3
  to 2.8.1, idna to 3.22, markdown-it-py to 4.4.0 and bracex to 3.3.
  Semgrep 1.189.0 still pins mcp 1.29.0 and wcmatch 8.5.2, so the owner's
  advisory exception, which expires on 2027-01-07, still applies. Dependabot
  could not make this update itself ("Expected content to change!"): the lock
  has no `.in` file.
- **Dependabot proposes the generated pip locks one dependency at a time.**
  The monthly grouped pip update of 2026-12-15 failed ("Expected content to
  change!"): Dependabot could not rewrite the generated, hash-locked files in
  `.github/requirements` as one group. The group is removed for that
  directory; the monthly schedule stays, and the GitHub Actions updates stay
  grouped. A single-dependency pull request cannot pass CI on its own either,
  since the locks are checked against each other and Semgrep's pins hold its
  graph; it signals an update, which lands as a regenerated lock.
- **Combined coverage is gated at 100 %.** CI run 49707134579 measured the
  union of the five Linux ledgers and the native Windows ledger at 18,563 of
  18,563 statements and branches, after the Windows refusal tests joined the
  native custody job. The combined floor rises from 99.77 % to 100 %. The list
  of Linux-ledger gaps is renamed for what it is, the Windows-only lines a
  Linux ledger cannot run, which the union must now close every time.

### Removed

- `synapse_fleet.nt_file_api.NtFileApi.raise_last_error`, added earlier in this
  release cycle and never released, so that pyright would see a failed open end there. It took
  away the only route by which the Windows tests reached the raise in
  `check_boolean`, and combined coverage fell to 18,573 of 18,575. Callers use
  `NtFileApi.check_boolean`, which raises the same captured Windows error for a
  false result.

### Fixed

- **The OpenSSF Scorecard result is published.** scorecard.dev refused every
  result with "scorecard job must only have steps with `uses`", because the
  public-repository check ran as a step of the scoring job; the action only
  warned, so the runs passed and no score existed for the badge. The check now
  runs in a job of its own, a refused publication fails the run, and the CI
  contract keeps the scoring job to action steps.
- **`doctor` measures the daemon status age after reading it.** It took the
  time before it read the mirror, so a snapshot the daemon wrote during the read
  looked dated in the future and raised a false warning. The clock is still
  checked before any state is read; the status age now uses a reading taken
  after the snapshot.
- **`ops` no longer reports a live daemon as failed while it writes.** The
  report took the time before it read the daemon's status snapshot, so a
  snapshot written between the two steps was dated after the evaluation time
  and `daemon_alive` failed with "in the future", raising a false alert. The
  time is now taken after the read. Seen in CI run 49888183905, where a second
  `ops` call during an outage gained a spurious `daemon_alive` alert.
- **The state machine tests seal in CI.** The peer journal and licence state
  machines were exposed as Hypothesis's generated `TestCase`, whose JUnit
  record names `hypothesis/stateful.py` outside the repository; the CI shard
  seal refused every shard that ran one. They now run through
  `run_state_machine_as_test` in plain test functions, and
  `tests/test_test_item_locations.py` refuses a generated `TestCase` in any
  test module.
- **The mutation gate never judges a mutant on cached bytecode.** The child
  interpreter wrote bytecode into the disposable copy; a later mutant with the
  same source size, written within the same second, was then loaded as the
  cached previous code. The child now writes no bytecode, and a regression
  test writes a same-size mutant with the same mtime. Hosted mutation runs are
  slower than a second per mutant, so their measured rates were not affected;
  the next run re-measures them.
- **A licence or trust store past the JSON decoder's limits is a licence
  error.** An integer literal longer than the interpreter's 4,300-digit limit
  made `verify_licence` raise `ValueError`, and nesting deeper than the decoder
  can recurse raised `RecursionError`; both fit the 256 KiB file limit and
  escaped the documented `LicenceError` contract, so a startup gate that
  catches `LicenceError` stopped with a traceback instead of a refusal. Both
  are now refused as `LicenceError`. Access was never granted. Found while
  reviewing the mutation gate's surviving mutants; on CPython 3.11 and 3.12
  nesting of about a thousand levels was enough. The fuzz seeds now carry
  both inputs.

## [0.15.0] - 2026-12-15

### Added

- **GitHub releases of signed version tags.** A pushed `v*` tag runs
  `sbom.yml`, which builds, validates and reproduces the packages as on every
  push. Two tag-gated jobs then sign SLSA provenance for the exact payload and,
  after verifying every file against its digest and its provenance, create the
  GitHub release with the packages, the SBOM, the provenance input,
  `SHA256SUMS` and the Sigstore bundle. The package build no longer restores a
  pip cache, which a release must not depend on. `SECURITY.md` shows how a
  licensee verifies a release.
- **Architecture, validation and roadmap documents.** `ARCHITECTURE.md`
  describes the boundary with Core, the subsystems, the path of one poll and
  the invariants; `docs/ARCHITECTURE.md` maps every module to its subsystem,
  generated from the docstrings and held to the package by a test;
  `docs/adr/0001-repository-boundary.md` records the Fleet/Core boundary;
  `VALIDATION.md`, `ROADMAP.md` and `CONTRIBUTORS.md` are new, and
  `.gitignore` refuses workspace material.
- **Local preflight and development files.** `tools/preflight.py` runs every
  commit and push hook over all files through pre-commit's own entry point and
  reports each stage; a `Makefile` names the common tasks; `requirements-dev.txt`
  installs the hash-locked CI tool set; `.gitattributes` marks binary files; and
  `.github/dependabot.yml` proposes GitHub Actions and Python lock updates once
  a month, never the Core wheel, whose admission changes its pins and records
  together.
- CI retains a per-file coverage ledger for each supported Linux Python
  version and requires full statement and branch coverage for new modules.
  It also rejects manual coverage exclusions throughout the package.
- Windows custody tests retain their own per-file coverage report, including
  observations from Python child processes.
- A journal benchmark reports encoding, decoding, append and reopen times
  for one and 64 events, with raw samples and uncertainty of the mean.
- The package suite verifies that the polling and retry tests detect
  eight changes to delay calculations in isolated package copies.
- Journal tests now check that changing batch boundaries preserves the
  encoded bytes and that a reopened mirror retains every event and its
  cursor across segment rotation and empty polls.
- The complete Python 3.12 Linux package suite checks Fleet's runtime type
  annotations in the environment installed from the PEP 751 lock. Coverage
  measures a separate run with the same planned tests. The test and assurance
  dependency groups serve as inputs to the reviewed locks.
- Linux package shards use a logged, repeatable random test order to expose
  dependencies between tests. A run and its retries use the same seed.
- CI qualifies the full Linux package suite on CPython 3.14 and 3.15
  alongside 3.11–3.13. The dependency workflow adds a manual CPython
  3.16 preview and retains resolution failures. The Fleet threat model
  and SPEC 0-based dependency support policy are documented.
- Forward claim inputs, journal files and daemon status snapshots enforce
  explicit JSON nesting bounds, so invalid input is rejected consistently on
  supported Python versions.
- The private supply-chain workflow validates the release metadata and
  wheel contents before uploading its build evidence. A separate runner
  rebuilds the same Git revision and compares wheel and source archive
  digests. The comparison retains the digests and uses diffoscope to
  explain mismatches, which fail the workflow. The two JSON files in the
  wheel carry licence notices scoped to their respective files.
- The Fleet wheel is exercised with its declared runtime dependency floors on
  Python 3.11–3.15, both with and without the OpenTelemetry extra. A weekly
  canary can exercise the newest compatible stable releases when hosted
  runner minutes are available. Both checks keep the resolved versions and
  runtime test results and use the exact Core release admitted by Fleet.
- Every scanner of `security.yml` now runs even after another has failed, and
  `tools/check_scan_evidence.py` classifies each result as clean, findings or
  did-not-run. It reads the scanner's exit status, which
  `tools/record_scan.sh` keeps, together with its JSON report. A status that
  the report contradicts, a missing report or an uncovered lock is never
  clean. The evidence is kept as a 14-day artifact.
- `security.yml` lints every workflow with Actionlint 1.7.12 and audits it
  with Zizmor 1.33.1 under the pedantic persona, online audits included.
  `tools/install_workflow_scanners.sh` checks each release archive against its
  pinned SHA-256 before extraction. A second ShellCheck step covers the
  scripts under `tools`. Any finding fails the job, and none is ignored.
- A Semgrep policy, `tools/semgrep/fleet.yml`: SYNAPSE CHANNEL's 14 rules for
  invariants the code keeps. Examples are no shell, no eval, no unsafe
  deserialisation or YAML loading, no switched-off TLS verification, no
  silent broad except and no shared random generator. `tools/run_semgrep.sh`
  checks each rule against its cases in `tests/semgrep/fleet.py`, then scans
  `src`, `tools` and `demos`, which give no finding. The `checks` job runs it
  from a hash-locked Semgrep 1.188.0 environment, and `security.yml` audits
  that lock against OSV. Semgrep 1.188.0 pins mcp 1.29.0 and wcmatch 8.5.2,
  which carry six advisories. The owner granted an exception for them until
  2027-01-07, recorded in `.github/requirements/semgrep-exceptions.toml`, and a
  test fails at the expiry. `tests/test_semgrep_policy.py` pins the scanned
  paths and a matching and an ok case for every rule.
- `dependency-review.yml` reviews the dependency changes of every pull
  request to main with `actions/dependency-review-action` v5.0.1, pinned by
  commit, and fails on a known vulnerability of moderate severity or above.
  It posts no comment, is never warn-only and applies no licence list. A first
  step reads the repository's visibility and fails while it is private, since
  a private repository without GitHub Advanced Security has no dependency
  graph to review. The workflow contract holds it to `pull_request` alone,
  refusing a push or a schedule, and requires its pin, severity and gate.
- `docs/llms.txt`, an llmstxt.org index of the documentation site: the site
  name, its summary, and one line per navigation page with its title (the H1
  where the navigation gives none), its URL and the first sentence of its
  first prose paragraph, under one section per navigation group. The site has
  no `site_url`, so the URLs are relative to the site root, where MkDocs
  serves the file. `tools/generate_llms_txt.py --update` writes it and
  `--check`, run by a pre-commit hook and the `checks` job, fails while it is
  stale. The fleet-configuration and cross-hub-validation pages gained a
  one-sentence introduction under their H1.
- Property tests (`tests/test_properties.py`, Hypothesis 6.170.15,
  hash-locked in the test and tools profiles):
  - every valid event batch, lone surrogates included, round-trips through
    the journal codec unchanged;
  - batches chained on the returned tail decode to their concatenation;
  - a batch that does not rise past the tail is refused before any bytes
    exist;
  - every `BackoffPolicy` and `RetryPolicy` delay stays between the initial
    delay and the bound, and never falls as the count rises.
  The tests write no example database.
- Documented examples that run as doctests: `BackoffPolicy.delay` (the
  doubling delay up to its bound, a count too large to compute, a refused zero)
  and `RetryPolicy.backoff` (three retries below the bound, and a fourth
  delay at it).
  `tools/doctest_modules.txt` lists every source module with an example, and
  `tests/test_doctest_modules.py` fails when a listed module has none, when an
  example fails, or when a module gains an example without being listed. The
  `checks` job runs the list through `pytest --doctest-modules`; the workflow
  contract requires the command. The listing and test come from SYNAPSE CHANNEL.
- The `checks` job refuses a public API break that `CHANGELOG.md` does not
  declare. `tools/check_api_breaks.py` reads `synapse_fleet` with griffe at the
  push's previous tip (or a pull request's base) and in the tree, without
  importing either. A removed object, a removed or newly required parameter, or
  a changed default passes only when its exact dotted path appears under
  `## [Unreleased]` in `### Changed` or `### Removed`. A base that cannot be
  resolved or loaded fails closed. griffelib 2.4.1 is hash-locked in the test
  and tools profiles, and the job's checkout fetches the full history. The tool
  comes from SYNAPSE CHANNEL; its tests join the full-coverage tool set.
- `codemeta.json`, a CodeMeta 2.0 record of the package. Its version,
  description and Python requirement come from `pyproject.toml`; its author,
  repository, URL and keywords from `CITATION.cff`. Like the citation file, it
  names no licence and no identifier. `tests/test_codemeta.py` fails when a
  field drifts from its source.
- Governance files for a private, proprietary repository: `NOTICE`,
  `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `GOVERNANCE.md`, `SUPPORT.md`,
  `.github/CODEOWNERS` (`@anulum`), a pull-request checklist and an issue
  chooser that sends vulnerabilities to a private advisory. Contributions come
  only from authorised maintainers and seats; support follows the licensee's
  Order Form.
- `CITATION.cff` and a closed-access `.zenodo.json`. Neither claims a DOI, a
  deposit or an open licence; the version test keeps both on the package
  version.
- `LICENSE`, `REUSE.toml` and `NOTICE` cite the rights holder's licence
  decision by its SHA-256 digest. The licence itself is unchanged.
- The `security` job scans every committed `.github/requirements/*.txt` lock
  with OSV-Scanner 2.7.1 (Semgrep's own lock is audited against OSV by
  pip-audit instead; see the Semgrep policy entry). `tools/install_osv_scanner.py` installs that release
  only when the checksum document and the binary match their SHA-256 pins and
  the document binds that binary. It downloads only from GitHub's release
  hosts, checking each redirect hop. `tools/run_osv_scanner.sh` hands each lock
  to the scanner. The tools come from SYNAPSE CHANNEL. The workflow contract
  requires both commands, and the tool's tests join the full-coverage tool
  set.
- `docs.yml` audits every page of the built documentation site for WCAG 2.2
  AA. `tools/check_docs_accessibility.py` serves the site on `127.0.0.1`. It runs
  axe-core 4.14.1 in the runner's Google Chrome through Playwright 1.65.2
  (hash-locked in `requirements-docs.txt`), with no rule disabled. The
  axe-core tarball and its `axe.min.js` are checked against pinned SHA-256
  digests and never stored in the repository. A page fails on a violation, a
  failed load, a page error or a request to another origin, which the browser
  aborts before it is sent. The contract
  requires the digest check and the audit and forbids `playwright install`.
- `scorecard.yml` runs the OpenSSF Scorecard action in public windows: on pushes
  to main and on dispatch, on a hosted runner. It first requires the repository
  to be public: the action supports a private repository only with GitHub
  Advanced Security, so a run while private fails with that reason. Results are
  never published (`publish_results: false`, no `id-token`). The SARIF is kept
  as an artifact and uploaded to code scanning. The job holds `contents: read`
  and `security-events: write` only. The workflow contract holds nine
  workflows, allows the push-only trigger for Scorecard alone, and requires the
  visibility gate and the unpublished results.
- A documentation site: `mkdocs.yml` lists every page under `docs/` with a new
  `docs/index.md`, and `docs.yml` builds it with `mkdocs build --strict` from
  the hash-locked `requirements-docs.txt` (MkDocs 1.6.1, Material 9.8.1, as in
  SYNAPSE CHANNEL). The site is never deployed. It names no public or
  repository URL and loads no web fonts. Six links from pages to repository
  files outside `docs/` became code paths, because the site cannot serve
  them. `tests/test_docs_site.py` holds the navigation, the settings and the
  workflow's inputs, and the workflow contract now holds eight workflows.
- `.devcontainer/devcontainer.json` gives a development container that matches
  CI: the Python 3.12 devcontainers image pinned by digest, the `strace` and
  `libseccomp2` packages of the CI test job, the hash-locked test profile and
  the package without dependencies. `tests/test_devcontainer.py` holds the
  digest pins, the Python against every single-version CI job, the packages
  against the test job, the locked install and the PATH.
- Every job that reaches the network starts under Harden-Runner in egress
  audit mode, at Core's pin. The `quality` aggregate runs it right after its
  environment-only gate; `ci-gate`, with no permissions and no action,
  carries none; the Windows job guards it.
  `tests/test_workflow_runner_hardening.py` holds the pin, the order, the two
  exceptions and the guard.
- `link-check.yml` checks the links of every tracked Markdown file with
  lychee on documentation changes, weekly and on dispatch, behind the pinned
  egress monitor. The workflow contract now holds seven workflows, and
  `tests/test_link_check_workflow.py` holds the remaps, the single exclusion
  and the fail settings.
- `.editorconfig` states the conventions the tracked files already keep:
  UTF-8, LF line ends, a final newline, no trailing whitespace outside
  Markdown, four-space indents and two for YAML. It is the same file as in
  SYNAPSE CHANNEL; the REUSE annotation for `**` covers it.

### Changed

- **Fleet is distributed through GitHub releases, never a package index.**
  On the owner's decision of 2026-12-15 the licence boundary allows
  `gh release` and `contents: write` only in `sbom.yml`, and `id-token: write`
  only in `sbom.yml` and `scorecard.yml`; PyPI publication and `packages:
  write` stay forbidden everywhere, and the package keeps `Private :: Do Not
  Upload`. Scorecard now publishes its signed result. The CI contract holds
  the signing and release jobs to a version tag and to exact permissions,
  never cancels a release run, refuses any job that calls another workflow, and
  no longer reads step scripts when it refuses self-hosted runners.
- **The format and prose hooks run in `pre-commit.yml`.** yamllint,
  markdownlint, Taplo and Vale ran in the Python 3.12 leg of the `ci.yml`
  checks matrix; they now run once in their own `pre-commit` workflow, with the
  same pinned tools and the same hook commands, which the CI contract moves
  with them. Nothing runs twice.
- **Two workflows carry the Tier 0 v2 names.** `security.yml` is now
  `security-audit.yml` and `supply-chain.yml` is now `sbom.yml`, with the
  workflow names `security-audit` and `sbom`. Their jobs and steps are
  unchanged; the CI contract, its tests, the scan-evidence tooling, the
  documentation and the provenance fixture follow the new names.
- **Governance files use the Tier 0 v2 names.** The defect form is now
  `.github/ISSUE_TEMPLATE/bug_report.yml`, the pull request template
  `.github/pull_request_template.md`, and the threat model
  `docs/THREAT_MODEL.md` (site page `THREAT_MODEL/`). A feature request form
  and `.github/FUNDING.yml`, which points to ANULUM's licensing contact, are
  new; the governance test holds all of them to the enterprise header.
- **The repository is public.** Workflow comments, the contribution guide,
  the security policy table, the supply-chain document, the MkDocs and
  Security Insights files no longer describe a private repository; the product
  stays proprietary under the SYNAPSE Enterprise Licence Agreement.
- **Scorecard rates the default branch weekly.** The repository is public, so
  the analysis also runs on a schedule and on a branch protection change, not
  only on pushes. It still publishes no score: the licence boundary forbids the
  OIDC token that publication needs.
- **CodeQL runs on GitHub-hosted runners only.** The repository is public, so
  the scheduled and manual analyses left the owner's self-hosted runner, the
  results go to code scanning on every run, and the CI contract now refuses a
  self-hosted runner in every job, because a fork's pull request can rewrite
  its own workflow.
- **Fleet admits Core 0.99.78.** The product pin and its OpenTelemetry extra
  follow the verified PyPI release (wheel SHA-256 `9be47b27…`), including both
  hash locks, the PEP 751 lock and the supply-chain provenance input. Core
  0.99.78 bounds the depth of every JSON document it decodes and adds
  continuity hooks, reply-expecting requests and undelivered-message records.
  Hub wire version 7, federation-store version 1 and the consumed Core symbols
  are unchanged. See the
  [Core compatibility contract](docs/core-compatibility.md#core-09978-admission).
- The minimum combined statement and branch coverage rises from 93.97% to
  95.71% across Python 3.11 through 3.15. New modules and CI tooling still
  require 100%.
- The commit hooks and CI check Ruff C901 scores against the recorded
  complexity ceilings. CI retains Vulture findings for manual review.
- CI checks the direction of Python imports and verifies dependency
  declarations. Fleet declares its direct WebSocket dependency and the OTLP
  protobuf types used by the optional capture decoder. Live pool reads use
  the same configured spend client as the CLI through a shared module.
- The local hooks and CI check Markdown prose with Vale and the Core
  house style.
- Local pre-commit and the CI checks job now enforce YAML, Markdown and
  TOML formatting using locked tools. The security workflow audits both new
  dependency locks.
- pip-audit now checks every committed lock pin by pin (`--disable-pip
  --no-deps`), with no resolver in between, and its report must name each pin
  that applies on the runner. The resolver had dropped `packaging` from the
  documentation lock's audit. The test and Core N-1 locks, until now checked
  only by OSV-Scanner, are audited too, and OSV-Scanner's log must show every
  lock read with all of its pins.
- The workflows now pass those audits:
  - every checkout sets `persist-credentials: false`, and the workflow contract
    refuses one that does not;
  - the shard, seal and compatibility steps read their matrix values from the
    environment instead of expanding them into the script, and the shard
    contract pins those bindings;
  - every job is named after its id, so no check name changes;
  - each write permission carries its reason;
  - the ShellCheck action's pin comment names its real tag, `2.0.0`.
- Commit subjects are Conventional Commits headers,
  `<type>[(<scope>)][!]: <description>`, with the same 13 types as SYNAPSE
  CHANNEL, one lower-case scope without a comma and no closing full stop. A
  dependency change is now `build(deps): …`. The `commit-msg` hook checks
  every new subject; it never re-checks published history, so earlier
  subjects stay valid. `CONTRIBUTING.md` lists the types.
- `security.yml` also audits the documentation lock: `pip-audit --require-hashes
  -r .github/requirements/requirements-docs.txt` runs beside the tools-lock
  audit, and the workflow contract requires both. The contract now forbids the
  `actions/deploy-pages` and `actions/upload-pages-artifact` actions, so the
  private site cannot be deployed by a later edit, and refuses a schedule on
  the push-only Scorecard workflow.
- Harden-Runner moves to 2.24.0, pinned to the full commit of its release
  tag, the same pin as SYNAPSE CHANNEL. All twelve job steps move, and so
  does the pin in `tests/test_workflow_runner_hardening.py`.

### Fixed

- The action-pin check reads GitHub's Git Database API with the job's own
  read token. Unauthenticated, it shared a hosted runner's limit of 60 requests
  an hour and failed with HTTP 403 when another job had spent it.
- Safe input file traversal relinquishes each parent directory descriptor to
  the newly opened child before closing the parent, so a parent-close error
  releases the child descriptor instead of leaking it or retrying the failed
  close.
- Claim-forward counter persistence relinquishes temporary, lock and directory
  descriptors before closing them and writes temporary status snapshots
  directly to the owned file descriptor. A pre-replacement flush or close
  error can no longer trigger a second close on the same descriptor number.
- CI builds the local Fleet wheel with the tools pinned in each job's
  dependency lock. Building and installing that wheel no longer requires
  a package index.
- The installed-wheel compatibility job now supplies Typeguard to the
  OpenTelemetry tests on Python 3.11 through 3.15. The base and OpenTelemetry
  installations keep their own runtime dependencies.
- The package coverage check uses raw statement and branch counts. Rounding
  the displayed percentage up to the minimum can no longer qualify a run.
- Standalone segment reads now use the same open directory for the
  manifest and its sealed files, even if the directory moves during a
  read. A directory mismatch reports one unexpected or missing filename.
- Standalone journal recovery on POSIX now stops after finding more than
  4,096 quarantine entries. It keeps the peer directory open throughout
  recovery, just as it does under a writer lease.
- The daemon restores process signal handlers after stopping, cancellation
  or a startup error. A second CLI runner in the same process cannot take
  over the active runner's stop signals.
- Maintenance preview and recovery reject systemd patterns, templates
  without an instance, paths and numeric job IDs. A matching service could
  previously make a dependency look active. The recovery API now rejects
  conflicting PID and unit arguments and unsupported unit scopes.

- Maintenance recovery now requires a live probe taken after the saved
  preview. A recent probe from before the change could previously count
  as evidence of recovery, even for an idle peer.

- The metrics server now shares one listener across repeated starts and
  closes outstanding client connections before a restart. A partial
  request can no longer return a health response after shutdown.

- The OSV-Scanner installer closes a refused redirect or an error response
  before it fails, instead of leaving it to the garbage collector, which
  CPython 3.14 and later report as an unclosed response.
- After a spend reservation times out, the client waits its first retry delay before it
  asks the owner for the stored answer. The query registers this hub's name on a fresh
  connection. An owner that has not yet noticed the timed-out connection's close
  refuses that name, so the stored answer was skipped and the reservation was sent
  again, and under load the retry budget could run out.
- CodeQL no longer analyses `tests/semgrep`, the deliberately unsafe cases the Semgrep
  rules must match. It had reported three of them (an all-interfaces bind and an
  insecure temporary file), and a scheduled run while the repository is private
  would have failed on them. The workflow contract pins the exclusion.
- The documentation site passes its WCAG 2.2 AA audit. `docs/stylesheets/accessibility.css` gives the footer's
  copyright line the footer's full text colour, because the theme's dimmed colour fell short of 4.5:1 contrast.
  It also underlines every link in running text, so no link is marked by colour alone. The audit had failed
  33 times on all 22 pages.
- The test that kills a multibatch journal prune with SIGKILL no longer
  stops a healthy child on a slow shared disk. Its child timeout now follows
  the measured cost of the durable rename and unlink pairs that batch 1
  performs, with headroom and a 60 s floor. The crash and recovery assertions
  are unchanged.

## [0.14.0] - 2026-12-07

### Added

- `tests/test_version_consistency.py` keeps every place that names the
  current Fleet version on the project version: `pyproject.toml`, the package
  `__version__`, the compatibility manifest, the security policy, the
  cross-hub runbook and the newest dated changelog heading.
- `tests/test_owner_mark_licences.py` pins the licence of every owner brand
  mark as REUSE itself resolves it. Each kit file and README logo must resolve
  to exactly `LicenseRef-Owner-Supplied-Emblem`, and the header to its recorded
  expression, which names it. The kit must also match its `SHA256SUMS`, with
  no unlisted file. Without this test, a removed `.license` file passed
  `reuse lint`, because the mark fell back to the enterprise licence. The
  module needs the REUSE library, so the package job does not collect it
  (`tests/conftest.py`). The licence job type-checks and runs it, and the CI
  contract requires both commands.

### Changed

- **Fleet imports Core through the typed federation modules.** Every static
  Core import names the typed module of `synapse_channel.federation_api` that
  owns the symbol (`attachments`, `claims`, `evidence`, `health`, `identity`,
  `models`, `peers`, `protocol`, `receipts`, `records`, `security`, `spend`)
  instead of the flat facade: 78 statements in 75 files. The compatibility
  manifest lists its 119 consumed symbols per typed module, and the import test
  refuses the flat facade.
- **Fleet admits Core 0.99.74.** The product pin and its OpenTelemetry extra
  follow the verified PyPI release (wheel SHA-256 `59ad792f…`), including both
  hash locks and the supply-chain provenance input. Core 0.99.74 fixes the
  seat-hold session ledger on Python 3.11 and mailbox dormancy for seats that
  send through a separate identity, and runs its Git commands with standard
  input closed and a finite deadline. Hub wire version 7, federation-store
  version 1 and the consumed Core symbols are unchanged.
- **Fleet admitted Core 0.99.72** before the 0.99.74 admission above. The
  product pin and its OpenTelemetry extra followed the verified PyPI release,
  including both hash locks and the supply-chain provenance input. That Core
  release provides model routing, account-bound allowance readings, local
  guardrails and signed MCP registry inspection. See the
  [Core compatibility contract](docs/core-compatibility.md#core-09972-admission).

- The README ends with the PROTOSCIENCE, ANULUM and Fortis Studio logos and
  the credit line "Developed by ANULUM / Fortis Studio under PROTOSCIENCE",
  before the text and data mining reservation. `docs/assets/brand/` carries
  the owner's brand kit with its `SHA256SUMS`. Each logo and kit file is a
  byte-identical copy and carries a `.license` file naming
  `LicenseRef-Owner-Supplied-Emblem`, whose text now covers every supplied
  mark.

### Fixed

- The security policy names `0.14.0` as the supported enterprise line. It still
  named `0.12.0` after the 0.13.0 release.

### Security

- The hash-locked supply-chain tools requirements move filelock from 4.2.6
  to 4.3.3, which fixes the filelock advisories published on 2026-12-05
  (fixed from 4.3.0). No other pin changes.

## [0.13.0] - 2026-12-04

### Added

- `synapse-fleet journal rebind-peer --state-dir DIR --peer ID --archive-dir DIR
  [--expected-instance ID] [--reason TEXT] [--json]` clears one peer whose hub
  journal was replaced, so its next sync binds the new instance. Under the
  writer lease it copies the peer's files and the checkpoint into a new
  owner-only archive outside the state directory, with `rebind-record.json`.
  It then leaves, removes or rebuilds the combined checkpoint, and removes the
  peer's cursor, active journal and segment directory, each step durable before
  the next. A bound peer must be confirmed with its exact instance. The command
  refuses before any change when another checkpointed peer was pruned against
  the checkpoint, and a rerun after an interruption completes the rebind
  ([docs/journal-recovery.md](docs/journal-recovery.md#rebind-a-replaced-peer)).

- Persisted journal documents declare the oldest reader that may read them
  (`min_reader_version`, `synapse_fleet.journal_schema_versions`). A manifest or
  checkpoint from a newer Fleet is refused with both versions named when it
  needs a newer reader, and is read as this Fleet's current version when it
  declares this reader old enough, dropping only its unknown top-level fields.
  Unknown fields on a known version are still refused, and Fleet configuration
  is unchanged.

- Root `SECURITY.md` documenting supported versions, private vulnerability
  reporting, offline artefact and DSSE v1 verification, and explicit
  private-delivery release-integrity dispositions, alongside root `REUSE.toml`
  (`version = 1`, `precedence = "closest"`, `LicenseRef-SYNAPSE-Enterprise`).
- Fail-closed private/internal/secret member enforcement in
  `tools/repack_sdist.py`, `MANIFEST.in` inclusion of `SECURITY.md`,
  `REUSE.toml`, and `NOTICE.md` with `prune docs/internal`, and
  `SECURITY.md` / `REUSE.toml` validation in `tools/check_licence_boundary.py`.
- Optional read-only HTTP observability server (`synapse_fleet.metrics_http`)
  wired to `synapse-fleet sync run --metrics-bind HOST:PORT` and
  `SyncDaemon.run(..., metrics_bind=...)`, serving Prometheus 0.0.4 `/metrics`,
  readiness `/health` (200/503), and liveness `/healthz` (200) without exposing
  secrets, peer URIs, or payload text.
- Explicit `--live` (`allow_live_reader=True`) and `--allow-pruned`
  (`allow_pruned_window=True`) modes on `synapse-fleet otel export` and
  `load_federated_journal()`, enabling consistent lease-free snapshots beside a
  running sync daemon and verified retained-window exports after checkpoint
  pruning with `pruned_through_seq` recorded and validated in schema-3 export
  receipts while keeping strict writer-locked unpruned defaults unchanged.

- `synapse-fleet journal export` and `journal retention` now accept
  `--framework eu-ai-act` (default `eu-ai-act`) and emit the selected framework
  tag in JSON and human output.
- `synapse-fleet journal export --signing-key FILE` binds the export to an
  existing owner-only Ed25519 key from `synapse merkle keygen`, attaching both
  Core's `merkle_signature` and a domain-separated Ed25519 `bundle_signature`
  over the canonical SHA-256 of the unsigned bundle (`bundle_sha256`);
  `synapse-fleet journal verify-export EXPORT_JSON --verification-key KEY.pub`
  verifies both signatures offline and fails closed on any tampering.

- `tools/build_provenance_input.py` now supports offline DSSE v1
  (`application/vnd.in-toto+json`) Ed25519 signing (`--signing-key FILE
  --dsse-output FILE`) and offline verification (`--verify-dsse FILE
  --verification-key KEY.pub`) for SLSA v1 provenance statements while keeping
  GitHub Actions workflows free of `id-token: write` and public transparency
  log uploads.

### Changed

- **Mirrors journal Core's public view `public-v3` and still commit `public-v2` (`src/synapse_fleet/journal_public_view.py`, `peer_drain.py`, `journal_replay.py`, `journal_merkle.py`, `journal_audit_signing.py`, `journal_audit_files.py`, `fleet_health.py`, `core_compatibility.json`, `docs/core-compatibility.md`, `docs/fleet-configuration.md`, `docs/journal-recovery.md`, `tests/test_journal_public_view_v3.py`).** The two views differ in one field that carries information, `dead_lettered` on an immediate delivery receipt, so a row's view is read from the row itself: no record of when a peer or Fleet changed views is kept. A row stored without the flag and its copy re-served with it, or the reverse after an owner is rolled back, are compared under `public-v2` in the drain overlap and in the replay follower, so an owner's upgrade from 0.99.70 raises no false equivocation; two copies that both carry the flag are compared with it, and the follower always receives the row as stored. A mirror commitment names `public-v3` only when every immediate receipt in its range carries the flag; the view is fixed before anything is built or signed, receipts made before this change still verify under `public-v2`, and a `public-v3` source over a range without the flag is refused with the hint to sign it under `public-v2`. `journal source-merkle --view` chooses the source view, and the receipt signers take the view explicitly. Fleet health counts dead letters where the flag is a bool and reports `dead_letter_unmeasured_receipts` for the rest, which never moves the level; the health policy is version 2. Fleet also consumes `PUBLIC_VIEW_VERSIONS` and refuses to start if a view it commits is not a released Core view.

- **Fleet admits Core 0.99.71 (`pyproject.toml`, `.github/requirements/`, `.github/workflows/supply-chain.yml`, `src/synapse_fleet/core_compatibility.json`, `src/synapse_fleet/spend_grant.py`, `docs/core-compatibility.md`, operator documents and contract tests).** The exact `synapse-channel` pin and its `otel` extra move from 0.99.70 to 0.99.71 against the published PyPI wheel and sdist digests, which equal the release SHA256SUMS; the wheel's attestation names tag v0.99.71, the publish workflow and source commit 68f54e1d. Both hash locks, the supply-chain provenance wheel digest and the compatibility manifest follow. `usable_grant` now delegates to Core's rule, which binds a grant to its pool and to the owner the latest revocation names; the case table written against Fleet's earlier copy passes unchanged. A mirror keeps Core's public multi-hub view `public-v2` by name (`MIRROR_VIEW`) instead of following Core's new `public-v3`, so existing journals, checkpoints and receipt roots keep their meaning; Core still serves the frozen view. Core 0.99.71 refuses an unknown pool and an ungranted caller without writing a ledger row (counted in memory); the requester's answer is unchanged and the two-hub evidence test follows. Hub wire 7, federation store 1, store format 2 and Core's base dependencies are unchanged, and the diagnostic N-1 stays Core 0.99.5.

- **Fleet configuration version 3 adds a `spend` section, and shared-pool
  reservations need it** ([docs/fleet-configuration.md](docs/fleet-configuration.md#spend)).
  - The section has exactly `revocation_store` (the owner-only revocation
    directory) and `revocation_keys` (key id to the base64 raw Ed25519 public
    key of each operator allowed to sign an owner revocation; at least one).
  - Compatibility: a version-2 document still loads unchanged, with spend
    disabled. `spend` in a version-2 document, or a `spend` section without
    valid pinned keys, is refused when the configuration loads.
  - With spend disabled, `synapse-fleet spend reserve` exits 2 before it sends
    anything. `settle` and `status` work as before.
  - `synapse-fleet config validate` names the document's own version.
  - Migration: move the store and keys from the command line into the
    configuration, set `"version": 3`, and drop the removed options listed
    under Removed. For example, `spend reserve --config fleet.json --peer
    owner --file req.json --revocations /var/lib/fleet/revocations` becomes
    `spend reserve --config fleet.json --peer owner --file req.json` with
    `"spend": {"revocation_store": "/var/lib/fleet/revocations",
    "revocation_keys": {"operator-1": "<base64 public key>"}}` in `fleet.json`.

- Fleet's Windows owner-only trust inputs and journal security checks use
  the released `synapse_channel.federation_api` policy and identity exports.
  The packaged compatibility contract validates those public exports.

- `synapse-fleet journal source-merkle` and `journal merkle` commit the public
  view of their rows, so audit equality holds between an owner and a mirror
  that holds what the owner serves, private accounting and withheld kinds
  included. Source and mirror receipts move to `schema_version` 2 and name the
  view inside the signed commitment (`"view": "public-v2"`); `journal
  audit-equality` requires the same named view, refuses a viewed receipt against
  a raw one in either direction and an unknown view, still verifies two raw
  receipts written before the view, and names the view in its verdict. `journal
  merkle --source-receipt` refuses a raw source receipt before reading the
  mirror ([docs/journal-recovery.md](docs/journal-recovery.md#signed-audit-equality)).

- Fleet holds and reads only Core's public multi-hub view (`public-v2`) of
  mirrored rows (`synapse_fleet.journal_public_view`):
  - the drain journals, and checkpoints anchor, the view of every row of a kind
    this Core knows; a kind it does not know is kept exactly as served;
  - the follower fingerprints and folds the view of every row, anchors included;
  - `synapse-fleet health`, pool advice, the ops mirror checks, the observed
    view and the federated OTel export read every row through the view, and the
    OTel snapshot commits the viewed rows.

  Sealed segments keep what an older Fleet journalled; `journal rebind-peer`
  re-mirrors a peer in the view only. View `public-v2` serves no delivery
  receipt `dead_lettered` flag, so the mirrored `dead_lettered_messages` count
  of `synapse-fleet health` is always `0`, which is not a health claim
  ([docs/journal-recovery.md](docs/journal-recovery.md#the-public-view-in-the-mirror)).

- Fleet required exactly `synapse-channel==0.99.70` (the `otel` extra
  included) before the 0.99.71 admission above, verified against the published PyPI wheel and sdist digests and
  the wheel's attestation (tag `v0.99.70`, source `219dc0ce`). Fleet follows
  three Core behaviour changes:
  - **Core 0.99.66:** a forwarded repeat by the live holder renews the lease
    with a fresh epoch;
  - **Core 0.99.69:** a bare task id may be scoped only to its caller's project,
    so the OTel fixture declares through `fleet-otel/agent-*` seats;
  - **Core 0.99.69:** row-MAC keys rotate in a ring; `incident timeline` passes
    a `RowMacRing` to the record source as it does a key, its types now say so,
    and `RowMacRing` joins the consumed federation symbols.

  Hub wire 7, federation store 1 and Core's dependencies are unchanged; see
  [docs/core-compatibility.md](docs/core-compatibility.md).
- Segment manifests are written at version 2 and checkpoints at version 3, which
  record the journal instance each peer is bound to (`null` while unbound) and
  check it between the manifest and the checkpoint. Checkpoints move to the
  stable name `checkpoint/observed.json`. A version-one manifest and a 0.12.0
  `checkpoint/observed-v2.json` still read; the legacy checkpoint is read only
  while `observed.json` does not exist, an unreadable `observed.json` never
  falls back to it, and it is removed once `observed.json` is durable.
  **Rolling back to Fleet 0.12.0 needs a mirror rebuild,** because 0.12.0 reads
  neither file: stop the daemon, move the state directory aside, and start
  0.12.0's `synapse-fleet sync run --config FILE` on an empty `state_dir`
  ([docs/journal-retention.md](docs/journal-retention.md#schema-versions-newer-state-and-rollback)).
- `SyncDaemon.run()` validates optional advisory observed-export targets before
  acquiring the writer lock and isolates runtime advisory export limit or
  destination I/O failures (`ValueError` / `OSError`): the previous complete
  export file is preserved, a bounded `export_error` diagnostic is recorded in
  `status.json` (and `SyncDaemon.last_export_error`) and cleared upon recovery,
  and peer replication continues uninterrupted while journal/root integrity
  errors remain fail-closed.
- `export_observed()` now exposes configurable positive integer bounds
  (`max_export_bytes`, `max_export_tasks`, `max_export_peers`, defaulting to
  `MAX_EXPORT_BYTES`, `MAX_EXPORT_TASKS`, and `MAX_EXPORT_PEERS`), and
  `JournalCheckpoint.to_bytes`, `write_checkpoint`, `load_checkpoint`,
  `write_checkpoint_at`, and `load_checkpoint_at` accept an optional reviewed
  positive `max_bytes` override.
- `synapse-fleet incident timeline --second-journal` no longer erases a task's
  confirmed connected tail when later lifecycle rows for that task carry
  neither `tail` nor connectivity flags, while later malformed `tail` values or
  partition/offline signals remain fail-closed (`UNKNOWN_INQUIRE`).

### Removed

- `synapse-fleet spend reserve|settle|status --revocations DIR` and
  `synapse-fleet spend revocation add|list --dir DIR [--keys KEYS.json]`. The
  store and its keys now come from the configuration's `spend` section:
  `spend revocation add --config FLEET.json --file SIGNED.json` and
  `spend revocation list --config FLEET.json`. A removed option is refused
  with a usage error (exit 2), never ignored.

### Fixed

- The spend client tests no longer depend on how fast a loaded host answers. They
  used a 1 s answer timeout to simulate lost frames, so a slow in-process owner
  failed different tests on each run. Now the test proxy reports each lost
  request or `spend_result` as an event, and the client times out on that event
  at once. Answers that do come get a long limit, and after each request the test
  waits until the owner lets go of the caller's name: the owner binds one socket
  per name and refuses a second one, so a quick next request could meet the
  previous connection's name. The delayed-reply CLI test holds the owner's answer
  until the revocation is recorded instead of sleeping, and the expiry test
  advances an injected clock. Under a deliberate 1.5 s owner delay the old tests
  fail 14 times, and the new ones pass; under four concurrent runs they pass too.

- A peer first mirrored raw, before its hub served the public view, and then
  served as views no longer stops the mirror: a lagging follower's re-read of
  rows the mirror holds is compared as views instead of being refused as
  `disagreeing with durable journal`, and the follower no longer reports the
  re-read as an equivocation.

- A peer hub whose journal was replaced, restored from a backup or recreated
  under the same id, no longer has the rows below Fleet's cursor silently
  skipped. Each mirrored peer is bound to the journal instance its store
  reports on the first completed fetch, written into its segment manifest
  before any event of that page. Every later page, an empty one included, must
  report the same instance: another instance, or none from a bound peer, is
  refused with nothing appended and the cursor unchanged, the failure goes to
  that peer's `status.json` entry with backoff, and every other peer keeps
  syncing. `drain_peer` always verifies, and both production fetchers
  (`LiveTokenFetcher` and `LiveTrustFetcher`) pass Core's `last_journal_instance`
  through ([docs/journal-recovery.md](docs/journal-recovery.md#a-replaced-peer-journal)).
- `synapse_fleet.peer_drain.drain_peer` now validates every fetched page whole
  for strict event types and strictly increasing positive sequences before any
  journal write or follower delivery, refuses pages carrying sequences at or
  below the requested cursor, and delivers only verified durable events to the
  in-memory follower (never unvalidated wire events at or below the durable
  cursor, checking any lagging-follower overlap against canonical local journal
  bytes and refusing unretained pruned prefixes).

- `JournalReplayFollower.poll` now enforces content-bound identity validation
  and atomic staging across checkpoint anchors and polled suffixes: exact
  duplicate identities remain idempotent, while conflicting content for the
  same `(peer_id, seq)`, unseen historical sequences at or below the peer
  cursor, non-monotonic batches, or malformed event payloads fail closed with
  `JournalIntegrityError` without mutating follower state.
- `LeaseGrantCache` lowers its default local TTL from 300 seconds to 15 seconds
  (`DEFAULT_MAX_GRANT_TTL`) to bound stale reuse during unnotified partitions,
  and `LeaseGrantCache`, `ResilientClaimForwarder`, and `SyncDaemon` now
  support owner-scoped eviction (`invalidate_owner`) on peer sync failures plus
  automatic observed-event invalidation (`observe_events` /
  `invalidate_for_events`) on remote `release`, `handoff`, and superseding or
  lease-shortening `claim`/`task_update` events.

- Checkpoint proof verification (`verify_checkpoint_proof`) now accepts an
  intermediate compacted manifest base left by an interrupted multi-batch prune
  (> 4,096 segments) whenever `manifest.base_last_seq` advances strictly past
  the checkpoint's prior base, `manifest.base_chain_sha256` differs from the
  prior base digest, and the checkpoint's exact
  `(sealed_last_seq, sealed_chain_sha256)` pair remains retained in
  `manifest.segments` (which also enforces `base_last_seq < sealed_last_seq`
  and proves the unbroken SHA-256 hash chain). Previously, a crash after batch
  1 committed `manifest.json` left the peer mirror permanently unable to verify,
  replay, checkpoint, or resume pruning. Verification also now checks the full
  `(sealed_last_seq, sealed_chain_sha256)` pair against the manifest chain.

- Checkpoint anchor reduction (`checkpoint_anchors` /
  `journal_checkpoint_causality.select_board_anchors`) now retains the
  canonical intermediate same-hub causal-parent bridge suppressing any hub's
  latest task snapshot, plus a minimal canonical cycle witness whenever a
  task's causal graph contains a cycle (cross-hub or same-hub). Previously,
  checkpointing and pruning dropped intermediate bridges and non-head cycle
  edges, which could revert displayed task status to a stale higher-timestamp
  ancestor, flip `causal-head` provenance to `display-order`, fabricate
  unresolved board conflicts, or erase `cycle-rejected` verdicts relative to
  Core's `fold_observed_state`. Anchor selection remains minimal and strictly
  idempotent across repeated checkpoints.

- Active-to-sealed segment rotation now persists a checksummed write-ahead
  `seal-plan-v1.json` transaction intent (`journal_seal_plan.py`) before
  renaming `journal/<peer>.jsonl` into `journal/segments/<peer>/`, sealing it
  read-only, and replacing `manifest.json`. Recovery (`journal_seal_recovery.py`)
  automatically reconciles crashes at every seal boundary (rolling back before
  rename, verifying byte count/SHA-256/events and rolling forward after rename,
  or completing cleanup after manifest commit) and safely removes verified
  owner-only single-link stale atomic temporary files
  (`.{manifest.json,prune-plan-v1.json,seal-plan-v1.json}.<32-hex>.tmp`),
  preventing permanent journal wedges while still failing closed on unlisted
  or tampered entries. Read-only snapshots report pending seal recovery as
  `seal_pending` without mutating disk.

- Added a zero-dependency `sd_notify` / watchdog client (`systemd_notify.py`)
  wired into `SyncDaemon.run()` (`READY=1` after replay and writer-lock
  custody, `WATCHDOG=1` per cycle and idle lease-checked tick, `STOPPING=1` on
  shutdown) and hardened both `deploy/synapse-fleet-sync@.service` and
  `deploy/synapse-fleet-user-sync@.service` with `Type=notify`,
  `WatchdogSec=60s`, `StartLimitIntervalSec=300`, `StartLimitBurst=5`,
  `MemoryHigh=384M`, `MemoryMax=512M`, `CPUQuota=100%`, and `AF_UNIX` in
  `RestrictAddressFamilies` for `NOTIFY_SOCKET` delivery.

- `synapse-fleet maintenance verify` now accepts a genuinely idle healthy peer
  (`cursor_caught_up_idle`) when the restarted daemon has completed a fresh
  post-baseline caught-up sync cycle (`status.json` `written_at` and
  `last_success_at` strictly after `baseline.generated_at`, zero consecutive
  failures, `caught_up == true`, matching cursor) corroborated by a fresh live
  probe confirming reachability, healthy mirror state, active peering, and zero
  pending remote events, eliminating the need to manufacture synthetic events
  while keeping unverified or stalled peers blocked (`cursor_not_advanced`).

### Security

- A reservation's grant is usable only when it answers the request and comes
  from the owner the revocations name. Before, an admitted grant for another
  pool or unit, with an empty reservation id or an epoch below 1, could be
  classified usable, and so could a grant from an owner that a verified
  revocation had replaced. Now the grant must carry the requested `pool_id` and
  `unit`, a `reservation_id` that is a plain token by Core's rule (the form
  `settle` accepts, so a usable grant can always be settled) and an epoch of at
  least 1. When the pool has been revoked, the answering peer must be the one
  new owner the latest revocation names. Two verified revocations of that epoch
  naming different owners make no grant of the pool usable, whatever their
  order. A grant that is not usable can still be settled.

- An owner revocation is trusted only under an operator key pinned in the
  Fleet configuration. Before, `revocation add --keys` took the keys from a
  file given with the command and stored them beside the revocation, and every
  read verified the record under those stored keys, so a record could vouch
  for its own key. Now `add` verifies under the pinned keys and records the
  signer's pinned key alone. Each read verifies every record under the pinned
  keys again, and refuses the whole read with the store's error when a record
  names a key that is not pinned, has malformed keys (an empty or non-object
  map, non-text or non-strict-base64 keys, a key that is not 32 bytes), or
  has any other field. Fencing reads the store at every reservation, so a
  reservation is never classified usable against revocations it could not
  read.

- A Fleet mirror no longer journals or checkpoints the private accounting a
  hub before Core 0.99.66 served raw (a claim snapshot's `quota_principal` and
  `via_peer`, an operation record's `request_key`, and the payload of every
  kind no follower reads), and no reader renders or exports it from rows an
  older Fleet journalled.

- Every pinned peer consumer now enforces the federation store's active policy
  (revocation, `expires_at`, and granted namespaces) fail-closed through
  `TrustSnapshot.require_authorised()` and
  `FederationTrust.authorised_snapshot_for()`, closing the gap where only the
  sync pull fetcher ran Core's `authorise_multihub_peer` gate. Claim forwarding,
  spend reservations/settlements/status reads, attachment fetches (before start
  and before every chunk), forward-backlog `/health` probes, pinned TLS expiry
  probes, configured fleet health (`invalid_peer_inputs` / red readiness), and
  maintenance material validation now all refuse revoked, expired, or
  unauthorised peers and re-check live policy updates across retries and chunks.

## [0.12.0] - 2026-11-24

### Added

- A private-access ledger gate, `tools/check_private_access.py` with
  `tools/private_access_budget.toml`, refuses any access to another object's
  private member that the ledger does not allow, using the open-source core's
  exact measure. Every allowance needs an exception with a reason, an owner and
  a review date, and the measured roots must keep `src/synapse_fleet` and
  `tools`, so the plain check refuses a silently added allowance without any
  history. CI and a pre-commit hook run it; see `docs/private-access-ledger.md`.

- `synapse-fleet incident timeline` displays `via` beside `owner` (and includes
  `owner` and `via` in `--json` output) when rendering a Core sidecar `release`
  journal row, while preserving the existing text and five-key JSON format for
  owner-socket `release` rows without `via` and all non-`release` rows without
  copying arbitrary payload bodies.

- Added a cross-repo mirror-contract test in `tests/test_observed_export.py`
  that feeds a real journal-leased sync-daemon observed export (carrying
  matching `writer_generation` records at both envelope and snapshot levels)
  and a CLI observed export directly through Core's
  `synapse_channel.fleet_mirror_contract.parse_mirror`.

- `synapse-fleet ops --config FILE` reports each operational check on its own:
  daemon alive and, per configured peer, peer authenticated, replication fresh,
  participant reachable, message acknowledged and task outcome (the last three
  from the mirror within `--window`, default one hour), and with `--live` the
  reservation balance of each pool linked in `pool_links`. Each failed or
  unknown check carries a stable `alert_key` (check, peer, state), so a polling
  monitor raises one alert per lasting condition.
  Each check is ok, failed, unknown (no evidence) or not applicable, with its
  evidence and time; the total is never green while a check failed or has no
  evidence, and older failures are history, not the current state. `--export
  FILE --source-id ID` writes an owner-only `synapse.fleet.ops.v1` document
  (time, source label, versions, checks) with no secrets or addresses.

- `synapse-fleet pools --live --config FILE` adds each linked pool's live
  headroom from its owner beside the advertised options. A new optional
  `pool_links` config section holds the operator's {peer, alias, pool} links,
  because an advert never carries a pool id. Each linked pool is read once
  through the `spend status` client; every option is labelled `found` (with the
  owner's reading), `not_found`, `unavailable` (with the reason, never zero) or
  `not_linked`. Ranking and exit codes are unchanged, and nothing is reserved.

- `synapse-fleet spend status --peer OWNER --pool ID` reads one shared pool's
  headroom (bound, settled, outstanding, headroom, epoch, window, reading time)
  from its owner hub through the same peer credentials as `spend reserve`, with
  the same bounded retries. Only a grantee hub of the pool gets a reading
  (exit 0); otherwise `{"found": false}` (exit 1); an owner that does not answer,
  or one older than Core 0.99.49, is unavailable (exit 2). It reserves nothing.

- `synapse-fleet attachment fetch` reads one object that a peer hub's owner
  granted to this hub through Core's recipient-granted peer reads, appends it to
  owner-only staging that a rerun resumes, writes it to a new owner-only file only
  after its length and SHA-256 match, and writes a transfer receipt under the
  state directory. Fleet now consumes `request_attachment`, `AttachmentError` and
  `AttachmentStore` from Core; the `scoped-attachments` capability stays
  Core-owned until a commit into this hub's store exists.

- `synapse-fleet attachment fetch --import` commits the verified object into
  this hub's own attachment store, before any `--out` file is written, as
  `<project>/<agent>` through a new optional `local_hub` configuration section
  (URI, agent name, per-message key file, optional token file and identity key).
  The upload is Core's signed begin, chunk and commit sequence; a failure after
  the begin aborts it, an object already held is `already_present`, and a refused
  or unreachable local hub exits 4 and keeps the verified staging for a rerun.
  Transfer receipts move to schema 2 (`output` may be null; `local_commit`
  records what the local hub committed). Fleet now also consumes `SynapseAgent`,
  `MAX_CHUNK_BYTES`, `load_signing_key` and `MessageType` from Core.

### Changed

- Fleet now requires exactly `synapse-channel==0.99.64` (including the `otel`
  extra). All 110 `federation_api` names, hub wire 7, federation store 1 and
  Core's base dependencies are unchanged across Core 0.99.64's component
  ownership splits, reader-side journal replay move, layered at-rest format/key
  modules, two public shape changes (`SynapseState` protected-write table
  read-only properties and `HubAuthConfig.approval_load: ApprovalLoad | None`),
  and boolean stop-sequence fix. Fleet's record-keeping source test now imports
  `KEY_BYTES` from `synapse_channel.core.at_rest_format`; the compatibility
  manifest binds every installed-Core capability to 0.99.64, and both hash
  locks, the provenance input and the operator documents record the 0.99.64
  wheel digest.

- The unleased readers of a Fleet state directory (`synapse-fleet observed`,
  the mirrored-event feed behind pool advice and the ops mirror, the incident
  timeline's peer cursor and `doctor`) no longer create the journal layout or
  complete an interrupted prune while they read. Each reads the status, the
  checkpoint, the cursors and the segments through one held state root
  (`synapse_fleet.journal_snapshot`), so a root replaced at its path after the
  open is not followed. A peer whose prune was interrupted is now refused by the
  observed view and the event feed and named as a problem by the timeline, each
  naming the leased recovery: the running sync daemon or `synapse-fleet journal
  verify`. Its snapshot report has the status `prune_pending`, and `doctor`
  keeps reporting that peer's mirror as unhealthy (`journal_ok=false`). Leased
  reads are unchanged. A state directory that is not effective-user-owned mode
  0700 is now refused by all four readers, as `doctor` already refused it:
  `observed`, the event feed and the incident timeline used to tighten such a
  directory to 0700 and create `journal/` and `cursor/` in it while they read.
  The timeline names it as a peer journal that cannot be read.

- Extracted the `sync run` daemon composition and error mapping from
  `synapse_fleet.cli` into `synapse_fleet.sync_run_cli` (`run_sync_command`),
  calling `daemon_lifecycle.run_daemon` directly and leaving
  `synapse_fleet.cli.main` as the pure parser/dispatcher; CLI behaviour and
  exit codes are unchanged.

- Extracted the `observed` view and export CLI command from
  `synapse_fleet.cli` into `synapse_fleet.observed_cli`
  (`run_observed_command`); CLI behaviour and output are unchanged.

- Extracted the `health` CLI command from `synapse_fleet.cli` into
  `synapse_fleet.health_cli` (`run_health_command`); CLI behaviour,
  configured-readiness refusals, and exit codes are unchanged.

- Extracted the `pools` CLI command and `--live` reporting from
  `synapse_fleet.cli` into `synapse_fleet.pools_cli` (`run_pools_command`);
  CLI behaviour and pool advice output are unchanged.

- Extracted the `federation` lifecycle CLI command from `synapse_fleet.cli`
  into `synapse_fleet.federation_cli` (`run_federation_command`); CLI
  behaviour and rotation output are unchanged.

- Extracted the `doctor` CLI command and configured-peer maintenance probe from
  `synapse_fleet.cli` into `synapse_fleet.doctor_cli` (`run_doctor_command`,
  `probe_configured_peers`); CLI behaviour and report text are unchanged.

- Extracted per-peer event fetcher, TLS prober dispatch, and peer trust loading
  from `synapse_fleet.cli` into `synapse_fleet.peer_transport_selection`
  (`default_fetcher_factory`, `trust_dispatching_prober`, `configured_trust`);
  CLI and transport behaviour is unchanged.

- Moved the peer identifier pattern and validator (`PEER_ID_PATTERN` and
  `validate_peer_id`) into `synapse_fleet.peer_identity` as their single owner,
  replacing the duplicated regexes in `fleet_config` and
  `journal_retention_plan` and removing `journal_cli`'s private
  `_validate_peer_id` import from `peer_journal`. `PeerJournal`'s public API
  and each caller's error type and message are unchanged.

- Moved bounded peer-inventory enumeration (`MAX_JOURNAL_DIRECTORY_ENTRIES`,
  `bounded_directory_names`, `peer_leaf_names`, and `retained_peers_at`) from
  `synapse_fleet.peer_journal` into `synapse_fleet.journal_inventory` with no
  re-export. `PeerJournal.peers_at` now delegates to `retained_peers_at`, and
  `PeerJournal`'s public API is unchanged.

- Moved per-peer health classification (`inspect_peer_at`,
  `inspect_peer_in_root`, and `uninitialised_report`) from
  `synapse_fleet.peer_journal` into `synapse_fleet.journal_inspection` with no
  re-export. `PeerJournal`'s inspection and append paths now delegate to
  `journal_inspection`, and `PeerJournal`'s public API is unchanged.

- Encapsulated `PeerJournal`'s writer-lease binding inside private
  `_WriterLeaseSlot` in `synapse_fleet.peer_journal`, removing all cross-object
  private-attribute accesses between `_JournalWriterLock` and `PeerJournal`
  while keeping `PeerJournal`'s public API and lock ordering unchanged.

- Fleet now requires exactly `synapse-channel==0.99.63` (including the `otel`
  extra). Fleet moves from 0.99.61 directly to 0.99.63; 0.99.62 was not
  admitted. `synapse_channel.federation_api` keeps its 110 names unchanged
  across the Core 0.99.62 and 0.99.63 internal private-access and ownership
  refactors, and hub wire 7, federation store 1 and Core's dependencies are
  unchanged. Core 0.99.62 adds the `<seat>-release` claim-release sidecar
  whose `RELEASE` journal rows record `owner` and `via` alongside `task_id`
  (Fleet preserves these rows and leaves surfacing `via` on Fleet display views
  to a separate later unit), opposing `applied`/`sealed` marker contradiction
  (bringing Core 0.99.63 into full parity with Fleet's opposing-marker rule),
  and the Core-local opt-in approval-load policy. Core 0.99.63 closes version
  one of `synapse_channel.fleet_mirror_contract.parse_mirror` under its dated
  erratum accepting matching `writer_generation` records at both envelope and
  `snapshot` levels so Core's dashboard mirror feed reads Fleet's
  journal-leased sync-daemon exports. The compatibility manifest admits every
  supported capability against 0.99.63, and both hash locks, the provenance
  input and the operator documents name the 0.99.63 wheel digest.

- Fleet admitted `synapse-channel==0.99.61` (including the `otel`
  extra). Fleet moves from 0.99.59 directly to 0.99.61; 0.99.60 was not
  admitted. `synapse_channel.federation_api` keeps its 110 names, hub wire 7,
  federation store 1 and Core's dependencies unchanged. Core 0.99.60 adds an
  event-log store format floor (format 1) and read-only `EventLogReader` while
  Fleet's journal readers continue to read Core logs read-only through
  `iter_record_source`. Core 0.99.61 delivers the stop-stranding chain (`applied`
  read-backs ending their attempt, marker-bound order-independent
  reconciliation, and per-bucket reserves beyond the 32-row executor limit),
  declared migrations for older app-task queues and spend ledgers, strict
  hub-bound `sender` chat attribution, software-only operation effects, and
  pinned non-authority for chat frames; Fleet's read-side parity for `applied`
  read-backs and marker-bound reconciliation is already on `main`. Fleet's
  opposing-marker contradiction follows Core `main`'s next release and is
  stricter than a 0.99.61 hub, while its executor-claim contradictions match
  0.99.61. The compatibility manifest admits every supported capability against
  0.99.61, and both hash locks, the provenance input and the operator documents
  name the 0.99.61 wheel digest.

- The commit-message hook (`tools/check_commit_trailers.py`) now also refuses
  internal coordination identifiers anywhere outside the `Seat:` and authorship
  trailers: an agent seat identifier, a coordination record name, the internal
  reviewer's name and a hub event citation. A record name is matched by its
  shape (a capitalised prefix of one or more segments, then `_` and a dashed
  date or a compact UTC stamp), the same rule as Core's commit body policy,
  version 2. The hook checks each new message, so earlier commits are not
  judged by it.

- Fleet admitted `synapse-channel==0.99.59` (including the `otel`
  extra). Fleet moves from 0.99.52 directly to 0.99.59; 0.99.53 to 0.99.58
  were not admitted. `synapse_channel.federation_api` keeps its 110 names, hub
  wire 7, federation store 1 and Core's dependencies unchanged.
  `synapse-fleet incident timeline` and `synapse-fleet ops` now read scope
  stops from Core 0.99.55
  (`operation_stopped`), resumes (`operation_resumed`) and listed stop
  read-backs (`operation_stop_readback`): a listed `sealed` read-back whose
  `synapse.attempt-marker.v1` Git blob recomputes against the declared intent
  digest seals the attempt, a recomputed `applied` read-back disagrees with an
  `absent` verification (`UNKNOWN_INQUIRE`), and any standing stop on a scope
  containing a task's declared operation holds `incident timeline` at
  `UNKNOWN_INQUIRE` until the scope is resumed. `synapse-fleet ops` counts
  participant-sent operation, stop and level rows as participant activity while
  excluding hub-emitted stop-state and watcher-trigger rows. The compatibility
  manifest admits every supported capability against 0.99.59, and both hash
  locks, the provenance input and the operator documents name the 0.99.59 wheel
  digest.

- Fleet admitted `synapse-channel==0.99.52`; 0.99.51 was not
  admitted. `synapse-fleet journal export` and `journal retention` call Core's
  own record keeping through `synapse_channel.federation_api`, which offers it
  from 0.99.52 (`build_export`, `iter_record_source`, `assess_retention` and
  their renderers). Fleet's three copies of those modules are removed:
  `record_keeping.py`, `record_keeping_source.py` and `record_retention.py`.
  They differed from Core's only in their imports, so the schema, budgets,
  notices and output are unchanged.
  The surface no longer offers the eight lower-level names only those copies
  needed, nor `WIRE_PROTOCOL_VERSION`, which the compatibility check already
  read from `synapse_channel.core.protocol`. The manifest's inventory is the
  surface's 110 names.
  Core keeps hub wire 7 and federation store 1, and its dependencies are
  unchanged. Its new requests and journal kinds need no Fleet change: Fleet
  sends none of those requests and keeps the new kinds as ordinary events.
  A Core hub can now read its outbound peer tokens from files it re-reads at
  every attempt; the partition drill names `--multihub-watch-token-file`.
  The compatibility manifest admits every supported capability against
  0.99.52. Both hash locks, the provenance input and the operator documents
  name the new wheel digest.

- Fleet now requires exactly `synapse-channel==0.99.50`. Static production
  imports of Core go through `synapse_channel.federation_api`, the one import
  surface Core 0.99.50 adds for federation consumers. Those static imports
  (109 names) moved there from 37 internal modules; the compatibility manifest
  lists that one module, and a test refuses any other static Core import.
  Three literal dynamic imports remain. The compatibility runtime loads
  `synapse_channel` to bind provenance. `nt_file_security.py` and
  `safe_input_files.py` load `synapse_channel.core.secure_path` for the
  Windows owner-only check, because Core does not yet offer that proof on the
  federation surface. The test names those calls and refuses any other literal
  dynamic Core import. It also records each Core module name a source holds as
  a string outside an import call: the two modules the compatibility runtime
  reads Core's wire and store versions from are named, and any other is
  refused. Moving the Windows calls onto a Core seam stays open. Core can still reorganise the static imports
  without breaking Fleet. Core 0.99.50 also lets a mailbox custodian be a role.
  None of the Core modules Fleet consumes changed; Core keeps hub wire 7 and
  federation store 1, and its dependencies and extras are unchanged.
  The compatibility manifest admits every supported capability against 0.99.50;
  both hash locks, the provenance input and the operator documents name the
  new wheel digest.

- Fleet admitted `synapse-channel==0.99.49` on the way to 0.99.50. Core 0.99.49 adds
  role mailboxes, a journalled `role_binding` event, the orphaned-mailbox drain,
  the integrator contract and a read-only pool-headroom answer for grantee peers
  (`spend_request` action `status`). Of the Core modules Fleet consumes, only
  `core.journal` changed, additively (`EventKind.ROLE_BINDING`); a peer's
  `role_binding` rows are now known kinds instead of forward-compatible ones,
  and Fleet keeps them as ordinary journal events. Core keeps hub wire 7 and
  federation store 1, and its dependencies and extras are unchanged. The
  compatibility manifest admits every supported capability against 0.99.49;
  both hash locks, the provenance input and the operator documents name the
  new wheel digest.

### Fixed

- Opposing `applied` and `sealed` markers or executor claims on the same
  attempt reconciled without contradicting, so a matched `applied`-blob
  verification or an executor `confirmed_done` claim (in `state` or
  `external_effect`) paired with a kept `operation_sealed` record or recomputed
  `sealed` stop read-back could report `SAFE_TO_RETRY` (when `absent`) or
  `ALREADY_HAPPENED` (when `observed` and `verified`), and a matched
  `sealed`-blob `absent` verification or executor `not_started` claim paired
  with a recomputed `applied` stop read-back did not pin the first
  contradicting journal sequence. `operation_evidence` now matches Core's full
  contradiction rule across both marker verifications and executor outcome
  claims in both arrival orders: any opposing pair on the same attempt yields
  `UNKNOWN_INQUIRE` at the first contradicting journal sequence (never
  `SAFE_TO_RETRY` or `ALREADY_HAPPENED`, and reported as `failed` by
  `synapse-fleet ops`), while matching marker pairs, unscoped verifications,
  cross-attempt verifications, non-executor outcomes, declarer
  self-verifications and mismatched markers stay uncontradicted. Remembered
  per-attempt marker and claim state is also keyed by attempt object rather
  than attempt identifier string so duplicate attempt identifiers match Core's
  per-attempt state.

- The cross-hub dependency ceremony measured each Core command's timeout from
  process start, so interpreter startup under host load could expire it before
  the command reached the hub or opened its database. `--timeout-seconds` is
  now the exchange deadline, measured from the command's first connection to
  the hub, or from the database file being opened when the command does not
  use a hub. A command that never reaches that event is stopped by a
  separate startup guard. A refusal still returns at once, with no retry.
  A `ws://` URI with no port uses 80 and a `wss://` URI uses 443. The waiter
  reads that Core command's hub URI as `--uri VALUE` or `--uri=VALUE`.

- An independent `operation_verified` row reconciled every already-ended
  attempt of its operation as a blanket rule and dropped marker-bearing
  verifications recorded before an attempt ended. `operation_evidence` now
  matches Core's marker-bound reconciliation: a `marker_object` that recomputes
  to one attempt's `applied` blob (for `observed` or `absent`) or `sealed` blob
  (for `absent` only, scoped to `evidence.attempt_id` when present) binds
  exclusively to that attempt, remembers the observation while the attempt is
  open without ending or sealing it, reconciles it as soon as any terminal
  outcome, seal, or closing stop read-back ends it, and never reconciles a
  sibling attempt. A mismatched `marker_object` reconciles nothing with no
  blanket fallback, an unscoped verification keeps the end-first rule, and
  verdicts stay fail-closed (`applied`, open, or unreconciled attempts never
  become `SAFE_TO_RETRY`).

- A stop read-back whose marker recomputes to `applied` left that attempt
  open. The attempt now ends as `applied` (not `sealed`), and a later `sealed`
  read-back does not replace it, nor does `applied` replace `sealed`. An
  independent observation reconciles the ended attempt. The effect verdict is
  unchanged: `applied` together with independent `absent` stays
  `UNKNOWN_INQUIRE`, and independent `verified` stays `ALREADY_HAPPENED`. An
  `applied` attempt cannot become `SAFE_TO_RETRY`.

- `synapse-fleet doctor` and `synapse-fleet sync status` refused a snapshot
  the daemon had atomically replaced while it was being read, because the
  held inode then had no links. That replacement is now its own error, and
  the status readers try again a bounded number of times so they return the
  newer snapshot. A held unlinked inode is still not accepted, an in-place
  write is still refused, and a writer that never leaves a stable snapshot
  ends in the replacement error instead of hanging. The claim-forward status
  reader uses the same bound.

- `synapse-fleet incident timeline` and `synapse-fleet ops` treated any
  `operation_verified` row as independent evidence, including a verification
  sent by the operation's own declarer, and did not read
  `operation_attempt_answered` or `operation_sealed` rows. A declarer's own
  verification could therefore report `ALREADY_HAPPENED` or `SAFE_TO_RETRY`,
  and an early `absent` observation taken while an opened attempt was still in
  flight or ended without a later observation could report `SAFE_TO_RETRY`.
  Only verifications from an identity other than the operation's declarer now
  count (declarations or verifications missing a sender stay
  `UNKNOWN_INQUIRE`), `ALREADY_HAPPENED` continues to hold on an independent
  `observed` and `verified` reading, and `SAFE_TO_RETRY` additionally requires
  every opened attempt on the task to be either `sealed` or reconciled by an
  independent observation recorded after the attempt ended.

- After a peer recovered, `synapse-fleet ops` showed no trace of its outage: a
  successful pull cleared the only error the view counted, so `history` was
  always zero. The daemon's status now keeps `earlier_failures` for each peer
  (failures that a later success or a daemon restart ended; never cleared) and
  `ops` reports that count as the peer's history. A snapshot written before
  this field existed reads as zero.

- Configured `health --config` took a status snapshot dated after the clock as
  zero seconds old, so after the clock moved back a healthy old snapshot could
  report green. Such a snapshot now counts as not current (red), with its
  negative age reported, the rule `doctor` and `ops` apply.

- `synapse-fleet ops` could look healthier than its evidence. A delivery
  receipt still pending counted as acknowledged; it is now `unknown` until it
  resolves. A peer pull or status snapshot dated ahead of the clock (after the
  clock moved back) counted as current; it is now `unknown` for a peer and
  `failed` for the snapshot, the rule `doctor` already applies. A message's latest receipt was
  chosen by wall-clock time, so a resolution journaled after a clock step back
  was ignored; it is now chosen by journal sequence. A task whose effect was
  verified absent became an unknown outcome once a later claim fenced it; the
  outcome check now judges the effect alone. A participant seen before with no
  current evidence was `not_applicable`; it is now `unknown`. Two failing pools
  of one owner shared one alert key; each reservation check now names its pool
  as `subject`, which is part of the key (other checks keep their keys).

- Two transfers of the same attachment object shared its staging file. While
  one waited for the local hub to accept its import, another transfer of that
  object from a different source could replace the staged bytes, and the first
  would then write those bytes under a verified receipt. A transfer now holds an
  exclusive lock on the object's staging from preparation to cleanup; a second
  transfer of the object, and a discard, are refused while it runs.

- `pools --live` with an identity key file that was missing or not a usable
  Ed25519 key ended in a traceback once the first owner was read. The shared
  identity key is now checked with the configuration, so the command exits `2`
  with the reason and reads no owner. The documentation also said an owner older
  than Core 0.99.49 gives `not_found`; it refuses the read, which is reported as
  `unavailable`, and the text now says so.

- The `ops --export` document replaced URIs only in a peer's last error. A live
  reservation failure carried the pool owner's URI into the export, and bare
  socket addresses survived everywhere. Every check's detail in the export now
  has URIs replaced by `<uri>` and IP addresses and `host:port` pairs by
  `<address>`.

- `attachment fetch --import` accepted a plaintext `ws://` local hub on another
  host and sent the hub token and the attachment bytes to it unencrypted. A
  `local_hub` outside loopback must now use `wss://`; a `ws://` one is refused
  when the configuration loads and again before any import session opens.

- Two attachment transfers of one object that finished in the same second wrote
  the same receipt name, so the second replaced the first. Receipt names now end
  in a random suffix and a receipt is never replaced.

- The record-keeping export categorised journal kinds from a copy of Core's
  lists that had fallen behind, so newer kinds (connect-token refusals,
  mailbox handovers, operation records, role bindings) were reported as general
  records. Fleet now takes the categories from Core's `purpose_for_kind`, so
  each kind is categorised exactly as Core categorises it.

## [0.11.0] - 2026-11-08

### Added

- `synapse-fleet otel export --correlate` places each hub's model usage,
  claim denials and operation records into their task traces under Core's
  correlation contract `synapse.correlation.v1`, with global
  `(hub_id, local_seq)` span ids; an operation's outcome and verification
  spans hang from its declaration. Every correlation span carries exactly the
  contract's attributes in both profiles. Export receipts move to schema
  version 3, which records the contract, the correlation span count and the
  unmatched and unreadable record counts; schema 1 and 2 receipts still
  verify. `otel verify` prints the contract, and the offline validator
  reconstructs correlated captures, including their integer and float
  attributes.

### Changed

- Fleet now requires exactly `synapse-channel==0.99.48`. In Core 0.99.48
  worker-session tells its provider the operation id of its outcome report
  (`SYN_OPERATION_ID`), so a provider can declare the operation its report and
  verification name, and the correlated OTel projection follows correlation
  contract `synapse.correlation.v1`. Of the Core modules Fleet consumes, only
  `core.causality_otel` (two optional `OtelProjection` fields that only a
  correlated projection sets) and `otel_export` (the contract name on a
  correlated projection's resource) changed; an uncorrelated projection, its
  JSON document and its resource are unchanged. Core keeps hub wire 7 and
  federation store 1, and its dependencies and extras are unchanged. The
  compatibility manifest admits every supported capability against 0.99.48;
  both hash locks, the provenance input and the operator documents name the
  new wheel digest.

## [0.10.0] - 2026-11-08

### Added

- `synapse-fleet incident timeline` reads a Core hub's operation records
  (`operation_declared`, `operation_outcome`, `operation_verified`). A verified
  observed effect is `ALREADY_HAPPENED`; a partial, unobservable, unverified,
  disagreeing or malformed record is `UNKNOWN_INQUIRE`; an effect verified
  absent can be `SAFE_TO_RETRY` only at the declaration's epoch, with a
  non-zero budget and a fresh peer. `--peer-id` names the hub's peer in
  `--state-dir`, because a Core hub's rows do not name their hub. Journals
  without operation records are judged as before.

### Changed

- The scheduled and manual CodeQL runs use the owner's self-hosted runner,
  because the private repository has no hosted minutes for them. Push and
  pull-request runs stay on GitHub-hosted runners, and the workflow contract
  refuses a self-hosted runner in any other job.

- Fleet now requires exactly `synapse-channel==0.99.47`. Core 0.99.47 lets a
  hub journal operation records, which the incident timeline above reads. Of
  the Core modules Fleet consumes, only `core.journal` (the three operation
  event kinds and a mailbox handover kind) and `core.protocol` (the matching
  message types) changed, and both only gained names. Core keeps hub wire 7
  and federation store 1, and its dependencies and extras are unchanged. The
  compatibility manifest admits every supported capability against 0.99.47;
  both hash locks, the provenance input and the operator documents name the
  new wheel digest.

## [0.9.1] - 2026-11-08

### Fixed

- `synapse-fleet incident timeline` now reads journals whose rows a Core hub
  authenticates. It uses the hub's own `<journal>.rowmac.key` when that file
  exists, and `--row-mac-key` and `--second-row-mac-key` name the keys of
  journals copied without them. Before this, every such journal was refused.
  A named key that is missing, readable by others, malformed, or from another
  hub refuses the command, and no key is created.
- `synapse-fleet doctor` no longer reports a reachable peer as unreachable
  when its probe meets a pull of the running daemon. Both use the same
  identity, and a Core hub closes the second connection under one name with
  code 4009 and the reason `name conflict`. The doctor now repeats only that
  refusal, after 0.1 s, 0.2 s and 0.4 s. A conflict on every attempt is
  reported as `local identity held by another connection`. The refusal is
  kept when a token-bearing error chain is redacted.

## [0.9.0] - 2026-11-08

### Security

- The optional `dev` extra now requires `opentelemetry-sdk` and
  `opentelemetry-exporter-otlp-proto-http` at 1.45.1 or newer. SDK
  1.43.0 depends on `opentelemetry-api` 1.43.0, which is inside
  GHSA-xcq7-p3pf-p88h (affected through 1.45.0, fixed in 1.45.1). The
  hashed test lock already installs 1.45.2 and is unchanged.

### Added

- `synapse-fleet incident timeline` reads one existing event journal and
  prints a payload-free timeline plus one verdict per task: `SAFE_TO_RETRY`,
  `ALREADY_HAPPENED`, `UNKNOWN_INQUIRE`, or `STALE_NODE`. A missing or
  contradictory record is `UNKNOWN_INQUIRE` and is never called safe. The
  command does not mutate, retry, prune, or create keys. `--since` limits
  the printed events only. A missing `partitioned` or `offline` field is not
  treated as connected, and a retry is called safe only when `--state-dir`
  shows a peer cursor equal to its tail. `--second-journal` reads an optional
  second event journal and does not write it. The same path, a symlink, or a
  hard link is refused. A separate copy of the bytes is a different file and
  does not prove a second host. The verdict stays
  `UNKNOWN_INQUIRE` unless both journals show the same tail and both record
  `partitioned` false and `offline` false. One journal without that flag is
  unchanged.

### Changed

- The package coverage floor rises from the temporary 93% to 93.97%, the
  level the complete union reached on every Python profile (93.975% exact).
  The report now shows two decimals, and the floor is the reached value
  rounded down to that precision. The CI-tool gate stays at 100%.

- Names describe what they do instead of citing internal planning codes.
  Operator-visible effects:
  - the demonstration scripts install under
    `share/synapse-fleet/demos/cross-hub/` and the runbooks
    are `docs/cross-hub-*.md`;
  - the federated OTel validator override is `OTEL_CROSS_HUB_VALIDATOR`.
    A retired override stops the ceremony, even when set to an empty value.
  - the compatibility manifest schema is
    `synapse-fleet.core-compatibility.v3`; its four evidence profiles are
    `cross-hub-audit-equality`, `cross-hub-dependency-unblock`,
    `cross-hub-partition-recovery` and `cross-hub-federated-otel`, and a v2
    manifest is refused;
  - runbook example values (namespaces, run ids, state paths) use
    `cross-hub` instead of the old code.
  Update scripts that call the installed demo path or set the old variable.
  Earlier changelog entries are reworded the same way.

- Python 3.11 is the minimum supported runtime. Python 3.10 is no longer
  supported. The package matrix and the timing aggregate are 3.11, 3.12 and
  3.13. MyPy uses language version 3.11. Ruff targets `py311`. `UP042`
  stays ignored because rewriting `str` and `Enum` classes to `StrEnum`
  changes `str()` and `format()`.
  The licence checker reads TOML with the standard library. An existing
  3.11 or newer environment needs no other migration. A 3.10 environment
  has to move to Python 3.11 or newer before installing this change.

- Fleet now requires exactly `synapse-channel==0.99.46`. Core 0.99.40 shipped
  result verification and outcome contracts; 0.99.43 raised its own
  OpenTelemetry extra floor to 1.45.1, so `synapse-channel[otel]` consumers
  get the patched API; 0.99.44 adds verdict staleness and a lighter pane-bridge
  wait. Between 0.99.44 and 0.99.46 five of the Core modules Fleet consumes
  changed: `core.journal` (connect-token event kinds), `core.merkle` (a public
  name for the tree hash) and `core.event_row_mac` (a read-only key loader)
  only gained names; `core.multihub_claim_transport` now refuses a malformed
  claim-peer URI before connecting, and it and `core.spend_transport` treat
  every WebSocket failure, including a refused handshake, as a transport
  failure. Fleet's consumed symbols are unchanged. Core 0.99.46 keeps hub
  wire 7 and federation store 1, its runtime dependency is still
  `websockets`, and only its `dev` and `mcp` extras moved (MCP 2.3.0), which
  Fleet does not install. The compatibility manifest pins wire version 7,
  every supported capability is admitted against 0.99.46, and both hash
  locks, the provenance input and the operator documents name the new wheel
  digest. Historical evidence recorded against 0.99.37 is unchanged.

### Fixed

- The commit-message hook refuses a `Seat:` trailer that is a bare vendor
  name, not only one that starts with `<vendor>-`. Local pytest runs now fail
  on the same warnings as the hosted package job.

- The package coverage aggregate no longer fails when a worker and the
  aggregate run on different Python patch releases of the same interpreter
  (for example 3.13.17 and 3.13.18 during a runner image rollout), which put
  the installed package under a different absolute prefix ("No source for
  code"). Each worker artifact now records the SHA-256 of every measured
  source file; the aggregate maps a worker's source root onto its local root
  only after every measured file is byte-identical, and refuses otherwise.
  The 93% package gate and the 100% CI-tool gate are unchanged.

## [0.8.2] - 2026-10-30

### Added

- `synapse-fleet journal export` reads one existing event journal and prints
  its payload-free snapshot commitment as text or JSON. `synapse-fleet journal
  retention` compares the oldest retained event with a six-calendar-month
  anniversary and deletes nothing. Neither command prunes peer segments.

- `synapse-fleet journal authority` refuses a restored snapshot whose epoch is
  older than the fence kept outside the backup. The same decision is what the
  operation profiles use during a partition and while offline.

- `synapse-fleet journal recovery` reports whether a deployment marker, a
  commit already reachable from a remote-tracking ref, or a recorded migration
  identifier is present. The command does not repeat the mutation.

### Changed

- Distribute each Python 3.10–3.13 package suite across two complete module
  shards using one immutable timing snapshot. The existing quality checks
  require every worker and tooling job, validate the complete execution union,
  and apply the original 93% package gate after combining real branch data.
  CI tooling retains 100% coverage and the native Windows lane is unchanged.
  Only successful complete matrices update timing history.

- The compatibility manifest carries the four cross-hub implementation receipts
  forward with the Fleet version that produced them. A receipt from this or
  an earlier Fleet release is accepted unchanged; a receipt newer than the
  manifest is refused. Earlier releases required every receipt to repeat the
  current version, so raising the version would have rewritten them.

- Align the pre-commit environment creator in the security-tool lock with
  its current audited release (nodeenv 1.11.1).

## [0.8.1] - 2026-10-29

### Changed

- Bound native NTFS fixture partitioning and formatting separately from quick
  control commands, and retain its elapsed time and deadline with the owned
  child result. Storage-pressure and detach/restoration assertions stay intact.
  Document the supported interpreter for regenerating security-tool locks.

- Native snapshot publication allows readers to open the newly published
  generation before the publisher closes its rename handle, while retaining
  the exclusion of in-place writes. Windows CI exercises this exact interval
  and the existing signal-driven daemon shutdown and replay cases.

- Refresh every hash-locked dependency profile with the patched OpenTelemetry
  family and current certificate bundle. Align the pre-commit environment
  creator with its audited release and update the package build backend.
  Security tooling resolves for its existing Python 3.12 automation jobs;
  product test profiles retain Python 3.10 and newer. Hash verification and
  every dependency audit gate remain required.

- The overview no longer says the package operates the federation primitives
  "at production grade". It states what the package runs, that its declared
  status is alpha, and that the qualified packages, hosts, routes and cases,
  and what was not qualified, are those recorded in the cross-hub validation
  document.

- Diagnostic horizon tests use Fleet's owned pinned TLS connector and force
  collection after real sessions close, detecting leaked transports on Python
  3.10 during the owning test instead of a later unrelated test.

- The package-wide coverage floor is temporarily 93% in local configuration
  and CI. Statement and branch measurement stays enabled, with a target of
  100%; the separate CI-tool coverage gate remains at 100%.

- Runtime regression tests expect fixed caller-safe diagnostics while retaining
  invalid inputs, target preservation and recovery checks. Private state fixtures
  reach the intended schemas; file-size fault probes always restore their limits
  and retain subprocess coverage outside disposable input directories.

- Live maintenance tests use Fleet's owned pinned TLS connector so failed and
  completed probes close their transports.

- Native console signal tests inspect held Win32 process identities directly,
  including parentage and creation times, instead of launching PowerShell/CIM.
  The native Windows CI job includes the dedicated process identity tests.

- Maintenance preview classifies explicitly empty service and tunnel unit
  names as invalid references through both the public API and CLI.

- Writer shutdown releases borrowed-operation accounting even when descriptor
  closure fails, preventing an indefinite wait after a reported kernel error.

- Receipt custody tests qualify real Windows parent-reader sharing refusal,
  handle release and publication recovery, plus POSIX advisory-lock behavior.

- Receipt custody tests now include real Linux file-size refusal and a bounded
  Windows NTFS disk-full fixture, with same-target recovery and disk restoration.
  The native CI contract requires the storage-pressure case. Source archives
  include public CI tools and workflows for their contract tests.

- The exact current Core pin advances to the published 0.99.37 wheel.
  Receiving-journal storage profile 4 fixes forwarded expiry and session
  supersession; existing forwarded journals require Core's explicit offline
  ownership binding and a pre-adoption backup. Wire version 6, historical cross-hub
  evidence and diagnostic Core 0.99.5 remain unchanged. The corrected unsigned
  CI pair passed the finite two-host Linux matrix over a Tailscale tunnel and
  direct LAN, including receiving expiry, outage/restart, deduplication, actual
  old-peer refusal and guarded restoration. See
  [cross-hub validation](docs/cross-hub-validation.md) for the tested objects and
  scope; signed Fleet release, sustained load and native Windows qualification
  remain separate.

- The exact Core product pair advances to 0.99.36 and hub wire version 6,
  preserving peer negotiation and leaving attachment transfers Core-owned.
  Grant usability passes the
  current time and configured clock-skew margin to Core, including replay and
  lost-reply recovery. Interrupted handshakes use Core's transport error;
  in-memory forwarding ledgers now retire their SQLite connections.

- **Spend tests under strict types.** The spend client, CLI and evidence-matrix
  tests are now clean under `mypy --strict`, gated in CI, in the workflow
  contract and in a pre-commit hook. The evidence module states its real
  scope: one packaged owner hub and two requesting client identities, with
  the bound governing new admissions.

### Fixed

- Native Windows licence admission uses NT ownership and DACL checks for both
  signed licence and public-key trust inputs, replacing the POSIX-only UID
  call. Unsafe files still exit with code 2 before peer credentials or network
  use; signature, revocation, time and hub-count verification are unchanged.
  Operator help and offline configuration validation also start without POSIX
  locking support; unsupported journal and metrics writers refuse before
  creating state.

- Pinned TLS accepts the configured CA-signed server leaf on Python 3.10–3.12.
  Explicit partial-chain verification ends at the configured certificate;
  hostname, expiry and client mTLS checks remain enabled. A different server
  certificate issued by the same CA is refused.

- `doctor` no longer reports a healthy deployment merely because live peers
  respond while daemon status is missing, stale, future-dated, or for another
  identity. The default status age limit is 300 seconds, configurable with
  `--max-status-age`; local `status_warnings` remain separate from peer findings.

- **`synapse-fleet spend`: findings of an independent spend-ledger review.**
  - **Expired grants.** An expired grant, for example one replayed or recovered after a lost
    reply, was reported usable. Usability now requires the owner-stamped expiry
    to lie beyond `--max-clock-skew` (default 30 s), and a missing or unreadable
    expiry fails closed.
  - **Late revocations.** The CLI loaded the revocation store once before the request, so a
    revocation delivered while the reply was delayed was missed. It now
    re-reads and re-verifies the store when it classifies the answer.

- **A checkpoint no longer bricks the journal after a Core pin upgrade.**
  - A checkpoint keeps every event kind its pinned Core does not know, as
    opaque anchors.
  - After the pin advanced to a Core that knows such a kind but does not fold
    it, the strict minimality check refused the whole checkpoint, and with it
    the observed view and replay. 0.99.33 added `identity_enrollment` and
    `entitlement_advert`, which is what surfaced it.
  - The check now accepts a surplus anchor whose kind is known now but was
    unknown to Core 0.99.5, the oldest supported Core, within the opaque-anchor
    limit; the next checkpoint compacts it.
  - A surplus board, progress, claim, chat or other baseline event still
    refuses.

### Added

- **`synapse-fleet spend` reserves and settles on a shared-pool owner hub (not yet
  enforced).**
  - It uses the owner peer's config entry: pinned TLS, client identity, token
    and the `identity` key.
  - Retries are idempotent (same key, same usage reference). A lost reply is
    recovered with `query` before any retry, and a grant is never cached.
  - An unreachable owner fails closed with exit 2.
  - `spend revocation add|list` keeps an owner-only store of operator-signed
    owner revocations, verified on write and on every read. A grant of a
    revoked epoch is reported as not usable.
  - Capability `shared-pool-reservations`; Core symbols from `spend_transport`
    and `spend_epoch`.

- **`synapse-fleet pools` ranks peer hubs' advertised compute pools
  (journal-only advertisements).** It reads the redacted `entitlement_advert` rows owners publish
  with Core's `synapse entitlements advertise` from the local mirror only.
  - Each row is validated with Core's `validate_advert`; a malformed one is
    reported, never used.
  - The latest advertisement per (peer, alias) wins, and an alias two hubs
    claim is excluded as conflicting authority.
  - Stale advertisements are shown with a `stale` reason, never dropped.
  - Candidates are ordered by expiry, then remaining-balance bucket. Every
    other window carries explicit exclusion reasons, and project, capability,
    resource-kind and unit filters apply.
  - The output is advisory only. Checkpoints retain the latest advertisement
    per hub and alias, so a prune does not lose it.
  - Capability `fleet-pool-advice`; Core symbols
    `entitlement_advert.validate_advert` and `EntitlementAdvertError`.

- **A follower can prove its id with an identity key.** The versioned config gains an optional root
  `identity` object: `key_file` (an owner-only Ed25519 PEM, a path or
  `credential:NAME`) and `key_id`.
  - `sync run`, `doctor --config` and `maintenance` sign the first frame of
    every peer pull with that key, as `local_id`.
  - A hub that requires identity binding then admits the follower without a
    client certificate, which a TLS-terminating proxy removes.
  - The hub serves it when its serving grant for `local_id` names the key as
    `identity_key_id` (Core 0.99.34).
  - An unusable key fails `config validate` and daemon start, and the error
    names the file, never key material.
  - Capability `signed-follower-registration`; Core symbols
    `peer_identity.PeerRegistrationSigner`,
    `peer_identity.load_peer_registration_signer` and
    `identity_keys.IdentityKeyError`.

- `synapse-fleet doctor --config` shows each configured peer hub's cross-hub
  forward backlog, read from Core `/health` (Core 0.99.30 or later with
  `--metrics`). The new per-peer `health` block names the owner-only metrics
  token file.
  - The probe reuses the peer's pinned certificate and client identity.
  - The doctor warns when the oldest waiting forward is older than
    `--max-forward-backlog-age` (default 300 s), when the probe fails, and when
    the peer's Core predates the field.
  - JSON adds `forward_backlog` and `forward_backlog_state`; capability
    `forward-backlog-view`.

- Add `tools/check_commit_trailers.py` and wire it as a `commit-msg` hook. This
  repository had no commit-message gate, so the mandatory single authorship
  line and vendor-neutral `Seat:` trailer were unenforced locally. The gate also
  refuses the attribution trailers a vendor tool injects by default, which once
  reached dozens of commits in this ecosystem and can only be removed by
  rewriting history. Prose naming a third-party product stays allowed under the
  provider-name exception; only the injected trailer forms are blocked.

- Add `tools/hook_python.py`, which resolves the interpreter owning this
  repository's dependencies — an explicit `SYNAPSE_FLEET_HOOK_PYTHON` override,
  then `.venv/bin/python`, then `.venv/Scripts/python.exe`, then the running
  interpreter — and runs a command under it. Hooks needing third-party packages
  route through it instead of a hardcoded path, so they behave correctly on
  Windows, when the environment lives elsewhere, and when an operator needs to
  point them at a specific interpreter.

- Add a pre-commit configuration. Every pinned hook revision equals the version
  this repository's CI already runs: ruff `v0.16.8`, typos `v1.50.2`, gitleaks
  `v8.30.1`. Hooks declared `language: system` invoke the project interpreter
  explicitly so a verdict does not depend on which interpreter the ambient
  `PATH` resolves. The pre-commit stage runs formatting, linting, spelling,
  secret detection, strict typing and the fast repository contracts; the
  pre-push stage runs Bandit, REUSE lint and the Action pin check. `pre-commit`
  is declared in the `dev` extra.

- Add optional atomic Studio mirror exports through `observed --export-file`
  and post-cycle `sync run --observed-export-file`, with explicit source labels.

### Fleet status and daemon fixes

- `synapse-fleet doctor --config` now probes each peer through that peer's
  own configured `trust` pair and client identity. It used only the global
  `--trust-config` pair, so a mutual-TLS peer that `sync run` reached showed as
  "peer unreachable", with a system-CA TLS warning. The global pair still
  covers peers without their own trust and supplies peering state
  (DOCTOR-CONFIG-PEER-TRUST).

- Retain observed peer drain completion and budget-exhaustion evidence in
  JSON and terminal output instead of showing only poll success.

- Preserve unknown peer failure counts as null instead of zero in observed
  views. Show unavailable sync times as unknown and retain the source status
  snapshot timestamp independently of rendering and checkpoint replay.

- Preserve observed board conflict and display-winner provenance in Fleet JSON
  and show their source hubs in terminal output, including checkpoint replay.

- Stop the sync daemon from recording a successful poll when a peer accepted
  the connection but sent no page before the per-peer wall-time budget
  expired. Such a zero-page expiry now preserves `last_success_at` and the
  durable cursor, increments `consecutive_failures`, records
  `no peer response within <budget>s (wall_time)` as `last_error`, and enters
  exponential backoff like a transport error. Completed-page partial success
  and empty short pages remain successful polls.

### Removed

- **Inline `--token` on `sync run` and `doctor`.** A token on the
  command line is visible in the process list.
  - Peer tokens now come only from owner-only `token_file` entries in the
    versioned config, or from systemd credentials.
  - The deprecated legacy flags still reach peers that need no token.
  - `_default_fetcher_factory` no longer takes a global token.
  - Library callers may still give a `PeerLink` its own token; that never
    appears in a command line.
  - No licensee delivery has happened, so no deployed command line breaks.

### Core pins and Fleet workflow changes

- Advance the exact product Core pin to the published 0.99.35 wheel (SHA-256
  `2cacb09dc8a076901b04ae152e6cebf0dd27823b93261c42e3558a318e348709`, sdist
  `7a5dde5c44e5633803a6cad23b5064d76359a40b093d12f7c6727200b8b50f46`).
  - 0.99.35 adds the pool-owner layer (spend ledger, peer reservations,
    owner failover) that Fleet's reservation client builds on.
  - All 81 consumed symbols are signature-identical; the wire version (5), the
    federation-store version (1), the event kinds and Core's base dependency
    metadata are unchanged.

- Advance the exact product Core pin to the published 0.99.34 wheel (SHA-256
  `3eae04fc0a3e1299940973cddce8aadde55c1bce4fc1b31982473bb988d5a9c7`, sdist
  `f8b55d7e2c14dd3825bfd4d4509d4cfdfda9846ae25d4255480a8256ebfd5d7d`).
  - 0.99.34 lets a serving grant name an identity key, so a signing follower
    behind a TLS-terminating proxy is served, not only admitted; Fleet's
    identity key (above) relies on it.
  - Consumed symbols are otherwise signature-identical; the hub wire version
    (5), the federation-store version (1) and Core's base dependency metadata
    are unchanged.

- Advance the exact product Core pin to the published 0.99.33 wheel (SHA-256
  `477549e85382bf7815d068df00bfbd41773cf2aea09df060d377acae655ba267`, sdist
  `bee7034e131a391fca5a3708fbeb56c6d724fcde2ed39bb47ce9de211797f5c5`).
  - Four consumed transports (`network_fetcher`, `forward_claim`,
    `relay_operator_action`, `forward_dead_letter`) gain an optional `signer=`
    keyword whose default leaves the frames unchanged; every other consumed
    symbol is signature-identical.
  - `EventKind` gains `identity_enrollment` and `entitlement_advert`. The hub
    wire version (5), the federation-store version (1) and Core's base
    dependency metadata are unchanged.

- Advance the exact product Core pin to the published 0.99.32 wheel (SHA-256
  `1736df59595d3f4dc609240ac242239c3a926f5db1c60d0eeed0b4662cc92f88`, sdist
  `8dbe7f6aa1a424b83cdb5dd17bd2c58a1f509b274afa1254321acbc670791260`).
  - Every Core symbol Fleet consumes, Core's base dependency metadata, the hub
    wire version (5) and the federation-store version (1) are unchanged.
  - 0.99.32 changes only surfaces Fleet does not use: encrypted chat payloads
    (envelope version 2, opened once per receiver), the client's per-message
    authentication sequence, and the new `synapse aef` verification commands.

- Advance the exact product Core pin to the published 0.99.31 wheel (SHA-256
  `8858c6a030a74a0b2f468af93ef07e997d8f86031032697c36e3704bd8a1ec6b`, sdist
  `f9f041860c229ff6cfecc4635289ff4935b0b0e043ea2eed40a51782c37bf25c`).
  - Every Core symbol Fleet consumes, Core's base dependency metadata, the hub
    wire version (5) and the federation-store version (1) are unchanged.
  - 0.99.31 changes how hubs run: an off-loopback or declared multi-seat hub now
    requires provisioned identity, and a `--db` hub authenticates its journal
    rows.
  - A Fleet follower registering under its serving-grant id is admitted by an
    identity-bound hub. A new real-hub test pins this: the granted follower
    syncs, an ungranted name is refused, and the same granted follower is
    refused on Core 0.99.30.

- Advance the exact product Core pin to the published 0.99.30 wheel (SHA-256
  `029d42fb164371e5c84ab96a10460a34b2d3d61374d291a09a2898650b0f452e`). Every Core
  symbol Fleet consumes, Core's base dependency metadata, the hub wire version (5)
  and the federation-store version (1) are identical to 0.99.29; 0.99.30 adds only
  the hub's forward-backlog health and metrics fields.

- Advance the exact product Core pin to the published 0.99.29 wheel (SHA-256
  `0d3af814308af8ddcc873ba8df917c17287698c46f0980998cf01dcb97b0e89c`) and bind
  Fleet metadata, the compatibility manifest, both hash locks, provenance input,
  tests and operator documentation to it. The hub wire version moves from 2 to 5.
  Session-bound delivery (wire 3), scoped attachments (wire 4) and cross-hub
  message forwarding (wire 5) are admitted as Core-owned capabilities that Fleet
  preserves but does not operate. Every Core symbol Fleet consumes keeps its
  signature; `EventKind` gains four delivery kinds and loses none. The
  diagnostic N-1 gate now accepts an older hub wire version, because Core peers
  negotiate down, but still refuses a newer one; the product gate stays exact.
  Tests that hardcoded wire version 2 now read Core's constant.

- Advance Gitleaks from 8.24.3 to 8.30.1 and the typos action from v1.48.0 to
  v1.50.2 across every surface that declares them: the workflow version and both
  content-addressed digests, the CI contract checker, its test fixture and the
  supply-chain documentation. Both scanners were executed at the new versions
  before adoption; Gitleaks scanned 140 commits with no finding and typos
  reported none over the CI file selection. The typos pin is the dereferenced
  tag commit, not the annotated tag object.

- Advance the exact product Core pin to the published 0.99.26 wheel and bind
  Fleet metadata, compatibility declarations, hash locks, provenance input,
  tests, and operator documentation to its verified SHA-256 digest. The
  admitted range adds dashboard, setup-verification and host-session surfaces
  Fleet does not consume, and canonicalises direct receiver aliases before
  liveness, durable delivery and receipt handling. Fleet's consumed Core symbol
  inventory, hub wire version and federation-store version are unchanged, and
  the diagnostic N−1 member remains 0.99.5.

- Raise the Fleet package line-and-branch coverage gate from the temporary 95%
  floor to the fully exercised 100% product target.

- Advance the exact product Core pin to the published 0.99.22 wheel and bind
  Fleet metadata, compatibility declarations, hash locks, provenance input,
  tests, and operator documentation to its verified SHA-256 digest. This Core
  release fixes reconnect wait bounds, truthful post-restart status, and
  one-shot receipt correlation used by the physical federation path.

- Advance the exact product Core pin to the published 0.99.21 wheel and bind
  Fleet metadata, compatibility declarations, hash locks, provenance input,
  tests, and operator documentation to its verified SHA-256 digest. This Core
  release restores project-bound identity precedence and submits an accepted
  staged wake instead of leaving it pending in the provider composer.

- Advance the exact product Core pin to the published 0.99.20 wheel and bind
  Fleet metadata, compatibility declarations, hash locks, provenance input,
  tests, and operator documentation to its verified SHA-256 digest. This Core
  release prevents repeated pane-wake pastes after a prompt was already staged.

- Advance the exact product Core pin to the published 0.99.19 wheel and bind
  Fleet metadata, compatibility declarations, hash locks, provenance input,
  tests, and operator documentation to its verified SHA-256 digest.

- Publish a complete package-root Python API register and enforce exact parity
  with the real lazy facade and runtime docstrings. This documents the supported
  import boundary without promoting deeper implementation modules.

- Promote the exact product Core pin to the latest published release,
  `synapse-channel==0.99.18`, and bind active compatibility, locks, provenance,
  and physical cross-hub operator instructions to that artifact. The four immutable
  Core 0.99.2 cross-hub implementation-evidence tuples remain unchanged.

- Promote the exact product Core pin to `synapse-channel==0.99.14` and bind
  current compatibility and provenance input to the released wheel digest.
  Core multihub serving policy plus operator-relay/dead-letter forwarding are
  now `supported` because their required symbols are present in the immutable
  0.99.14 artifact. Diagnostic Core 0.99.5 and historical cross-hub evidence remain
  unchanged.

- Upgrade the packaged Core contract to schema v2 with explicit capability
  ownership, operating mode, release status, promotion gate, released-Core
  binding, and per-capability Core symbol inventory. Supported Core/shared rows
  are checked against the exact installed product artifact; source-complete Core
  serving and secure relay support stayed `pending-core-release` until an
  immutable product Core artifact supplied their required symbols.

- Pin `stevedore==5.5.0` in tools lock for the Python 3.10 CI matrix
  (`stevedore` 5.9 requires Python >=3.11). Restore SPDX headers on
  pip-compile lockfiles after regeneration so REUSE lint stays green.
- Raise the exact current product requirement to `synapse-channel==0.99.13`
  while retaining Core 0.99.5 as a diagnostic N−1 matrix member. Historical cross-hub
  receipts remain explicitly bound to Core 0.99.2 and their original commits
  and wheel digests. PyPI wheel SHA-256
  `0c0f7471f92412d257eefc645f554677fbe81dbc4958af8fa62b6c7c22fd494c`
  verified at <https://pypi.org/pypi/synapse-channel/0.99.13/json>.
- Record released-artifact verification against the exact Core 0.99.13 PyPI
  wheel while keeping multi-platform supply-chain evidence explicitly owned by
  the separate supply-chain release gate.

### Compatibility and durability fixes

- Load TOML through the standard-library `tomllib` on Python 3.11+ and the
  pinned `tomli` compatibility backend on Python 3.10. Real cross-version tests
  exercise the packaged compatibility loader on every supported interpreter.

- Hold one owner-validated state root through checkpoint load, peer selection,
  raw-chain/cursor verification, forced sealing, fold persistence, replay-plan
  derivation, and postcondition verification. Whole-root replacement can no
  longer redirect a successful checkpoint transaction into another tree.

- Enumerate journal, cursor, and segment peer identities through bounded held
  directory descriptors beneath one owner-validated state root. Whole-root
  replacement can no longer synthesize a peer set from different state
  generations, and matching non-regular leaves fail closed.

- Keep peer append, cursor replacement, and optional segment sealing beneath
  the same owner-validated state-root descriptor used for preflight. Persistent
  whole-root replacement and ABA restoration can no longer redirect a
  validated write transaction into another ordinary owner directory.

- Bind each complete peer read to descendants of one held owner-validated state
  root. Whole-root replacement, including an ABA restore, can no longer mix a
  manifest from one state generation with active evidence or a cursor from
  another.

- Retain validated journal and cursor parent descriptors through their bounded
  owner-only leaf reads. Same-owner directory replacement can no longer
  crosswire active evidence bytes or the corresponding resume marker.

- Keep each validated metadata parent descriptor through the bounded owner-only
  leaf read. Same-owner directory replacement can no longer crosswire status,
  manifest, checkpoint, or prune-plan snapshots after directory validation.

- Bind shared atomic metadata temporary creation, replacement, cleanup, and
  directory synchronization to one held no-follow owner-directory descriptor.
  Concurrent state-path replacement can no longer redirect status, manifest,
  checkpoint, or prune-plan writes into another owner directory.

- Map claim-forward status-file and held-directory descriptor close failures to
  stable errors. A directory close failure after successful replacement now
  preserves explicit commit ambiguity instead of leaking raw `OSError` and
  encouraging a double-counting retry.

- Bind claim-forward status locking, reads, temporary creation, replacement,
  cleanup, and directory synchronization to one held no-follow owner-directory
  descriptor. A concurrent state-path replacement can no longer redirect the
  status write away from the directory whose lock is held.

- Distinguish pre-replacement claim-status write failures from post-replacement
  directory-durability ambiguity. Library callers receive an explicit
  commit-ambiguous error, while the CLI warns and preserves the claim verdict's
  exit status instead of encouraging a retry that double-counts metrics.

- Stabilize claim-forward status lock acquisition and release failures. A
  refused explicit unlock no longer reports a false write failure when closing
  the descriptor successfully releases the lock; close failure explicitly
  reports that the status may already be committed.

- Bound claim-forward counters to JSON's exact interoperable integer range on
  delta input, cumulative addition, and status read. Differently configured
  Python runtimes can no longer write under-byte-limit counters that peers or
  default interpreters cannot decode exactly.

- Enforce the claim-forward status reader's 65,536-byte bound on both incoming
  counter deltas and exact cumulative writer output. JSON integer encoding and
  clock-conversion failures now return a stable status error before state
  construction, and cumulative overflow preserves the prior readable snapshot.

- Cap complete canonical forwarded requests and owner verdicts at the Core
  1 MiB frame bound, including wrapper overhead, and preflight CLI requests
  before credential, trust, transport, forwarder, or status construction.

- Bound forwarded claim and owner-verdict JSON to 64 levels and 4,096 aggregate
  members, reject over-bound claim files before transport/status work, and
  convert decoder recursion into stable invalid-input output.

- Validate claim-forward identifiers, retry settings, and timeout before config
  or licence input, and reject an absent configured peer before licence reads.
  Malformed local commands no longer consume external authority first.

- Reject unsafe, duplicate, or absent explicit journal peer selectors before
  mutable state construction. Verification and repair no longer invent a
  healthy cursor-zero report for a peer without retained evidence.

- Reject duplicate legacy `sync run --peer` ids before warning, licence or
  trust reads, durable-state creation, and transport. Two endpoints can no
  longer reach daemon construction under one journal identity.

- Reject duplicate doctor peer ids before config, journal, or transport work in
  both configured and unconfigured modes. Two endpoints can no longer be
  diagnosed against one durable mirror identity.

- Reject non-finite or negative doctor clock-skew thresholds before journal or
  transport work. NaN and infinity can no longer silently disable skew alerts;
  zero remains a valid strict threshold.

- Require `sync run --credentials-dir` to be paired with `--config`. The
  deprecated legacy path now fails before licence, state, or transport work
  instead of silently ignoring the selected systemd credential authority.

- Require `doctor --credentials-dir` to be paired with `--config`. An
  unconfigured diagnosis now fails before file access or transport instead of
  silently ignoring the selected systemd credential authority.

- Reject configured-readiness-only health options in semantic-only state mode.
  `--credentials-dir` and an explicitly supplied `--max-status-age` now fail
  before retained state is read instead of being silently ignored by a green
  report.

- Make `synapse-fleet doctor` require the trust config and federation store in
  both directions. A store-only invocation now fails before file access or
  transport instead of silently ignoring the operator's federation authority;
  help and NAT/proxy guidance expose the paired contract.

- Preserve Core 0.99.18 content-bound task parents and payload-free board
  conflicts through journal retention. Version-two checkpoints retain the
  latest snapshot per hub/task plus the available causal-parent closure,
  define an explicit causal-history horizon, and refuse oversize output before
  any prune; version-one checkpoints are never promoted as version-two proof.

- Make `synapse-fleet doctor` classify configured peer aliases through their
  validated federation domain ids. Pinned sync and doctor now agree when an
  operator-facing peer id differs from the domain-keyed federation store;
  missing mappings remain `unknown-peer`, and revocation stays fail-closed.

- Normalize source-distribution member order, ownership, modes, and timestamps,
  plus gzip metadata, against the commit `SOURCE_DATE_EPOCH`. Supply-chain CI
  now builds the raw sdist outside the artifact directory and emits a safe,
  byte-reproducible archive without extracting untrusted member paths.
- Keep the packaged Core compatibility inventory exact after trust-input
  hardening by declaring the Core 0.99.13 Windows SID/DACL proof as a
  product-only capability. The Linux diagnostic N−1 gate continues to verify
  Fleet's static Core seams while correctly excluding capabilities released
  after Core 0.99.5; missing product capability symbols still fail closed.
- Require GitHub Actions pins to resolve to commit objects in their official
  repositories, replacing annotated-tag object IDs for CodeQL and typos with
  their peeled commits. Replace the Gitleaks action wrapper with a direct
  complete-history scan whose checksum list and executable archive are both
  locked by SHA-256 before extraction.
- Mixed-version followers no longer freeze when a newer Core adds an event
  kind. Fleet validates peer kinds structurally, stores and forwards unknown
  kinds verbatim, and emits bounded per-peer warnings instead of rejecting the
  batch. Checkpoints retain opaque events until the pinned Core understands
  them, so explicit pruning cannot erase future semantics; checkpointing fails
  closed with an upgrade instruction if the bounded opaque-anchor limit is
  exceeded.

### Health, trust and sync additions

- `synapse-fleet health` projects retained peer journals into a counts-only
  offline fleet health report. It reuses Core's local health fold, adds durable
  partition/heal lifecycle evidence, and emits no hub ids, identities, tasks,
  namespaces, messages, paths, notes, or payloads. Its config-aware mode also
  verifies expected journals, fresh daemon status, caught-up and negotiated
  peers, and offline-readable token/trust/client-identity inputs while keeping
  every result counts-only.

- Per-peer client mTLS identities for pinned SYNAPSE CHANNEL followers. The
  strict Fleet config accepts only paired client-certificate/private-key file
  references, including systemd credentials; live trust snapshots capture
  owner-only, no-follow inputs into the generation digest and rebuild sync,
  claim-forward, and doctor TLS contexts on rotation. The private key stays out
  of representations and status, unsafe or mismatched material fails closed,
  server-certificate pinning and hostname verification remain mandatory, and
  the packaged connector is covered by a real mutual-TLS handshake.
- Responsibility-split release CI for Python 3.10–3.13 quality and coverage,
  exact installed-wheel checks against Core 0.99.5 and diagnostic Core 0.99.4,
  security and secret scanning, REUSE plus proprietary-boundary enforcement,
  least-privilege CodeQL, and private supply-chain evidence. Complete external
  dependency graphs are hash locked and third-party actions are pinned to
  immutable commits. The build artifact contains the wheel, sdist, CycloneDX
  SBOM, SHA-256 digest set, and deterministic unsigned SLSA provenance input;
  the new validators have complete line and branch coverage, and no workflow
  can publish or attest a release.
- A packaged, strict Core compatibility manifest now binds Fleet 0.8.1 to its
  exact product pin, diagnostic window, consumed public symbols, wire/store
  versions, required feature families, and immutable evidence profiles. Its
  pure loader rejects duplicate or non-finite JSON, unknown fields, malformed
  hashes and versions, metadata drift, missing symbols, and wire-version drift
  without performing network or package-manager work.

- Cross-hub federated OpenTelemetry ceremony. One versioned Fleet sync cycle feeds a
  strict complete-journal gate, globally stable `(hub_id, local_seq)` event
  spans, resolvable `federation:<basis>` links, and Core's production OTLP/HTTP
  exporter. New mode-0600 receipts bind per-hub RFC 6962 roots, cursors, clock
  evidence, endpoint, service, counts, projection, and span identities; the
  offline verifier reconstructs the complete Core projection from the
  collector's raw protobuf request, with exact attribute/status/link binding,
  parent/link resolution, and warning-visible clock measurements.
  The bounded structural profile now omits owner, paths, free text, and
  worktree by default at the protobuf boundary; diagnostic opt-in is explicit
  and the selected profile is bound into schema-two receipts while legacy
  schema-one receipts remain verifiable as diagnostic exports.
  Raw secrets, collector headers, and arbitrary collector/capture commands are
  refused. A real two-hub subprocess and loopback receiver replay is covered;
  physical-host and Grafana/Jaeger-view evidence remain explicitly false and
  require a separate captured ceremony.
- Cross-hub fail-closed partition-drill ceremony. Baseline, disconnected peer-release,
  retained-partition, healed convergence, and offline phases compose real Core
  claim/release/watch surfaces with Fleet sync/status/observed state. The strict
  verifier requires an already observed contest, exact partitioned denials,
  cursor and semantic-view freeze during a real fetch failure, one imported
  release after heal, an idempotent second cycle, matching configuration and
  evidence hashes, and warning-free clock measurements. Raw tokens and
  operator-supplied link commands are refused; evidence I/O is bounded,
  final-symlink-safe, and new-only. A real two-hub subprocess replay through a
  stoppable TCP relay is covered; the final separate-host and offline-laptop
  capture remains explicit rather than implied.
- Cross-hub dependency-unblock ceremony. Separate producer, consumer, and
  offline phases compose the pinned Core task, Git-claim, event-query, and
  federated-causality surfaces; the strict verifier accepts only the expected
  producer-release to consumer-claim `federation:dependency` edge, a unique
  completed producer ledger snapshot, and explicit warning-free clock evidence
  for both hubs. Token files stay out of argv, verdicts are bounded owner-only
  JSON published without replacement, and the runbook keeps automatic grant,
  board replication, database custody, and physical-host evidence outside the
  claim. A real two-hub subprocess replay is covered; the final separate-host
  to offline-laptop capture remains explicit rather than implied.
- Cross-hub signed audit-equality operator path. `journal source-merkle` commits a
  source hub database through the pinned Core API (including the optional
  SQLCipher key file); `journal merkle --source-receipt ... --source-key ...`
  authenticates that bounded transfer before committing and signing a complete,
  unpruned peer mirror at the source receipt's sequence boundary; and the
  database-free `journal audit-equality` requires two distinct trusted Ed25519
  keys, two valid Core receipt-signature envelopes, and equal root/size/sequence
  bounds. The three-phase demo script writes owner-only receipts atomically and
  transfers no database, credential, or private key. A real-file CLI replay
  covers append-only growth and tamper refusal; the final separate-host and
  offline-laptop evidence capture remains explicit rather than implied.
- Offline Ed25519 licence admission for configured daemon and claim-forward
  starts. Strict signed documents bind the product, named licensee, team or
  enterprise tier, validity interval, and hub-count limit. A versioned local
  public-key store supports overlap rotation and immediate revocation; unsafe
  file modes, duplicate or unknown JSON fields, untrusted keys, bad signatures,
  clock violations, and undersized hub grants fail before peer credentials or
  network work. `config validate` exercises the same no-phone-home gate used at
  runtime, and the systemd example loads the licence through its protected
  credential directory. Mandatory licence references advance the Fleet runtime
  configuration schema to version 2; version 1 is rejected explicitly instead
  of being silently reinterpreted.
- Bounded journal segments, versioned observed-state checkpoints,
  and explicit checkpoint-proven retention. Per-peer active JSONL files rotate
  at configured byte/event limits into owner-read-only immutable segments with
  content and chain SHA-256 proofs. Restart verifies the checkpoint and segment
  ancestry, seeds Core's fold from minimal order-preserving anchors, and replays
  only the retained suffix. `journal verify` exposes disk, oldest-segment,
  checkpoint, replay, and prunable-prefix telemetry; `journal checkpoint`
  force-seals covered bytes; `journal prune --before-checkpoint` is the sole
  deletion surface. A durable plan plus same-filesystem quarantine rolls back
  before manifest commit or completes cleanup afterward. Real live-hub restart,
  byte-identical observed-view parity, corruption/reordering/refusal cases,
  failure injection, and repeated bounded-state checkpoint/prune cycles cover
  the production paths.
- Per-peer wire compatibility observation. Fleet now carries
  Core's authoritative local, advertised peer, and effective negotiated
  versions plus its bounded warning into daemon status and doctor reports.
  Text surfaces label the observation age; JSON adds optional nested fields.
  Failed transports preserve the last successful observation, while doctor
  reports legacy, older, and newer warnings without misclassifying a reachable
  peer as a transport failure. Deterministic matching/legacy/older/newer
  coverage and a live Core hub poll exercise the production path.
- Lease-correct claim forwarding and operator CLI. Exact canonical
  request bodies now deduplicate only while in flight or inside a verified
  lease/local-TTL bound held by a bounded LRU. Deep owner-result snapshots
  prevent caller mutation; denials and malformed, mismatched, wrong-owner, or
  expired results fail closed and never cache. `synapse-fleet forward claim`
  uses the selected peer's current token and pinned trust generation, while
  `forward status` persists six cumulative counters atomically. A real secured
  owner plus non-owning edge acceptance covers the actual CLI subprocess,
  transport retry, exact retry, competing denial, changed body, early release,
  explicit invalidation, expiry, successful reclaim, and bounded churn.
- Strict version-1 per-peer runtime configuration and
  credential-file transport refresh. `sync run --config` and `config validate`
  reject duplicate IDs/JSON keys, unknown versions/fields, non-finite values,
  inline secret fields, and unsafe token files. Each peer now carries its own
  URI, token source, interval, page limit, and trust references; owner-only
  token files are read before every poll and rebuild only the changed peer's
  fetcher. Reflected credential text is removed before exceptions reach
  status. The systemd unit uses `LoadCredential=` plus a non-secret config path
  and contains no bearer-bearing environment or argv expansion. A real
  two-secured-hub subprocess acceptance proves both distinct credentials work
  while argv, status, config diagnostics, stdout, and stderr contain neither.
- Fair per-peer scheduling and bounded drains. Successful peers
  now schedule their own next due time, failures back off independently, and
  due peers run through a Python-3.10-compatible shared concurrency ceiling
  with per-peer single-flight ordering. Configurable page, new-event, and
  elapsed-time budgets return visible resumable partial successes instead of
  claiming a large backlog is caught up; a full duplicate page with no durable
  or follower progress fails as a protocol error. Status JSON/text adds
  caught-up, exhaustion-reason, page, event, and elapsed fields. Deterministic
  budget/concurrency/cancellation tests and a real two-peer network acceptance
  prove a healthy cursor advances while a second socket peer times out.
- Crash-consistent, single-writer peer journals. The daemon
  holds a kernel-backed state-directory lock for its lifetime, validates a
  complete event batch before I/O, fsyncs each journal append before an
  owner-only unique cursor replacement, and fsyncs both directories. Startup
  strictly rejects malformed fields, empty or non-string event kinds,
  non-finite timestamps, non-monotonic sequences, and cursor/tail mismatches. New
  `journal verify` and narrowly bounded `journal repair-cursor` commands expose
  recovery status without editing retained events; only an ahead cursor can
  move backward to its verified tail. Failure-injection and process-kill tests
  cover every write, fsync, replace, lock-contention, and restart boundary.
- Live trust reload: each peer poll captures a strict,
  versioned operator config, federation policy, accepted signing keys, and
  certificate bytes as one immutable generation. A changed generation
  rebuilds the core authoriser and pinned TLS connector before network I/O;
  an unreadable, malformed, revoked, or disjoint update denies the poll
  without falling back to a cached allow state. A real persistent-daemon
  acceptance test covers CLI revoke/reinstate, add-new-before-retire
  key/certificate rotation across a live TLS proxy, retired-material denial,
  and corrupt/unreadable recovery without daemon restart.
- NAT/proxy deployment validation + runbook: an end-to-end test
  (`tests/test_proxy_deployment.py`) pulls a live hub through a real
  TLS-terminating WebSocket reverse proxy with the fleet's pinned
  transport — the pull drains through the middlebox, the per-peer
  clock-skew record survives proxying, and a mispinned proxy certificate
  fails the pull closed. `docs/nat-proxy-deployment.md` documents the
  deployment shape (loopback hub, Caddy terminating `wss://`, pin = the
  proxy's certificate), the operator pin ceremony, doctor validation, and
  zero-downtime rotation.

### Core pin and compatibility changes

- Raise the pinned Core to `synapse-channel==0.99.2` and the Fleet candidate
  version to `0.8.1`. The pin gives the new soak the released
  `mailbox_watermark` vocabulary that invalidated the 0.8.0 run, while the
  structurally tolerant journal path remains regression-tested with a
  synthetic next-version kind so a future additive event cannot freeze the
  follower again.
- Route the former global sync flags through one deprecation-warning
  compatibility converter. A per-link token now takes precedence over the old
  factory fallback instead of being silently ignored.
- Raise the pinned core to `synapse-channel==0.98.26` (from `0.98.25`):
  Fleet now consumes the released owner-only atomic federation-store writer,
  strict deny-by-default store decoder, and epoch-expiry contract used by live
  trust reload. The release's waiter surfacing and identity-binding repairs are
  outside Fleet's import surface; no Fleet-consumed journal, follower,
  transport, TLS, claim-forwarding, or wire-protocol module changed.
- Replace the unversioned single-value trust fields `signing_key_id` and
  `certfile` with strict version-1 arrays `signing_key_ids` and
  `certfiles`. This permits explicit old/new overlap and rejects unknown
  versions, fields, coerced booleans/numbers, duplicate federation domains,
  non-finite values, and invalid certificate material.
- Raise the pinned core to `synapse-channel==0.98.25` (from `0.98.24`):
  the dashboard handler decomposition (`dashboard_feed_serving`,
  `dashboard_operator_writes`) and the `encrypt-key` CLI domain split —
  behaviour-preserving core refactors; no wire or API change consumed
  by the fleet.

## [0.7.0] - 2026-07-10

### Added

- Clock-skew record: the sync daemon reads the pinned core transport's
  per-connection clock-skew measurement and records it per peer in the
  status snapshot (`clock_skew_seconds`; a failed poll keeps the last
  measured value). `synapse-fleet sync status` renders `skew=+N.Ns`;
  `synapse-fleet doctor` records the probe-connection skew, warns past a
  threshold (`--max-clock-skew`, default 2.0 s), and carries the value in
  its JSON report.

### Changed

- Raise the pinned core to `synapse-channel==0.98.24` (from `0.98.22`):
  the complete pull-side certificate-pin surface (`multihub follow --pin`,
  hub watch pins, observed-peer pins), the released clock-skew fetch seam
  this release builds on, numeric hardening, and the 0.98.23 release-notes
  integrity fix.
- Raise the pinned core to `synapse-channel==0.98.22` (from `0.98.21`):
  SQLCipher live event store (`hub --db-key-file`, analysis/doctor readers,
  rekey/migrate), evidence-gated multi-seat release closeout, Studio
  `observed_fleet`, and A2A independent interop-trace (partial matrix).
- Raise the pinned core to `synapse-channel==0.98.21` (from `0.98.14`):
  includes multi-seat `--team-secure`, ACL `mailbox`/`role-claim` verbs, Studio
  command-centre front door, and prior 0.98.15–0.98.21 core fixes.

### Pinned transport and observed state

- `pinned_transport` — client-side TLS anchored to exactly the pinned peer
  certificate: a verifying `SSLContext` whose sole trust anchor is the pin, a
  transport connector that refuses to carry a pinned peer over plaintext
  (fail-closed), and a doctor TLS prober reading the true expiry through the
  pin. Wired end to end: a trust-config peer's fetcher connects only through
  its pinned connector, and `synapse-fleet doctor --trust-config` probes
  pinned peers through their certificate. When a followed hub switched to
  `wss://` with a pinned self-signed certificate, the default connector
  rejected it during the TLS handshake because it used the system trust store.
- Observed board surfaces lease-claims: the fold now walks the union of
  declared board tasks and observed claims, so a claim without a declared
  task (a worktree/lease claim) renders with its `observed@<hub>` tag instead
  of silently disappearing. This was observed on a peer that exposed a
  worktree claim before declaring the corresponding task.

### Core pins and provider updates

- Raise the pinned core to `synapse-channel==0.98.14` (from `0.98.13`):
  `agent-tmux wait` now strips provider-only `SYN_TMUX_PROVIDER` from its
  one-shot `synapse wait` child. This closes the remaining Grok/Kimi wake-loop
  mechanism where the child took the provider-yield path, exited successfully
  without a real message, and the bridge injected a wake back into the pane.
- CI install now retries the editable install briefly so fresh core releases do
  not fail the FLEET matrix while PyPI edge indexes are still propagating.
- Raise the pinned core to `synapse-channel==0.98.13` (from `0.98.12`):
  provider tmux sessions now seed the pane shell environment with tmux
  `new-session -e` before Fish/Bash startup hooks run. This closes the live
  Grok loop where Fish loaded the Synapse hook before the later `env ... grok`
  command applied `SYNAPSE_AUTO_CONNECT=0`.
- Raise the pinned core to `synapse-channel==0.98.12` (from `0.98.11`):
  provider-backed Grok/Kimi sessions now suppress no-op pane replies and force
  `SYNAPSE_AUTO_CONNECT=0` through shell wrappers, `worker-session`, and the
  concrete tmux launch command. This closes the second wake-loop mechanism
  where an inner Fish/Bash shell auto-armed a passive receiver under a different
  `user/terminal-*` identity.
- Raise the pinned core to `synapse-channel==0.98.11` (from `0.98.10`):
  broad legacy terminal sidecars now refuse project-wide `user` waits, and new
  shell-hook/ergonomic waiters arm to the exact provider identity instead of the
  broad project. This is the hotfix for the live Kimi/Grok wake-loop incident
  observed after 0.98.10.
- Raise the pinned core to `synapse-channel==0.98.10` (from `0.98.8`):
  wake-capability and provider-backed waiter semantics now distinguish passive
  socket delivery from tmux pane wake capability. Fleet boundary checks pass
  against the installed PyPI 0.98.10 package: ruff, format check, strict mypy,
  and focused sync/trust/pinned-transport/claim-forwarding/doctor/CLI tests
  (108 tests).
- Raise the pinned core to `synapse-channel==0.98.8` (from `0.98.7`):
  `syn-wait --mailbox` becomes the waiter default (reconnect-gap recovery),
  board `task_cap` rides in the snapshot, dead-letter mapper. No wire
  change (stays version 2); the federation consumer surface is untouched.
  Seam check (19 consumed primitives) and the full suite (157 tests, 100%
  line+branch) pass against installed PyPI 0.98.8; `pip check` clean.
  Both sides now run the same released core for the soak.
- Raise the pinned core to `synapse-channel==0.98.7` (from `0.98.6`): the
  release — durable per-identity mailbox with reconnect
  auto-replay, wire ACK with `WIRE_PROTOCOL_VERSION` 1→2 (advertise-only),
  and the waiter fix. Zero fleet impact, verified at source before the
  bump: the fleet transport reads no version field, `_await_snapshot`
  skips unknown frame types by construction, and ACK is client→hub only —
  the federation consumer surface imports no messaging types. Seam check
  (19 consumed primitives) and the full suite (157 tests, 100%
  line+branch) pass against installed PyPI 0.98.7; `pip check` clean.
- Raise the pinned core to `synapse-channel==0.98.6` (from `0.98.5`): the
  role-based addressing release (role binding rides in the hello payload — no
  wire-type change, envelope keys unchanged, fleet import surface untouched).
  Seam check (19 consumed primitives) and the full fleet suite (157 tests,
  100% line+branch) pass against the installed PyPI 0.98.6; `pip check` clean.
- Raise the pinned core to `synapse-channel==0.98.5` (from `0.96.0`). Every
  consumed seam was verified present and unchanged: the core consumer-contract
  and wire-surface-freeze tests pass, and the full fleet suite (137 tests)
  passes against the installed PyPI 0.98.5. The 0.96→0.98 core changes that
  touch the fleet import surface (`federation_store`: `FederationRecord`,
  `load_store`, `bundle_from_store`) are additive hardening only — a non-finite
  federation-bundle numeric field now raises a clean `FederationStoreError`
  instead of crashing the import — so no fleet call-site change is required.
  0.98.5 additionally carries the core's untrusted-input robustness fixes,
  including an `inf`-ttl permanent-task-lock denial-of-service on the claim path.

## [0.6.1] - 2026-07-04

### Changed

- Raise the pinned core to `synapse-channel==0.96.0`. Every consumed seam
  (follower, transport, fold, federation authoriser + mTLS, claim
  forward, federation store) verified present and unchanged against
  0.96.0; the full suite passes against it.

## [0.6.0] - 2026-07-04

### Added

- Key/certificate lifecycle for the federation store (`synapse-fleet
  federation`): `list` shows each peering's pins/keys count, expiry days,
  and revocation; `add-pin`/`remove-pin` (by `--certfile` or `--pin`) and
  `add-key`/`remove-key` do zero-downtime add-new-then-revoke-old rotation
  over the pin/key sets; `revoke`/`reinstate` toggle the flag the
  per-poll authoriser re-samples. Removing the last pin or key of an
  active peering is refused (that is an explicit revoke, not a silent
  lockout); provenance is preserved through every edit.

## [0.5.0] - 2026-07-04

### Added

- Resilient forwarded-claim client (`ResilientClaimForwarder`): bounded
  retry with exponential backoff on transport failures only — an
  authoritative denial is returned, never retried — plus an idempotency
  guard keyed `(namespace, task_id, claimant)` so a re-sent request for an
  already-granted claim returns the cached grant without a second
  round-trip, an exhausted forward that fails closed
  (`ClaimForwardExhausted`), and forwarded/granted/denied/failed/retries/
  deduplicated counters for the fleet console.

## [0.4.0] - 2026-07-03

### Added

- Deny-by-default per-poll authoriser wiring for `sync run`: an operator
  trust config (`--trust-config`, with `--federation-store`) builds the
  core `peer_authoriser` for each peer, so every poll re-checks the
  federation bundle + mutual-TLS pin + credential with expiry and
  revocation re-sampled per call. A peer absent from the trust config is
  refused rather than followed openly; a denied poll fails closed (cursor
  unadvanced, backoff). Without the flags the daemon is ungated
  (single-hub / trusted-LAN default), unchanged.
- `federation_trust` module + the optional `[mtls]` extra (`cryptography`)
  it needs.

## [0.3.0] - 2026-07-03

### Added

- `synapse-fleet observed` — the observed fleet view rendered OFFLINE from
  the daemon's mirror: per-peer mirror/sync summary (cursor, events, last
  sync, failure streak) and the observed board with every claim tagged
  `observed@<hub>`. Advisory by contract — the notice is carried in both
  the terminal rendering and the JSON payload; a corrupt mirror fails
  closed instead of rendering half a view.

## [0.2.0] - 2026-07-03

### Added

- `synapse-fleet doctor` — bounded federation health pass: peer
  reachability with round-trip time, cursor lag, local mirror integrity,
  status-snapshot staleness, TLS certificate expiry for `wss://` peers
  (<30 days warned), and per-peering revocation/expiry state when a
  federation store is supplied. Read-only; measures and reports, never
  widens trust. Exit `0` healthy / `1` any warning / `2` bad config.

## [0.1.0] - 2026-07-03

### Added

- Durable hub-to-hub sync daemon over the released open-source core
  (`synapse-channel==0.93.0`): per-peer filesystem mirror with atomic
  cursors, restart replay, bounded batch drains, per-peer exponential
  backoff, and an atomic status snapshot after every cycle.
- `synapse-fleet` operator CLI: `sync run` (durable daemon, `--once` for a
  single cycle) and `sync status [--json]`.
- systemd unit template for headless per-peer deployment, deployment
  runbook, private-index installation notes.
- Tooling: strict mypy, ruff (NumPy docstrings), pytest with 100%
  line+branch coverage against a real `EventStore`, bandit; private CI.
