<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# CI and private supply-chain contract

Fleet separates independent release responsibilities instead of hiding them
inside one privileged workflow. Every third-party action is pinned to a full
commit SHA. CI queries each pin through GitHub's official Git Database commit
endpoint and requires the response to bind the exact requested SHA, so an
annotated-tag object cannot satisfy the gate merely by looking like a 40-hex
revision. Workflow permissions default to none, and each job grants only the
access it needs.

| Workflow | Sole responsibility |
| --- | --- |
| `ci.yml` | Ruff, strict MyPy, workflow-contract validation, the public API break gate, the Semgrep policy, the `docs/llms.txt` freshness check, and the Python 3.11–3.15 package suite with a 95.71% coverage floor; CI tools retain a 100% coverage gate. |
| `compatibility.yml` | Build and install a Fleet wheel beside exact Core 0.99.84 and diagnostic Core 0.99.5. |
| `dependency-compatibility.yml` | Test the installed Fleet wheel at declared dependency floors on push and pull requests. Test the latest compatible releases on the weekly schedule when enabled. A manual dispatch can exercise the next CPython prerelease. |
| `security-audit.yml` | Bandit, a pin-by-pin audit of every hash lock, OSV-Scanner, Gitleaks, Actionlint and Zizmor over the workflows, ShellCheck, and typos; every scanner runs even after another fails, and each result is classified as clean, findings or did-not-run. |
| `licence.yml` | REUSE compliance and the proprietary no-publication boundary. |
| `sbom.yml` | Build, validate and smoke-install the packages, generate the SBOM and provenance input, and check that a separate runner reproduces both package digests. Offline operator signing uses `tools/build_provenance_input.py`. |
| `codeql.yml` | Least-privilege Python CodeQL analysis on a GitHub-hosted runner, uploaded to code scanning. |
| `pre-commit.yml` | The YAML, Markdown, TOML and prose hooks (yamllint, markdownlint, Taplo, Vale) over every tracked file, once. |
| `dependency-review.yml` | Review the dependency changes of every pull request to main; fail should the repository turn private. |
| `docs.yml` | Build the documentation site strictly, audit every page for WCAG 2.2 AA, publish it from `main` to GitHub Pages, and keep the pages of every release on `gh-pages`. |
| `link-check.yml` | Check the links of every tracked Markdown file. |
| `scorecard.yml` | Rate the default branch with OpenSSF Scorecard and publish the signed score. |
| `formal.yml` | Build the Lean proofs of the journal replay and compare their axioms and conformance table. |
| `platforms.yml` | Run the package suite on Linux ARM64 and on free-threaded CPython 3.14t. |
| `clusterfuzzlite.yml` | Fuzz licences and peer journals, guided by coverage. The weekly run also gives the Hypothesis journal target fifty times its examples. |
| `mutation.yml` | Measure the mutation kill rates of the licence gate and the journal codec every week. |
| `commit-trailers.yml` | Hold the message of every pushed commit to the commit message policy. |
| `actions-history-audit.yml` | Require each week that a later run repaired every failed or cancelled run of `main`. |

## Hosted runners only

Every job runs on a GitHub-hosted runner. The repository is public, and a
fork's pull request can rewrite its own workflow file, so
`tools/check_ci_contract.py` refuses a self-hosted runner in every job.

CodeQL leaves out `tests/semgrep` and nothing else. That file holds the
deliberately unsafe cases each Semgrep rule must match, so analysing it would
report findings by design. The workflow contract requires that exclusion as written.

The analysis job reads the repository visibility with `curl` and `jq`. It uploads
its findings to code scanning unless the repository is private; there it counts
them and fails on the first one.

The checks job runs pyright as a second type checker over the package, in
standard mode with the settings in `[tool.pyright]`. pyright comes from npm at
the exact version in `.github/pyright/package-lock.json`: `npm ci` verifies
every integrity hash and runs no install scripts. Dependabot proposes its
updates monthly.

Docstrings are checked twice. Ruff's pydocstyle rules (`D`, numpy convention)
fail any public module, class, function or method without a docstring, so
public docstring coverage is 100 % on every commit. pydoclint 0.13.0, pinned in
the test lock, checks that each docstring agrees with its signature: arguments
and their types, returns, yields, raised exceptions and class attributes.
`tools/check_docstring_budget.py` runs pydoclint's checker in process over
`src` with the options in `[tool.pydoclint]`, counts the findings per rule and
compares each count with its ceiling in `tools/docstring_budget.toml`. A count
above its ceiling fails, and so does one below it, so a fix lowers the ceiling
in the same change; there is no list of excused findings. The checks job runs
it once, on Python 3.15, and the workflow contract requires the command. The
ceilings started at 410 findings in 13 rules on 2026-12-17 and fall to zero.
This check took the place of interrogate, which has had no release since 2024
and depends on the deprecated `py` package.

Tests do not depend on the speed of the host that runs them.
`tools/check_test_time_limits.py` reads every file under `tests/` and fails when
a wait for something that must happen states its own number of seconds, a loop
its own deadline, or a call its own `timeout=`; such a limit takes the guard of
`tests/hang_guard.py`, one to four minutes in proportion to the load of the host.
The checks job runs it once, on Python 3.15, and the workflow contract requires
the command.

`tools/check_number_reads.py` reads one function at a time and lists a call of
`float` or `math.isfinite` whose argument that function only checked to be a
number. Both raise `OverflowError` for an integer that no float can hold, and a
JSON document can carry one. `synapse_fleet.finite_numbers` answers without an
exception. The tool does not see a second name for the value or a check in a
caller. The checks job and a commit hook run it, and one finding fails.

The checks job applies strict MyPy to the package, every CI tool under `tools/`, and
their dedicated tests. Tooling checks use explicit package bases so direct
script entry points and namespace imports resolve to the same module. The
supply-chain jobs create fresh virtual environments from hash-locked inputs
before building. The build uses `--no-isolation` inside each environment to
keep the build backend on the reviewed pins.

The package coverage floor is 95.71% in both `pyproject.toml` and the hosted
package job. In [CI run 48949772277](https://github.com/anulum/synapse-channel-fleet/actions/runs/48949772277),
Python 3.14 and 3.15 had the lowest combined statement and branch coverage
at 95.710282% before truncation to two decimal places. The target remains
100%. The separate CI-tool gate still
requires 100% coverage.

Code that runs only on Windows can never be covered by the Linux profiles, so
the per-interpreter floor understates the package. The `timing-history` job
therefore also certifies the union of all five Linux ledgers with the native
Windows ledger of the same commit: `tools/ci_coverage_ledger.py combine`
requires one Linux ledger per interpreter and one native Windows ledger, all
naming the workflow's own commit. It binds each ledger to the checked-out
source, a Linux ledger by each file's SHA-256 and the Windows ledger by the
SHA-256 of the same file or of its CRLF checkout form. A line or branch counts as
covered when any of them executed it. The union is held to **100%**: run
49707134579 measured 18,563 of 18,563 statements and branches. A Linux ledger
may leave only the listed Windows-only gaps open, and the union must close
them. The combined ledger is retained for 14 days as
`fleet-combined-coverage-…`.

After a push to `main`, the `coverage-report` job hands the same ledger to
[Codecov](https://codecov.io/gh/anulum/synapse-channel-fleet), whose badge stands
in the README. `tools/ci_coverage_ledger.py codecov` refuses a ledger of another
commit. The upload uses the job's own OIDC token, so the repository holds no
upload token. Codecov decides nothing: the floors above do, and an outage of
Codecov does not fail the workflow.

## Complete package shards

The planner, package workers, checks, quality and Windows custody jobs
install Fleet through `tools/install_ci_wheel.sh`. Each job first installs
the build tools from its hash-locked dependencies. The script then builds
one wheel from the checkout with `--no-isolation` and the package index
disabled. It checks the wheel name and passes the wheel's SHA-256 digest
to pip. This binds installation to the local build output. The separate
supply chain workflow checks reproducibility.

The `timings` job collects the installed package suite under Python 3.11
through 3.15 before the test jobs start. It publishes one immutable
whole-module plan per interpreter and generates the worker indices from the
same count. The default is two package workers per interpreter, with at most
eight running at once. Growth can be accommodated by changing
`PACKAGE_SHARDS` in that job.

The planner restores JUnit timing history from the main-only Actions cache
prefix. On a cache miss, it loads the committed Linux package baseline for
Python 3.11, 3.12 and 3.13. This baseline contains the validated per-module
seconds from the successful main run at `fab17f1`.
[Fleet timing run](https://github.com/anulum/synapse-channel-fleet/actions/runs/47400906298)

The planner validates the selected snapshot before testing and places the
longest modules first. It estimates the cost of new modules with the median of
current matching observations and ignores retired modules. An interpreter
without matching observations uses the deterministic round-robin assignment.
A projection above the 15-minute advisory target reports the longest modules
and a shard count that would meet the target when a whole-module assignment
can do so. The native Windows lane receives its own observed profile from the
main timing cache when available.

Each package worker validates the exact run, configuration, planned count and
complete pytest collection before applying its assigned selection. Successful
receipts bind the selected test IDs and actual setup, call and teardown outcomes
to the shared plan's digest. Workers seal the JUnit report and branch data with
separate digests and record the SHA-256 of every measured source file.
The aggregate verifies the identity and bytes of measured sources before
mapping installed paths across interpreter patch releases.

Linux package workers run in a seeded order using the hash-locked
`pytest-randomly` plugin. The install step logs `GITHUB_RUN_NUMBER`, which
supplies the same seed to every shard and retry of that run. The seed
changes execution order within the existing selection. The planner assigns
the same test IDs regardless of seed, and fixtures retain control of their
random state. To reproduce an order locally, install the test lock followed
by `requirements-random-order.txt` and pass
`--randomly-seed=<logged-seed> --randomly-dont-reset-seed` to pytest with
the failing worker's test selection.

The Python 3.15 Linux package workers sync an isolated environment from
`pylock.toml` before installing Fleet and the ordering plugin. Every test in
those shards runs with Typeguard's import hook for `synapse_fleet` and checks
every item in annotated collections. Instrumentation warnings fail the
shard. Tests that deliberately pass a wrong-typed argument check Fleet's
production error for that call with instrumentation temporarily disabled.
The required Typeguard pass runs without coverage. Its rewritten functions
change the branch observations produced by coverage.py. A separate pass
measures the original package with the same selection and seed, and the
existing quality gate certifies those measurements.

The existing `quality (3.xx)` checks always report and first require every
package and tooling job to succeed. Each verifies the planned selection of
every worker, exactly-once ownership of the current inventory and agreement
with the JUnit report. It combines package data, including subprocess and
genuine container measurements, and applies the 95.71% floor to the complete
union. Qualification compares the exact ratio of covered statements and
branch exits to all statements and branch exits against the decimal floor.
Rounding affects display only. A report with no measurable statements or
branches cannot qualify. Workers use a zero floor while recording coverage.
The tooling coverage gate remains 100%.

Each successful Linux profile retains `coverage-ledger.json` for 14 days.
The artifact name starts with `fleet-coverage-` and includes the commit,
run ID, attempt and Python version. The ledger records the package totals,
source hashes, counts and excluded lines. Each file lists the line numbers
in `executed_lines` and `missing_lines`. The `executed_branches` and
`missing_branches` arrays hold pairs of source and destination line numbers
from coverage.py. A negative destination marks an exit from a code block.
Compare entries by package path and source hash. Older ledgers without
the execution arrays provide no direct evidence of individual hits.

The verifier compares the installed Python files with the checkout, including
modules the tests did not import. Every module outside the existing debt list
in `tools/ci_coverage_ledger.py` must cover every statement and branch.
New files cannot use exclusions. The verifier rejects manual line and branch
pragmas in every installed module, including modules on the debt list.
A branch pragma can hide a missing exit without adding an excluded line to
the report. Only the existing per-file allowances for automatic exclusions
remain. They cover type-only imports, protocol declarations, adjacent blank
lines and a traceback example in a docstring.

Remove a path from the list when its last
gap closes. Review the tests for evidence that they exercise real behaviour.

When raising the package floor, use one successful run and attempt for all
five Python versions. Divide covered statements and branch exits by their
combined total for each version. Round the lowest percentage down to two
decimal places. Keep any stronger floor. A displayed 100% requires checking
that both missing counts are zero.

The `native-windows-custody` check downloads a plan of the original groups
and planned test functions. The native tool writes one argument file per group.
The workflow runs a separate pytest process for each file in planner order.
After every group passes, the native tool checks the execution receipts and
bounded JUnit reports against the plan. Every collected native parameter
variant contributes to the Windows timing profile. The JUnit parser refuses
document types and external references.

Each group records branch coverage under its plan digest. The verifier
includes measurements from Python child processes. It requires every group
that runs Fleet to contribute its own context. The isolated console helper
group runs no Fleet code and still needs a passing receipt and JUnit report.
An executed line outside the expected contexts or an unreadable measurement
stops publication. Processes in the same group share a digest. The report
cannot detect a missing child file if other processes in its group still
contribute measurements.

The Windows job retains `native-coverage-ledger.json` for 14 days in the
`fleet-coverage-` artifact ending in `-windows-3.15`. It records the run,
source hashes and executed line counts per group. Each file lists the same
executed and missing lines and branches as the Linux ledger. These entries
cover the selected custody tests across all groups. Use the `native-custody`
scope to track Windows behaviour separately.
The five complete Linux profiles determine the per-interpreter package floor;
together with this ledger they determine the combined floor.

The history job requires all package quality checks and native custody to
succeed before merging their six timing profiles. A successful push to main
saves that history under a key containing the run ID and attempt. Pull requests
restore history and produce ordinary run artifacts. The Actions timing cache is
written only by main. Hosted elapsed-time comparisons are needed to quantify a
speedup against the previous workflow.

Shard plans, shard artifacts and coverage certification belong to one run
attempt. The plan's identity records the attempt, artifact names carry it,
and both `tools/ci_shard_native.py` and `tools/ci_shard_artifacts.py verify`
refuse evidence from another attempt. Re-running only the failed jobs cannot
pass: the timing job does not run again, so the new attempt has no plan and
fails with `Artifact not found for name: fleet-shard-plan-<sha>-<attempt>`.
A certified union would also mix attempts. Re-run all jobs instead.

The package suite treats resource leaks and unraisable exceptions as failures.
A Python 3.13 SQLite warning may surface during a later test when garbage is
collected; allocation provenance determines the owning fixture. Proxy fixtures
create only the hub they actually serve, so its shutdown closes its checkpoint.
The foreign-owner container test closes its temporary in-memory coverage database
in `finally` after transferring the real measured arcs to the active collector.
Package coverage includes that genuine container measurement.
Killed-writer tests also drain and close their parent-owned process pipes.
Pinned WebSocket sessions explicitly close their owned TLS transport after the
WebSocket closes, including peer EOF, body failure and cancellation. This also
handles transport finalizers that can otherwise report a resource
warning after peer shutdown. Real TLS tests exercise both file and snapshot
connectors. Strict MyPy covers the proxy, journal durability, forward backlog
and pinned transport lifecycle acceptance files.

The CLI regression contract also checks complete test docstrings and strict types
for real process workflows. Native Windows runs the same offline advisory,
configuration-binding and doctor refusal cases as the package suite. Doctor
cases use an exclusively reserved, nonlistening loopback endpoint and real
owned files; they cover unavailable peers, TLS and backlog failures, and
corrupt mirrors without starting another hub.

Receipt custody tests exercise both the public preflight and the native
exclusive creator against an occupied Windows target, preserving its original
bytes. The permanent storage-pressure case uses an isolated 64 MiB NTFS VHD
on Windows and a disposable child with a file-size limit on Linux. Both must
observe the actual kernel refusal, remove unpublished evidence and complete a
new receipt round trip on the same path. The Windows case requires an
administrator account and native Storage cmdlets; its exact image must map to
a new non-system disk before formatting and be detached after the test. The
original disk inventory must match afterward. This case is included in strict
types, full test docstrings and native Windows execution, and the workflow
contract rejects removal of its command. Flush-failure qualification remains
distinct from a failed write.

The native partition/format provisioning command has a separate 60-second
deadline; its actual elapsed time and budget are retained with the owned child
result. Other fixture commands keep their ten-second deadline. A timeout still
fails the test and runs the detach and original-disk-inventory checks.

The parent-reader custody case holds a real Windows directory handle with
read sharing only and observes native sharing violation 32 through the public
receipt writer. It preserves existing evidence, verifies handle release and
retries publication. Its Linux counterpart verifies that an actual shared
advisory directory lock permits publication. Both platform behaviors and the
fixture helper are covered by strict types, complete docstrings and the
existing native receipt test command.

Writer lifecycle tests exercise public shutdown while a directory descriptor
is borrowed. They verify contention and new-work refusal during draining,
actual invalid-descriptor cleanup, lease release and journal recovery.
Diagnostic lock admission also refuses directory, hard-link and symbolic-link
leaves while preserving existing events and independent target bytes. The
same permanent suite runs on Linux and native Windows; the workflow contract
requires the Windows command and its helper's strict typing and docstrings.

Source distributions include `SECURITY.md`, `REUSE.toml`, `NOTICE.md`, the
public regression tests under `tests/`, the public tools directly under
`tools/`, and the ten maintained workflow files so the workflow-contract and
regression tests can run from an unpacked source archive. `MANIFEST.in` prunes
`docs/internal` and excludes Python bytecode and local environment files, and
`tools/repack_sdist.py` fails closed if any forbidden internal, build-output,
cache, runtime, or secret path (`docs/internal/`, `.git/`, `.venv/`,
`.coordination/`, `agentic_project_memory/`, `.synapse/`, `build/`, `dist/`,
`__pycache__/`, `.env*`, `.coverage`, `*.pid`, `*.key`, `*.pem`, `*.db`,
`*.sqlite*`, `*.pyc`, `*.pyo`) appears after the top-level archive prefix.
`tools/check_licence_boundary.py` requires non-empty, non-symlink root
`SECURITY.md` and `REUSE.toml` (`version = 1`, `precedence = "closest"`,
`LicenseRef-SYNAPSE-Enterprise` only; `precedence = "override"` is refused).

## Hash-locked environments

The `test` and `assurance` dependency groups in `pyproject.toml` declare
development tools and their direct pins. The `assurance` group includes
the test environment. Other human-edited inputs live in
`.github/requirements/*.in`. The resolved `.txt` and PEP 751 locks pin the
transitive graphs and accepted distribution hashes. CI installs external
Python dependencies with `--require-hashes` and Fleet with `--no-deps`.

- `requirements-test.txt` binds the exact Core 0.99.84 product environment.
- `requirements-runtime.txt` holds only what the installed package needs at
  run time, at the test lock's versions; a test holds the two together. The
  release workflow installs the wheel against it, and the SBOM describes it.
- `pylock.toml` exports the same test resolutions as a PEP 751 lock. The
  Python 3.15 package workers sync it, and OSV checks the full export.
- `requirements-core-nminus1.txt` binds the diagnostic Core 0.99.5
  environment. Fleet's wheel metadata remains pinned to 0.99.84; the diagnostic
  validator is the only accepted check in this intentionally inconsistent
  environment.
- `requirements-tools.txt` extends the current product environment with the
  SBOM, audit, and REUSE tools.
- `requirements-config-lint.txt` pins yamllint and the pre-commit runner for
  local and CI format checks. Its header records the regeneration command.
  Markdownlint uses `.github/markdownlint/package-lock.json`; Taplo's
  release archive is checked against a pinned SHA-256 before it runs.
  `pre-commit.yml` runs the format hooks across tracked files once, on
  Python 3.15. OSV-Scanner reads both dependency locks, and pip-audit checks
  the Python lock separately.
- `requirements-semgrep.txt` holds Semgrep 1.190.0 alone, in its own
  environment for `tools/run_semgrep.sh`. Its header names the one requirement
  and the Python 3.15 command that regenerates it; `semgrep-overrides.in` names
  two packages the lock raises past what Semgrep's metadata allows.
- `requirements-dependency-compatibility.txt` pins the resolver, wheel
  builder and test runner independently of the runtime versions under test.
  The test environment includes Typeguard because the OpenTelemetry tests
  import its assertion helpers. Fleet does not require Typeguard at runtime.
- `requirements-release-validation.txt` pins the common build backend and
  the distribution validators. `requirements-diffoscope.txt` pins the package
  comparison diagnostics, which CI installs when the digests differ.

Regenerate the package test locks from the repository root with uv 0.14.0.
Keep their SPDX headers and apply the repository TOML formatting policy to
the PEP 751 export.

```bash
uv pip compile \
  --python-version 3.11 \
  --universal \
  --generate-hashes \
  --no-header \
  --no-emit-package pip \
  --group test \
  --output-file .github/requirements/requirements-test.txt
uv pip compile --python-version 3.11 --universal --only-binary :all: \
  --no-header --group test --constraint .github/requirements/requirements-test.txt \
  --format pylock.toml --output-file pylock.toml
```

Compile the `assurance` group for Python 3.15 to refresh
`requirements-tools.txt`, keeping its SPDX header; with the lock as the output
file, uv keeps every pin that still satisfies the groups. Its graph includes
`pip`, which `pip-api` needs, and towncrier for the changelog.

```bash
uv pip compile pyproject.toml --python-version 3.15 --universal \
  --generate-hashes --no-header --group assurance \
  --output-file .github/requirements/requirements-tools.txt
```

Compile the runtime lock from the project's own dependencies, once under the
test lock so it takes the same versions, and keep its SPDX header:

```bash
uv pip compile pyproject.toml --python-version 3.11 --universal \
  --generate-hashes --no-header \
  --output-file .github/requirements/requirements-runtime.txt
```
 Compile the diagnostic lock from
`requirements-core-nminus1.in`. Review the full diff and run the lock
audits before proposing an update.

To run Fleet with runtime type checking, sync a fresh Python 3.15
environment from the export and install the source from the checkout.

```bash
python3.15 -m venv .venv
uv pip sync --python .venv/bin/python --require-hashes --only-binary :all: pylock.toml
uv pip install --python .venv/bin/python --no-deps --no-build-isolation .
.venv/bin/python -m pytest --typeguard-packages=synapse_fleet \
  --typeguard-collection-check-strategy=ALL_ITEMS \
  --no-cov -W error::typeguard.InstrumentationWarning
```

The instrumented run resolves the fields of Core’s `StoredEvent` in the
module that defines it. This lets Typeguard check payload keys even when
the calling Fleet module does not import `Any`. The codec tests exercise
a malformed second event and a non-string key after a valid key. The
ordinary run checks the journal’s own rejection of the same inputs.

Python lock installation has up to three bounded attempts.
Tests, scans, builds, validators, and publication-boundary checks run once.

`pre-commit.yml` also checks tracked Markdown prose with the `vale` hook
and the house rules in `.vale/styles/House/`. It verifies the SHA-256 of
the Vale 3.33.2 release archive before extracting the executable.

The Python 3.15 leg of `checks` checks the Python import graph and dependency declarations using
`requirements-import-linter.txt` and `requirements-deptry.txt`. The import
contracts keep runtime services below the CLI, configuration below live
transport, and journal formats below storage and recovery. The dependency
check scans `src` and treats `dev` as a development extra. The security
workflow audits both tool locks through pip-audit and OSV-Scanner.

The complexity gate checks Ruff C901 on the working tree at commit time
and on each pushed first-parent revision in CI. The comparison uses the
source blobs and ledger of the revision under test and the previous
ceiling from its parent. The Python 3.15 checks leg also uploads the Vulture
report. Findings go to manual review and scanner failures fail the job.
pip-audit and OSV-Scanner cover the Vulture lock.

### Versions kept behind the newest release

Before every push the whole tool chain is compared with its sources: Python and npm
locks, actions, hooks, container images, interpreters, Lean and the tools the workflows
download. Every version moves to the newest compatible release, in every place that
names it. A version may stay behind only with a reason in this list:

- **`synapse-channel` 0.99.5** in `requirements-core-nminus1.txt`. It is the earlier
  release whose compatibility that lane tests.
- **The pins that follow from Semgrep** in `requirements-semgrep.txt`. Semgrep's own
  metadata limits them; mcp and wcmatch are replaced by repaired versions.
- **`rpds-py` 2026.9.1** for Python 3.11 alone. 2026.12.2 needs 3.12, and later versions
  of Python get it from the same lock.
- **`wheel-filename` 1.4.2.** check-wheel-contents 0.6.3 asks for release line 1.

## Release package validation and reproducibility

The supply-chain workflow builds the wheel and source archive for the same
Git revision in two separate checkouts. The primary runner uses Python 3.15
and the rebuild uses Python 3.13. Both use the same locked build backend,
archive a fresh source tree from Git and derive `SOURCE_DATE_EPOCH` from the
commit timestamp. The shared recipe is `tools/build_release_packages.sh`.

The primary job validates `pyproject.toml` and runs `twine check --strict` on
both packages. It verifies the wheel's `RECORD` hashes as it unpacks the
wheel and checks its contents before uploading it. It also smoke-installs
the wheel alongside the admitted Core release.
Offline signing can use `tools/build_provenance_input.py --signing-key FILE
--dsse-output FILE` and verify the envelope with `--verify-dsse FILE
--verification-key KEY.pub`.

The comparison job requires exactly one wheel and one source archive from
each runner. It compares their SHA-256 digests and keeps the digests, source
revision and comparison output for 30 days. A mismatch fails CI, and
`diffoscope` adds a report to help identify the changed archive entries.

## Minimum supported dependencies

Fleet reviews support floors using the windows in Scientific Python
[SPEC 0](https://scientific-python.org/specs/spec-0000/). Review a Python
minor three years after its initial release, and a directly required
dependency release two years after its initial release. At each Fleet
release, verify the age of the declared floors, upstream security support,
available distributions and the needs of existing deployments.
A floor change updates the package metadata, lock files, compatibility
matrix and changelog together, after the new floor passes the installed
wheel checks.

Fleet currently keeps CPython 3.11 and 3.12 and WebSockets 13.0 for existing
deployments beyond those review windows. Each remains covered by the
stable or lowest-dependency lanes. Revisit these exceptions at the next
release review and name any retirement in the release notes. The exact
Core release follows the separate [Core admission contract](core-compatibility.md).

## Runtime dependency compatibility

`dependency-compatibility.yml` builds the Fleet wheel with the locked
toolchain and tests it in fresh environments on Python 3.11 through 3.15.
It exercises the base installation and the `otel` extra separately. The
`lowest-direct` lane runs on pull requests and pushes to main. It constrains
each declared direct lower bound, including the OpenTelemetry protobuf
package, which could otherwise move higher with Core's transitive exporter.

The latest-dependency canary resolves the highest compatible stable versions
each Monday at 04:37 UTC. It runs on GitHub-hosted runners when the repository
Actions variable `FLEET_SCHEDULED_DEPENDENCY_CANARY` is `true`. Enable the
variable once private hosted runner minutes are available. A default manual
dispatch runs both resolutions and also requires available hosted minutes. Both lanes
honor Fleet's published Core pin and install external dependencies as wheels
from the freshly generated hash lock. They retain the resolution, installed
versions and JUnit results for seven days. The tests cover the admitted Core
contract, a live pinned TLS session, a live pool exchange, and an
OpenTelemetry export to a local collector.

To preview CPython 3.16, select `preview_next_python` in a manual dispatch.
The preview uses the newest 3.16 prerelease available to the setup action
and the same installed-wheel tests at the highest compatible dependency
versions. It retains the resolution log even if a required wheel is
unavailable. For example, the December 2026 check on 3.16.0a2 could not
resolve the required `cffi` wheel. Treat a resolver failure as a failed
preview and repeat the probe when upstream packages add support.

## Content-addressed security scanner

The Gitleaks action wrapper is not used. That wrapper downloads a separate
release asset at runtime, while its action commit does not content-address the
executed scanner. Fleet instead downloads the upstream Gitleaks 8.30.1 Linux
x64 archive and the release checksum list over HTTPS. The workflow pins and
checks the SHA-256 of both files, requires the archive digest to be the exact
entry in the pinned checksum list, and verifies the archive again before
extraction. A changed or replaced mutable release asset therefore fails before
any downloaded executable runs. The direct `gitleaks git` invocation scans the
complete checked-out history without a licence key, pull-request comments, or
write-capable token. Its configuration extends the upstream defaults and
allows only two exact `Ed25519PrivateKey` type-annotation shapes in one named
test-support path; the rule requires both the line and path to match, so it
does not exempt the file or generic Python assignments.

## Lock-file vulnerability scan

The `security` job also scans every committed `.github/requirements/*.txt`
lock with OSV-Scanner 2.8.1, beside `pip-audit`, except Semgrep's own lock (see
[Semgrep policy](#semgrep-policy)). `tools/install_osv_scanner.py`
downloads the release's checksum document and Linux x86-64 binary only from
GitHub's release hosts. It checks every redirect hop before following it and
bounds each download. Both files must match their SHA-256 pins, and the
document must name the binary exactly once with the same digest. The binary is
written to a new owner-only file under the runner's temporary directory,
synced, and moved into place; a failed install leaves nothing behind.
`tools/run_osv_scanner.sh` passes each lock to the scanner as a
`requirements.txt` lock file, together with any scan options it is given; the
security job asks for a JSON report and keeps the scanner's log, which names
every lock it read and how many packages it found there. The scanner runs only
in CI. The tests use stand-in payloads whose
digests replace the pins, and a stub scanner that records its arguments. The
workflow contract requires both commands.

## Scan results: clean, findings or did-not-run

Every scanner step of the `security` job runs even after an earlier one has
failed, so one finding never hides the next. The workflow contract requires
`if: ${{ !cancelled() }}` on each of them and `if: ${{ always() }}` on the last
two steps, which classify the results and keep the evidence.
`tools/record_scan.sh NAME COMMAND...` runs one scanner and writes its exit
status to `scan-evidence/NAME.exit`, beside the scanner's own JSON report.

`tools/check_scan_evidence.py` reads each status together with its report. A
scan is **clean** when the scanner exited 0 with a complete report and no
finding, and **findings** when it exited with its finding status (1, or 11–14
for Zizmor) and the report holds at least one. Anything else is
**did-not-run**: a missing or malformed report, a status the report contradicts,
an error the scanner recorded, Bandit metrics that name no scanned file, or a
lock that was not covered. The job passes only when every scan is clean. The
states go to the log and to `scan-evidence/scan-states.json`, and the whole
directory is kept as the run's `fleet-scan-evidence` artifact for 14 days.

Coverage of the locks is checked, not assumed:

- **pip-audit, pin by pin.** Each committed lock under `.github/requirements`
  is audited by pip-audit with `--disable-pip --no-deps`, so every pin is
  submitted as written and none is dropped by a resolver. Its report must name
  exactly the lock's pins whose environment markers hold on the runner, by
  normalised name and version. A lock without its own audit report is
  incomplete, so a new lock cannot pass unaudited.
- **OSV-Scanner, every pin.** Pins for other platforms, such as Windows-only
  `colorama`, are covered by OSV-Scanner, which reads every pin regardless of
  markers. Its log must show each lock it scans read with all of that lock's
  pins.

## Workflow scanners

The `security` job lints every workflow with Actionlint 1.7.12, which also
runs ShellCheck over each `run:` script, and audits them with Zizmor 1.34.0
under its pedantic persona with the online audits enabled.
The same job lints every tracked Dockerfile and Containerfile with Hadolint
2.20.0 at its strictest threshold, `style`, through `tools/run_hadolint.sh`,
and keeps Hadolint's JSON report as scan evidence.
`tools/install_workflow_scanners.sh` downloads each Linux x86-64 release
file over HTTPS and checks it against the SHA-256 pinned in the script
before anything is extracted or made executable, so a replaced download stops
the job before a downloaded binary runs. Any finding fails the job; no audit
is switched off and no finding is ignored.

The workflows meet those audits as follows:

- **Checkouts drop the job token.** Every `actions/checkout` step sets
  `persist-credentials: false`, so no token stays in `.git/config` for a later
  artifact of the workspace to carry. No Fleet job pushes. The workflow
  contract refuses a checkout without a boolean `false`, so the pre-commit
  hook catches it before CI does.
- **Matrix values reach a script only through the environment.** The package
  shard and seal steps bind `SHARD_INDEX` and `PYTHON_PROFILE`, and the
  compatibility install binds `LOCK`. `tools/ci_shard_workflow.py` pins the
  exact bindings of each shard step, so neither a fixed value nor an extra
  binding passes.
- **Every job has a name.** Each name equals the job's id, so no check-run name
  changes and the required `ci` check is unaffected.
- **Write permissions carry their reasons.** Each one has an inline comment.

A second ShellCheck step covers the scripts under `tools`, beside the one for
`demos`.

## Artifact evidence

The supply-chain job uploads one private CI artifact containing:

- the Fleet wheel and source distribution;
- a CycloneDX JSON SBOM of the release environment: the wheel and its runtime
  lock, installed without pip. `cyclonedx-py environment` reads that
  environment with Fleet as the root component, and
  `tools/finish_release_sbom.py` names the root
  `pkg:github/anulum/synapse-channel-fleet@v<version>`, the GitHub release that
  ships it, with the repository as its VCS reference, after refusing an SBOM
  whose root is not the project at its version or any component without its
  own `pkg:pypi` package URL, and gives the SBOM a serial number derived from
  the release;
- `cle.json`, the release's lifecycle document in the Common Lifecycle
  Enumeration 1.0.0 (ECMA-428). `tools/build_release_cle.py` writes the
  `released` event for the version and, when an earlier `vX.Y.Z` tag is
  reachable, `endOfSupport` for every version below it, as `SECURITY.md`'s
  support policy states; the job checks it against the CLE 1.0.0 schema,
  downloaded and checked against its pinned SHA-256;
- `synapse-fleet-ghsa-xxxx-xxxx-xxxx.json`, a CSAF 2.0 security advisory for
  each vulnerability in Fleet itself that the version fixes; most releases have
  none. `tools/build_release_csaf.py` writes it from the reviewed register
  `security/advisories.json`: it calculates the CVSS v3.1 score and the SSVC
  decision, and it refuses an entry or a document that the published schemas do
  not accept. OASIS and FIRST own those schemas and this repository holds only
  its own work, so `tools/fetch_csaf_schemas.sh` downloads them and checks each
  against its pinned SHA-256;
- `vex.cdx.json`, the release's CycloneDX VEX document.
  `tools/build_release_vex.py` builds it from that SBOM, a pip-audit report of
  the runtime lock taken in the same job, and the reviewed analyses in
  `security/vex-analyses.json`: a reported vulnerability of a shipped component
  needs exactly one analysis in a state a release may ship with, an analysis no
  report matches is refused as stale, and a report that does not cover exactly
  the SBOM's components is refused. Both documents are validated against the
  CycloneDX 1.6 schema before they are hashed;
- `SHA256SUMS` for every uploaded evidence file; and
- `provenance-input.json`, a deterministic in-toto Statement v1 carrying a
  SLSA provenance v1 predicate.

The provenance input binds the source repository, ref, commit, workflow, runner
and Python version, every built subject digest, and the exact released Core
0.99.84 wheel digest verified at PyPI
(<https://pypi.org/pypi/synapse-channel/0.99.84/json>). The builder creates the file
owner-only and refuses symlinks, duplicate artifact names, oversized files,
malformed hashes, and replacement of an existing output.

`provenance-input.json` is deliberately **unsigned input**, not an attestation
and not release provenance. Release provenance is signed only for a version tag,
as [GitHub release](#github-release) describes. No workflow has package-write,
Twine, or PyPI publication permission.

For an additional offline signature of a delivery, `tools/build_provenance_input.py`
accepts paired `--signing-key FILE` (owner-only PKCS#8 Ed25519 PEM, mode
`0600`) and `--dsse-output FILE` flags to emit an owner-only DSSE v1
(`application/vnd.in-toto+json`) Ed25519 envelope alongside the statement
without enabling hosted OIDC or public transparency log uploads. Recipients
verify the envelope offline with `--verify-dsse FILE --verification-key
KEY.pub`; verification fails closed on symlinked or oversized files, duplicate
JSON keys, non-finite JSON constants, algorithm or `key_id` mismatches,
duplicate signature `keyid` entries, invalid Ed25519 signatures, and non-SLSA
v1 payloads.

## Egress audit

Every job that reaches the network starts under Harden-Runner in egress audit
mode, pinned to the same commit as in SYNAPSE CHANNEL, so each run records
the hosts it contacted. Two jobs differ by name, and
`tests/test_workflow_runner_hardening.py` holds both differences to their
reasons. The `quality` aggregate first requires every mandatory result, an
environment-only step, and runs the monitor right after it, before the
checkout. `ci-gate` has no permissions and one environment-only step, so it
carries no monitor. The native Windows job runs the step only on Linux.

## Documentation link check

`link-check.yml` checks the links of every tracked Markdown file with lychee on
pushes and pull requests that touch Markdown or `docs/`, weekly, and on manual
dispatch. One pass runs, lychee retries a failing link five times, and a link
that still fails fails the job; server errors are never accepted. Fleet's own
`blob/main` links are read from the checkout. Other repositories' `blob` links
are read from `raw.githubusercontent.com`, which answers 404 for a missing file.
Links to Fleet's own workflow runs are excluded, because they expire with the
run's retention; no other link is excluded. The
workflow contract holds its pins, permissions and fail settings like the other
workflows, and the report is kept as an artifact for 30 days.

## Documentation site

`mkdocs.yml` builds the pages under `docs/` into a site with the Material
theme. `docs.yml` builds it with `mkdocs build --strict` on pushes and pull
requests that change a page, the configuration, the workflow or the
documentation lock, and on manual dispatch. It installs only
`requirements-docs.txt`, hash locked with the same MkDocs and Material pins as
SYNAPSE CHANNEL, and writes the site to the runner's temporary directory.
Only main publishes it: after the accessibility audit below has
passed, the job keeps the site as a GitHub Pages artifact, and a separate
`deploy` job, which needs it, publishes it with `actions/deploy-pages` to the
`github-pages` environment. That job holds only `pages: write` and
`id-token: write`; a pull request builds and audits the site and publishes
nothing. The configuration names the
site's own address and no `repo_url`, `repo_name` or `edit_uri`, and it loads no
web fonts, so the pages make no request to a third party. GitHub Pages serves the
site under `/synapse-channel-fleet/`; the build and the audit use the same path,
so a link or a stylesheet that is right only at the root of a server fails the
audit. A strict build fails on a page
left out of the navigation, a broken link or a link that leaves `docs/`;
`tests/test_docs_site.py` holds the navigation, those settings and the
workflow's inputs.

`docs/llms.txt` is an llmstxt.org index of the site, generated by
`tools/generate_llms_txt.py` from `mkdocs.yml` and the pages. MkDocs serves it at
the site root, and its links start with the site's address. A pre-commit hook and the `checks` job run
`python tools/generate_llms_txt.py --check`, and the workflow contract requires
that command.

`security-audit.yml` audits `requirements-docs.txt` with
`pip-audit` beside the other locks. The workflow contract forbids the
`actions/deploy-pages` and `actions/upload-pages-artifact` actions in every
workflow but `docs.yml`, and there it holds the deploy job to exactly the Pages
permissions, to the audited `site` job and to `main`.

The documentation of every release stays available under `/releases/` of the site,
with a menu to change the version. The branch `gh-pages` holds it, and `docs.yml` adds it when it is
started with a `release_tag`; the last job of a release run does that. Three jobs
share the work, so that the job with write access builds nothing:

| Job | Permission | What it does |
| --- | --- | --- |
| `archive` | `contents: read` | Requires a published release, builds its pages from the tag with [mike](https://github.com/jimporter/mike), audits every page as below, and hands over a git bundle |
| `store` | `contents: write` | Installs nothing. Checks the bundle again and moves `gh-pages` forward by a normal push |
| `site` | `contents: read` | Adds the archived releases to the audited site of `main` before `deploy` publishes it |

`tools/docs_release_archive.py` refuses a bundle that changes or removes a stored
release, changes a file outside `releases/`, holds a symbolic link, or lets `latest`
point to anything but the highest release. A second request for the same release changes
nothing. `tools/docs_archive_theme/` corrects two things in the theme: the version
button's name contains the release that it shows, and a release has a plain page for a
missing address, because the theme's page loads the list of versions from a wrong folder.

After the build, the same job audits every page of the built site for WCAG
2.2 AA. It downloads the axe-core 4.14.1 tarball from the npm registry, checks
its pinned SHA-256 with `sha256sum --check --strict`, and takes out
`package/axe.min.js` alone, which has its own pinned digest. axe-core is not
stored in the repository. `tools/check_docs_accessibility.py` serves the site on
`127.0.0.1` and opens each page in the runner's own Google Chrome through
Playwright; no browser is downloaded, and the contract forbids
`playwright install`. axe-core runs with the `wcag2a`, `wcag2aa`, `wcag21a`,
`wcag21aa` and `wcag22aa` tags and no rule disabled. A page fails on any
violation, a status outside 200–399, an uncaught page error, or a request to
another origin, so the run also proves that the site loads nothing from a
third party. Such a request is aborted in the browser before it is sent.

## OpenSSF Scorecard

`scorecard.yml` runs the OpenSSF Scorecard action on pushes to main, weekly,
on a branch protection change and on manual dispatch, on a GitHub-hosted runner.
The action supports a private repository only with GitHub Advanced Security,
which Fleet does not have, so a first job reads the repository's visibility
from the API and fails, rather than report success without an analysis, should
the repository turn private. The analysis runs in a second job, only after a
public answer: `api.scorecard.dev` accepts a published result only from a job
whose every step uses an approved action, so the visibility check cannot be one
of its steps. That job analyses the default branch with `publish_results: true`
and `fail_on_publish_error: true`: the signed result goes to
`api.scorecard.dev`, which the README badge reads, a refused publication fails
the run, and the SARIF results are kept as an artifact for 30 days and uploaded
to code scanning. The analysis job holds `contents: read`,
`security-events: write` and `id-token: write`; the visibility job holds
`contents: read`. It, the release and the weekly mutation gate are the
workflows without a `pull_request` trigger. The workflow contract allows that
exemption for Scorecard and requires the visibility gate,
`publish_results: true`, `fail_on_publish_error: true` and a scoring job made
of action steps only.

## Continuous fuzzing

`clusterfuzzlite.yml` builds `tools/fuzz_fleet_inputs.py` with ClusterFuzzLite
and Atheris under the address sanitizer. The first input byte picks the target:
a licence file against a fixed trust store, a trust store against a fixed
licence, a JSON object that the harness signs with its fixed key before
verification (so the fuzzer reaches the scope checks behind the signature), or
a peer journal, which must encode again and decode to the same events.
`LicenceError` and `JournalIntegrityError` are the expected rejections; any
other exception, or a journal that changes in the round trip, is a finding. A
pull request fuzzes the code it changes for five minutes, a push to main fuzzes
for five and the weekly run for thirty. The weekly run also runs the Hypothesis
journal fuzz target in `tests/fuzz` with `FLEET_FUZZ_SCALE=50`, fifty times its
usual examples.

The build image in `.clusterfuzzlite/Dockerfile` is the OSS-Fuzz Python
builder named by digest, and `build.sh` installs Fleet's runtime dependencies
from the hash-locked test lock and writes the harness's seeds as the seed
corpus. The workflow contract requires one builder image pinned by digest, no
`RUN` or `ADD` in the image, and `--require-hashes` on every install in
`build.sh`. Hadolint lints the Dockerfile in the security audit, as every
tracked container build recipe. `python tools/fuzz_fleet_inputs.py --smoke`
runs the seeds in the tools coverage gate on every push.

## Commit message audit

The `commit-msg` hook checks each message before Git creates the commit.
`commit-trailers.yml` checks what actually reached the repository, one commit
at a time. Each commit is run against the copy of `tools/check_commit_trailers.py`
in its own tree, never a later one, so a tightened policy never re-judges
published history. A commit older than the gate is skipped. The ranges are:

- **Push to main:** the pushed range. Each push has a concurrency group of its
  own commit, so a later push cannot cancel the audit of an earlier one.
- **Pull request:** the base to head range. A Dependabot pull request is left
  to the push audit of its squash commit.
- **Weekly and dispatched runs:** every commit from the one before the audit
  was introduced up to HEAD.

The audit is forward-only, as the policy is: nothing checks older history
against it.

## Workflow history audit

`actions-history-audit.yml` runs weekly and on dispatch. Its job holds
`actions: read` and `contents: read` only. It lists the latest 500 runs of
main and classifies them with `tools/audit_github_actions_history.py`, which
comes from SYNAPSE CHANNEL and has the same rights holder:

- **Repaired.** A failed or cancelled run counts as repaired only when a later
  run of the same workflow, on the same branch and from the same event,
  succeeded. A manual pass does not repair a scheduled failure.
- **Ambiguous.** A run whose identity is unclear fails the audit.
- **Result.** The audit fails on any unresolved run and keeps the raw list and
  the classification for 30 days. It writes nothing to the repository.

## Platform lanes

`platforms.yml` runs the whole package suite on two lanes:

- Linux on ARM64 (`ubuntu-24.04-arm`, CPython 3.14);
- free-threaded CPython 3.14t on Linux.

Each lane installs from the hash-locked test lock and builds the local Fleet
wheel offline, with its digest computed in Python. The free-threaded lane sets
`PYTHON_GIL=0` and first proves that the GIL stays off once Fleet and its
runtime dependencies (Core, `cryptography`, `websockets`) are imported. Both
lanes run Harden-Runner first, like every other Linux job.

macOS is not a supported platform yet; its support is planned (see
`ROADMAP.md` at the repository root). Its lane was removed after its first runs, whose
failures came from the Linux-only parts listed there.

Both lanes run on every push to main and every pull request, weekly to catch
drift in the runner images, and on manual dispatch.

## Proofs of the journal replay

`formal.yml` builds the Lean package in `formal/lean` on every push to main and
every pull request, and replays its modules through Lean's kernel checker. It
then checks that every claimed theorem rests on Lean's standard axioms only
(`tools/check_lean_axioms.py`), and that the committed conformance table is what
the model computes. [Formal verification](formal-verification.md) says what is
proved and how the model is tied to the Python code.

## Mutation gate

`mutation.yml` runs `tools/mutation_gate.py` weekly and on manual dispatch, on
a GitHub-hosted runner, with `contents: read` only. For each target in
`tools/mutation_targets.toml` (the licence gate and the journal codec) it makes
one mutant per comparison, boolean operator, `not` and boolean constant, writes
it into a disposable copy of `src/`, and runs the target's tests against it in a
fresh interpreter. The tests first run against the unmutated copy; unless they
pass there, no mutant is tried and the target fails. A mutant counts as killed
only when pytest itself reports failing tests: the child adds 64 to pytest's
status, so a child that crashes before pytest runs is invalid, never killed. A
timeout is unknown and counts against the kill rate; an invalid mutant is left
out. Each target must reach its recorded floor (76 of 77 mutants for the
licence gate, 27 of 28 for the journal codec; the two survivors are equivalent
mutants, explained in the targets file), and the JSON reports are kept for 30
days. The workflow contract holds it to a schedule and manual dispatch,
never push or pull request, and refuses any workflow file it does not register.

## GitHub release

A pushed version tag (`v*`) runs `sbom.yml`, which builds, validates and
smoke-installs the packages, generates the SBOM and provenance input, rebuilds
the packages on a second runner and compares the digests, exactly as on every
push. Only for a tag does the `attest` job then check every file of the payload
against its digest and sign SLSA provenance for it with `actions/attest`. That
job alone holds `id-token: write`, `attestations: write` and
`artifact-metadata: write`. The package build restores no pip cache, so a
cache written by another run cannot change what a tag releases.

Before it builds a tag, the same workflow verifies the tag's SSH signature with the
signers that `main` lists in `.github/allowed_signers`. It refuses a tag that is
unsigned, only a lightweight ref, signed under another name or signed by a key that
`main` does not list. The file gives each key the time window in which it signed;
add a new key there before the first tag it signs.

The tag-gated `release` job then requires the tag to name the packaged version, verifies
every file against `SHA256SUMS` and, with `gh attestation verify`, against the
Sigstore bundle, the `sbom.yml` signer, the tag, the commit and a GitHub-hosted
runner. It writes the release notes from the tag's `CHANGELOG.md` section with
the digests appended, and creates the GitHub release with `--verify-tag`. It
holds `contents: write` and nothing else. The `documentation` job after it holds
`actions: write` and starts `docs.yml` for the tag. A branch run of `sbom.yml` is cancelled
when superseded; a release run never is.

Unreleased changes are towncrier news fragments in `changelog.d/`
(`[tool.towncrier]` in `pyproject.toml`). `tools/check_changelog_fragments.py`
holds every fragment to the form `+<slug>.<type>.md` with one of the six Keep
a Changelog types, the seven-line header, and below it a text without its own
heading or bullet. It holds the start marker in `CHANGELOG.md` to one place under
`## [Unreleased]`. It runs as a commit hook and in the `checks` job. The template
leaves the header out of the changelog. On every push, `sbom.yml` renders the
fragments with the locked towncrier, so a fragment it would refuse fails there, and
so does a header left in the text.
Before a release, `towncrier build` writes them as the version's section; for a
tag, the same step requires that no fragment is left and that the newest
section is the tag's version. `tools/check_api_breaks.py` reads the `changed`
and `removed` fragments as declarations.

The workflow contract holds both jobs to a version tag and to those exact
permissions, and refuses any job that calls another workflow. The licence
boundary allows `gh release` only in `sbom.yml`, `contents: write` only there and
in `docs.yml`, and `id-token: write` only in `sbom.yml`, `scorecard.yml`,
`docs.yml` and `ci.yml`. It allows PyPI publication nowhere (owner decision,
2026-12-15).

The provenance is SLSA Build L2: it is signed in the same workflow that
builds. Build L3 needs the signature in a separate reusable workflow. GitHub's
`$/` syntax for such a call is newer than Actionlint 1.7.12, which refuses it,
and the older `./` form is a Zizmor finding; no finding is ignored here. The
signer moves into a reusable workflow when an Actionlint release accepts
`$/`.

## Dependency review

`dependency-review.yml` runs `actions/dependency-review-action` v5.0.1,
pinned by commit, on every pull request to main, with
`fail-on-severity: moderate`. A pull request that adds or upgrades a dependency
with a known vulnerability of moderate severity or above fails. The review
posts no comment and is never warn-only. No licence list is applied: Fleet is
proprietary, and a licence policy is not this check's to set. The token has no
scope at the top level, and the job holds `contents: read` only.

The review reads the dependency graph, which a private repository has only with
GitHub Advanced Security. Like Scorecard, the job first reads the repository's
visibility from the API and runs the review only when the answer is the boolean
`false`, through `jq`'s `tojson`. A private repository, a missing or malformed
answer, or a failed request fails the job, so a pull request never shows a
green check that reviewed nothing. The repository is public, so the review runs
on every pull request.

The workflow contract holds it to `pull_request` alone. A push or a schedule
has no pull request to review, so the contract refuses both. It is the only
workflow with that exemption, and the contract requires the pin, the severity,
no comment, the `tojson` gate and a checkout without credentials.
`tests/test_dependency_review_workflow.py` runs the gate's own script with a
stub `curl` and the real `jq`.

## Semgrep policy

`tools/semgrep/fleet.yml` holds 14 rules for invariants the code keeps:

- no shell;
- no `os.system`, `popen`, `spawn*` or `exec*`;
- no `eval` or `exec`;
- no pickle, marshal, shelve or dill loading;
- no unsafe YAML loader;
- no `tempfile.mktemp`;
- no standard-library XML parsing;
- no switched-off TLS verification;
- no `urlopen` without a timeout;
- no tar extraction without a filter;
- no MD5 or SHA-1 for security;
- no silent broad `except`;
- no binding to every interface;
- no use of the `random` module's shared generator.

They are SYNAPSE CHANNEL's rules, with the same ids, so the product line keeps one policy.

`tools/run_semgrep.sh` first runs `semgrep --test` over the cases in `tests/semgrep/fleet.py`. Each rule must report
its `ruleid:` lines and none of its `ok:` lines. The script then scans `src`, `tools` and `demos`, and fails on any
finding.

The `checks` job runs it once, on Python 3.15, in its own virtual environment. That environment is installed from
`.github/requirements/requirements-semgrep.txt` (Semgrep 1.190.0, hash-locked), with the bounded retry the contract
requires. The cases file is type-checked with the tools, so every case is valid code.

Semgrep 1.190.0 pins `mcp==1.29.0` and requires `wcmatch~=8.3`, and both carry published advisories. The lock is
therefore compiled with `.github/requirements/semgrep-overrides.in`, which names mcp 1.30.0 and wcmatch 13.0.2. Semgrep's
metadata refuses these versions, so CI installs the lock with `--no-deps`; the lock names and hashes every package.
CI never starts Semgrep's MCP server, the only part that uses mcp, so that part is not tested with the raised version.
pip-audit and OSV-Scanner read this lock like every other, and no audit ignores an advisory.
`tests/test_semgrep_lock.py` holds the lock, the overrides and the install command together.

## Focused maintenance checks

The native Windows custody job also exercises protected token replacements,
malformed-content and access-policy refusals, symlink and parent-junction
refusals, and four real configured `doctor` invocations. The same permanent
tests run on Linux. They use owned temporary files and an exclusively reserved
nonlistening loopback endpoint, with no standing service or hub changes.
Token-file permissions are checked by the platform's effective-owner policy;
Windows acceptance never depends on a POSIX mode projection.

Live diagnostic regressions start one owned loopback Core hub per case with a
pinned TLS certificate, a required client certificate and an explicit read
grant. Actual `sync run --once` and `doctor` children verify healthy daemon
status, stale and future snapshots, bounded cursor lag and recovery. Public
diagnosis also checks current peering expiry and revocation through the real
transport gate. Every child is joined under a deadline, and the server and
in-memory event store close on every outcome. These component tests supplement
the physical multi-machine federation qualification.

The paired TLS diagnostics also read a real certificate through the default
SSL context with a process-local CA override. Invalid limits and clocks refuse
before state creation. A real pinned mTLS pull measures the transport clock
offset, while certificate warnings use the caller's diagnostic clock. A future
diagnostic clock does not make the certificate cryptographically expired during
the actual handshake.

The maintenance PID cases exercise the same permanent tests on Linux and
Windows. An owned worker remains alive through public preview and a registered
CLI invocation, then exits and is joined before both entry points classify its
PID as inactive. Invalid PID controls refuse before process observation. These
tests reserve a nonlistening endpoint and change no standing service or hub.
Explicitly empty service and tunnel unit names are also exercised through
both public preview and the registered CLI. They remain invalid references,
preserve the supplied configuration and never invoke a service controller.

Peer refusal cases exercise a real token-authenticated pinned mTLS Core hub,
public diagnosis and maintenance preview, and four registered CLI calls through
rejected-token and credential-recovery states. Actual HTTP upgrade refusals and
WebSocket closes verify that metadata survives both live token wrappers and
that unrelated peer text or a superseded connection cannot invent an
authentication finding. A missing token at the real transport constructor also
produces a safe per-peer finding before connecting. The same nine permanent
cases run on Linux and Windows.

Run only the checks for this CI contract on a loaded workstation:

```bash
python tools/check_ci_contract.py .
python tools/check_action_pins.py .
python tools/check_licence_boundary.py .
pytest -q \
  tests/test_build_provenance_input.py \
  tests/test_check_action_pins.py \
  tests/test_check_ci_contract.py \
  tests/test_check_commit_trailers.py \
  tests/test_check_licence_boundary.py \
  tests/test_hook_python.py \
  tests/test_repack_sdist.py \
  tests/test_ci_shard_schedule.py \
  tests/test_ci_shard_native.py \
  tests/test_ci_shard_plan.py \
  tests/test_pytest_shard.py \
  tests/test_ci_shard_artifacts.py \
  tests/test_ci_shard_workflow.py \
  --cov=tools --cov-branch --cov-fail-under=100
```

Hosted repository CI owns the exhaustive package suite and multi-version
execution.

### Registered advisory workflows on each operating system

The permanent platform cases invoke the installed executable to persist and read
claim-forward counters, add and deduplicate signed owner revocations, and export
a real cross-hub journal projection over OTLP/HTTP. The OTel case decodes the
actual protobuf request, checks its span/trace/link counts against the durable
receipt, verifies that receipt offline and refuses a second publication before
another collector push. It needs the Fleet `otel` extra. The synthetic signed
revocation remains an isolated offline store; no live pool authority changes.
These component cases do not prove physical host separation or collector UI.

Run `tests/test_claim_forward_cli_platforms.py`,
`tests/test_spend_cli_platforms.py` and `tests/test_otel_cli_platforms.py` through
pytest on both Linux and Windows. CI includes them in strict types/docstrings and
the native runtime job.

The native maintenance jobs also exercise malformed input refusal before state
creation, missing user/system units, and a supervised tunnel that actually exits.
Live pinned mTLS cases require real healthy readiness, deny actual replication
lag and cursor corruption, and verify recovery plus owned endpoint closure.
Replay and clock-horizon cases remain explicit API input checks; they do not
stand in for physical cross-machine federation acceptance.
