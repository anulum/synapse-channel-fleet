<!--
SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
Proprietary — not open source; licensed per signed agreement only
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE Fleet — who may contribute and how a change lands
-->

# Contributing

SYNAPSE CHANNEL FLEET is proprietary. Its repository is public to read, not
open source.
Contributions come only from ANULUM's authorised maintainers and seats working
under the SYNAPSE Enterprise Licence Agreement. A licensee may contribute only
where its signed agreement says so. Pull requests from anyone else are not
accepted. To report a vulnerability, follow [SECURITY.md](SECURITY.md); for
help with a licensed installation, see [SUPPORT.md](SUPPORT.md).

## How a change lands

- **One change per commit.** Keep a commit to one purpose, with its tests and
  documentation in the same commit.
- **Independent review first.** A reviewer other than the author checks every
  change before it lands on `main`, from the exact tree that will land.
- **Through this repository's hooks.** Install them once with
  `pre-commit install`. The configuration installs the `pre-commit`,
  `commit-msg` and `pre-push` hook types, and a change is committed through
  them, never around them.

## Checks

Set up the development environment as [README.md](README.md#getting-started)
describes. The hooks then run, among others:

- `ruff` and `ruff format`, `typos` and `gitleaks`;
- strict `mypy` over the package, the repository tooling and their tests, and
  `pyright` in standard mode over the package;
- the docstring consistency budget, `python -m tools.check_docstring_budget`;
- the check for fixed time limits in tests,
  `python -m tools.check_test_time_limits`;
- the check for numbers from outside, `python -m tools.check_number_reads`:
  read such a value with `finite_number` or `finite_float` of
  `synapse_fleet.finite_numbers`, because `float` and `math.isfinite` raise
  `OverflowError` for an integer that no float can hold;
- the CI workflow contract, the private-access ledger, the licence boundary
  and the `docs/llms.txt` freshness check;
- before a push, `bandit`, the REUSE lint and the action-pin check.

`requirements-dev.txt` installs the hash-locked tool set that CI uses. Before
a push, `python tools/preflight.py` (or `make preflight`) runs every commit and
push hook over all files and reports each stage, without stopping at the
first failure. It runs no tests: hosted CI runs them on every push. `make
help` lists the other tasks.

The [CI and supply-chain guide](docs/ci-supply-chain.md#hash-locked-environments)
shows how to reproduce the locked test environment and run Fleet with runtime
type checking.

The same pre-commit hooks check file formatting and documentation prose
locally and in CI.
Install the Python tools into the project's development environment and run
the Node install from the repository root. CI uses Node.js 26.15.1 and
Taplo 0.10.0. Install Vale 3.33.2 and put `node`, `taplo` and `vale` on
the Git hook's `PATH`.

```bash
python -m pip install --require-hashes -r .github/requirements/requirements-config-lint.txt
npm ci --prefix .github/markdownlint --ignore-scripts
```

Run `pre-commit run yamllint --all-files` to check every tracked YAML file.
Use the `markdownlint` or `taplo` hook name to check the other formats.
Run `pre-commit run vale --all-files` to check tracked Markdown prose
against the shared house style.

Run the Python architecture checks from the repository root in the
development environment. Install both tool locks before running the checks.

```bash
python -m pip install --require-hashes --only-binary=:all: \
  -r .github/requirements/requirements-import-linter.txt \
  -r .github/requirements/requirements-deptry.txt
PYTHONPATH=src lint-imports --no-cache --no-logo .importlinter
deptry src
```

Review a dependency finding against the relevant import and installation
extra before changing the declaration.

The complexity hook runs `python -m tools.check_complexity_budget --baseline HEAD`.
It checks Ruff C901 against `tools/complexity_budget.toml`. When a function's
score drops, use `python -m tools.check_complexity_budget --report` to measure
the new ceiling. Remove its entry once the score reaches 10 or lower.

Every public module, class, function and method needs a numpy-convention
docstring; Ruff's pydocstyle rules (`D`) refuse one without. The docstring
hook runs `python -m tools.check_docstring_budget`, which counts pydoclint's
findings per rule over `src` with the options in `[tool.pydoclint]` and
compares each count with `tools/docstring_budget.toml`. pydoclint checks that
a docstring agrees with its signature: the documented arguments and their
types, returns, yields, raised exceptions and class attributes. A new finding
fails. When you fix findings, lower the rule's ceiling to the new count in the
same commit, and remove the entry when it reaches zero; the check fails until
you do.

A test that waits for something that must happen takes `HANG_GUARD_SECONDS`
from `tests/hang_guard.py`, which grows with the load of the host. A number of
your own passes on an idle machine and fails sound code on a busy one, so
`python -m tools.check_test_time_limits` refuses it. This holds for a wait, for a
loop with its own `deadline = time.monotonic() + …` or `clock() - started < …`, for
the default of a waiting function of the tests, and for `timeout=` or
`…_timeout_seconds=` of any other call. State a number only where the time is what
you test, or where the wait has to expire. The guard ends at four minutes, because
the commands refuse a limit above five.

Install the Vulture lock to generate the same report as CI.

```bash
python -m pip install --require-hashes --only-binary=:all: --no-deps \
  -r .github/requirements/requirements-vulture.txt
bash tools/run_vulture_report.sh ./vulture-report
```

Use a fresh report directory. The report records the revision, source
status, scanner version, findings, diagnostics and exit status. Review
findings against the CLI, tests and public callers before changing code.

The `checks` job also runs the Semgrep policy in `tools/semgrep/fleet.yml`.
Run it locally with `tools/run_semgrep.sh <semgrep>`, after installing
`.github/requirements/requirements-semgrep.txt` into its own virtual
environment with `pip install --no-deps --require-hashes`. A new rule gets `ruleid:` and `ok:` cases in
`tests/semgrep/fleet.py`.

Before every push the whole tool chain is compared with its sources: the Python
and npm locks, Actions, hooks, container images, interpreters and the tools that
the workflows download. Every version moves to the newest compatible release, in
every place that names it. A version may stay behind only with a reason in this
list:

- **`mcp` 1.30.0 and the pins that follow from Semgrep** in
  `requirements-semgrep.txt`. Semgrep asks for these versions; two of them are
  replaced by repaired ones in `semgrep-overrides.in`. The lock serves Semgrep
  alone.
- **`wheel-filename` 1.4.2** in `requirements-release-validation.txt`.
  `check-wheel-contents` 0.6.3, the newest release, asks for release line 1.
- **`rpds-py` 2026.9.1** stands in the test locks beside the newest release. It
  serves Python 3.11, for which its makers publish nothing newer.
- **Synapse Channel 0.99.5** in `requirements-core-nminus1.txt` is old on
  purpose: the compatibility checks run Fleet against an earlier Core.

Every change a user or operator would notice adds one news fragment to
`changelog.d/`, in the same commit: a file named `+<slug>.<type>.md` whose text
is the repository's header and one changelog bullet without its leading dash.
`changelog.d/README.md` explains the names, types and header; towncrier writes the fragments into
`CHANGELOG.md` at a release. `python -m tools.check_changelog_fragments`
checks them as a commit hook and in the `checks` job.

A change that breaks the public Python API (a removed export, a removed or
newly required parameter, a changed default) must name the object's dotted
path in a `changed` or `removed` fragment, with what a caller must change. The
`checks` job runs
`tools/check_api_breaks.py` against the push's previous tip and fails
otherwise; run it locally with
`python tools/check_api_breaks.py --base origin/main`.

A change to `mkdocs.yml` or to a page under `docs/` regenerates the site index
with `python tools/generate_llms_txt.py --update`, in the same commit. The
first prose paragraph under each page's H1 becomes its description there.

A pull request to `main` gets a dependency review: one that adds or upgrades a
dependency with a known vulnerability of moderate severity or above fails.
Should the repository turn private, the review cannot run, and the check fails
with that reason.

An example in a docstring (`>>>`) must run: list its module in
`tools/doctest_modules.txt`. `tests/test_doctest_modules.py` and the `checks`
job run every listed module through `doctest`.

CI runs the package suite on stable CPython 3.11 through 3.15 against the pinned
SYNAPSE CHANNEL core. Its coverage floors are in
[the CI contract](docs/ci-supply-chain.md). A failing check is fixed, never
suppressed.

## Journal batch tests

The package suite uses Hypothesis to vary batch boundaries, sequence gaps,
Unicode text and empty polls. One test compares the bytes of a single append
with those of the same stream split across batches. Another changes the
segment limit and reopens a temporary mirror after each poll to check the
cursor and every stored event.

Run both targets from the test environment on Linux. Record the seed and
the revision to repeat the same run with the same dependency versions.

```bash
python -m pytest tests/fuzz --hypothesis-seed=20261212 --hypothesis-show-statistics
```

## Delay mutation tests

The package suite checks both polling and retry delays against a schedule
that starts at a quarter of a second and levels off at five seconds.
For each policy, the mutation tests first run the unchanged schedule in
a temporary copy. They then change the initial delay, the exponent, the
cap and the overflow fallback, one at a time in fresh copies.

Each change must fail the matching schedule assertion. A missing source
expression, a skipped test, a timeout or an unrelated error fails the run.
Coverage measures the original package. The temporary copies stay separate.

```bash
python -m pytest tests/test_backoff_delays.py tests/test_backoff_mutations.py
```

## Report snapshots

Operator reports are compared with reviewed snapshots in `tests/snapshots/`:
the ops report, fleet health, the observed view, the incident timeline and the
journal recovery line. Each snapshot is the exact text of one report for a
fixed input, so any change to wording, order or spacing fails its test with a
unified diff. When a change is meant, regenerate the snapshots of the tests
you ran, read the diff of `tests/snapshots/`, and commit it with the change:

```bash
FLEET_UPDATE_SNAPSHOTS=1 python -m pytest tests/test_ops_view.py
git diff tests/snapshots/
```

CI never sets `FLEET_UPDATE_SNAPSHOTS`; the workflow contract refuses it, so a
missing or stale snapshot always fails there. A snapshot that no test names
fails `tests/test_snapshot_support.py`.

## Measuring the peer journal

Run this command from the repository root with the test environment active.
The benchmark creates each mirror with Python’s `TemporaryDirectory`.
On POSIX, set `TMPDIR` for this command to an existing writable directory
on the filesystem you want to measure. Replace the example path below.
Python can fall back to another directory if the selected one is unusable.
To check the resolved location first, run
`TMPDIR=/mnt/data/tmp python -c "import tempfile; print(tempfile.gettempdir())"`.

```bash
TMPDIR=/mnt/data/tmp python tests/benchmarks/journal_benchmark.py --samples 7
```

The JSON report covers batches of one and 64 events. It times encoding
and decoding in memory, writing to a fresh mirror under a held writer lock,
and opening that mirror again to read all events. The append includes the
first peer binding. The read can use the operating system cache. Each sample
checks both results and their cursors outside the timed intervals.

Each batch size gets one warmup followed by 2 to 30 measured runs.
The report includes all elapsed times in nanoseconds, their median and mean,
and the sample standard deviation divided by the square root of the sample
count. This type A standard uncertainty describes variation in the mean
under repeated runs. It excludes systematic effects such as device caching.
Record the revision, filesystem and host load alongside the JSON when
comparing runs.

## Commit messages

- The subject says what the commit changes, without self-applied quality
  labels.
- The subject is a Conventional Commits header,
  `<type>[(<scope>)][!]: <description>`. The type is one of `bench`, `build`,
  `chore`, `ci`, `docs`, `feat`, `fix`, `perf`, `refactor`, `release`,
  `revert`, `style` and `test`, so a dependency change is `build(deps): …`.
  The scope is one lower-case token without a comma, and the description
  does not end with a full stop. Write a revert as `revert: …`, not Git's
  default `Revert "…"`.
- The message ends with exactly one `Seat:` trailer, immediately followed by
  the single authorship line. Attribution trailers that tools add by default
  are refused.
- No line outside those two trailers names an internal seat, a coordination
  record or a review event.

The `commit-msg` hook enforces these rules.

## Licensing

Every new file carries the SPDX header of the existing files, with
`LicenseRef-SYNAPSE-Enterprise`; [NOTICE](NOTICE) and [LICENSE](LICENSE)
explain the licence. Never add a file under another licence, and never copy
third-party source code into the repository. Dependencies are added to the
hash-locked requirement files instead.

## Conduct

Everyone who works on this repository follows the
[Code of Conduct](CODE_OF_CONDUCT.md).
