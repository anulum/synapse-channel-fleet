# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tell a clean scan from findings and from a scan that did not finish
"""Classify every security scan of ``security-audit.yml`` as clean, findings or did-not-run.

Each scanner step runs through ``tools/record_scan.sh``, which keeps the scanner's
exit status in ``NAME.exit`` beside its native report. A status alone cannot tell
a clean scan from one that read nothing, and a report alone cannot tell a finding
from a crash, so this reads both:

- ``clean``: the scanner exited 0, its report is complete and it holds no finding;
- ``findings``: the scanner exited with its finding status and the report holds
  at least one finding;
- ``did-not-run``: anything else, such as a missing or malformed report, a status
  that disagrees with the report, an error the scanner recorded, or a lock it did
  not cover.

Every committed lock under ``.github/requirements`` needs its own pip-audit
report, which must name exactly the lock's pins that apply on the runner; the
others, such as Windows-only ones, are covered by OSV-Scanner. OSV must
report the complete export in ``pylock.toml`` and every requirement lock.
A lock added without an audit therefore fails the check.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import cast

from packaging.markers import Marker
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

CLEAN = "clean"
FINDINGS = "findings"
INCOMPLETE = "did-not-run"
LOCKS = Path(".github") / "requirements"
PYLOCK = Path("pylock.toml")
LIST_SCANNERS: Mapping[str, frozenset[int]] = {
    "actionlint": frozenset({1}),
    "gitleaks": frozenset({1}),
    "hadolint": frozenset({1}),
    "zizmor": frozenset({11, 12, 13, 14}),
}
_PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)\s*(?:;([^\\]*))?\\?\s*")
_OSV_SCANNED = re.compile(r"Scanned (\S+) file and found (\d+) packages?")
_STATUS = re.compile(r"\d{1,3}")

LockPin = tuple[str, Version]


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _report(path: Path) -> object:
    value: object = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    return value


def _status(path: Path) -> int:
    text = path.read_text(encoding="utf-8").strip()
    if _STATUS.fullmatch(text) is None:
        raise ValueError(f"{path.name} does not hold an exit status")
    return int(text)


def _records(value: object) -> list[Mapping[str, object]]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError("expected a list of report records")
    return cast(list[Mapping[str, object]], value)


def _classify(status: int, findings: int, finding_statuses: frozenset[int]) -> str:
    if status == 0 and findings == 0:
        return CLEAN
    if status in finding_statuses and findings > 0:
        return FINDINGS
    return INCOMPLETE


def lock_pins(path: Path) -> list[tuple[str, Version, str | None]]:
    """Return every ``name==version`` pin of a hash lock with its marker, if any.

    A lock for several Python versions may pin one package once per range of versions.
    Then every such pin carries a marker, and no two of them name the same version.

    Parameters
    ----------
    path : pathlib.Path
        A lock compiled with ``--generate-hashes``.

    Returns
    -------
    list of tuple
        The canonical name, the version and the environment marker text or ``None``,
        in file order.

    Raises
    ------
    ValueError
        When a pin's version is invalid, or a name is pinned twice without a marker on
        each pin or at the same version.
    """
    pins: list[tuple[str, Version, str | None]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        match = _PIN.fullmatch(line)
        if match is None:
            continue
        try:
            version = Version(match[2])
        except InvalidVersion as error:
            raise ValueError(f"{path.name}: invalid version in {line.strip()!r}") from error
        marker = match[3].strip() if match[3] is not None else None
        pins.append((canonicalize_name(match[1]), version, marker or None))
    seen: dict[str, list[tuple[Version, str | None]]] = {}
    for name, version, marker in pins:
        seen.setdefault(name, []).append((version, marker))
    for name, variants in seen.items():
        versions = {version for version, _ in variants}
        if len(variants) > 1 and (
            len(versions) < len(variants) or any(marker is None for _, marker in variants)
        ):
            raise ValueError(f"{path.name} pins {name} twice for one environment")
    return pins


def _applicable(pins: Sequence[tuple[str, Version, str | None]]) -> set[LockPin]:
    applicable = {
        (name, version)
        for name, version, marker in pins
        if marker is None or Marker(marker).evaluate()
    }
    if len({name for name, _ in applicable}) != len(applicable):
        raise ValueError("a lock pins one package twice for this environment")
    return applicable


def _bandit(status: int, report: object) -> str:
    if not isinstance(report, dict) or report.get("errors") != []:
        return INCOMPLETE
    metrics = report.get("metrics")
    # "_totals" plus one entry per scanned file: no file means nothing was read.
    if not isinstance(metrics, dict) or "_totals" not in metrics or len(metrics) < 2:
        return INCOMPLETE
    return _classify(status, len(_records(report.get("results"))), frozenset({1}))


def _list_scanner(name: str, status: int, report: object) -> str:
    # Actionlint's JSON template writes an empty result as null.
    records = _records([] if report is None and name == "actionlint" else report)
    return _classify(status, len(records), LIST_SCANNERS[name])


def _pip_audit(status: int, report: object, expected: set[LockPin]) -> str:
    if not isinstance(report, dict) or set(report) != {"dependencies", "fixes"}:
        return INCOMPLETE
    if report["fixes"] != []:
        return INCOMPLETE
    audited: set[LockPin] = set()
    findings = 0
    for dependency in _records(report["dependencies"]):
        # A skipped dependency carries "skip_reason" instead of "vulns".
        if set(dependency) != {"name", "version", "vulns"}:
            return INCOMPLETE
        name, version = dependency["name"], dependency["version"]
        if not isinstance(name, str) or not isinstance(version, str):
            return INCOMPLETE
        audited.add((canonicalize_name(name), Version(version)))
        findings += len(_records(dependency["vulns"]))
    if audited != expected:
        return INCOMPLETE
    return _classify(status, findings, frozenset({1}))


def _osv(status: int, report: object, log: str, expected: Mapping[str, int], root: Path) -> str:
    if not isinstance(report, dict) or "results" not in report:
        return INCOMPLETE
    scanned: dict[str, int] = {}
    pylock = (root / PYLOCK).resolve()
    for match in _OSV_SCANNED.finditer(log):
        path = Path(match[1])
        if path.parent.parts[-2:] == LOCKS.parts or path.resolve() == pylock:
            scanned[path.name] = int(match[2])
    if scanned != expected:
        return INCOMPLETE
    findings = 0
    for result in _records(report["results"]):
        for package in _records(result.get("packages")):
            findings += len(_records(package.get("vulnerabilities", [])))
    return _classify(status, findings, frozenset({1}))


def _state(directory: Path, name: str, expected: set[LockPin] | None = None) -> str:
    try:
        status = _status(directory / f"{name}.exit")
        report = _report(directory / f"{name}.json")
        if expected is not None:
            return _pip_audit(status, report, expected)
        if name == "bandit":
            return _bandit(status, report)
        return _list_scanner(name, status, report)
    except (OSError, UnicodeError, ValueError, TypeError):
        return INCOMPLETE


def summarise(directory: Path, root: Path) -> dict[str, str]:
    """Return the state of every required scan from the evidence in ``directory``.

    Parameters
    ----------
    directory : pathlib.Path
        The run's evidence directory, holding each scanner's report and status.
    root : pathlib.Path
        The checkout whose ``.github/requirements`` locks were audited.

    Returns
    -------
    dict of str to str
        Each scan, named after its evidence files, mapped to ``clean``,
        ``findings`` or ``did-not-run``.
    """
    states = {name: _state(directory, name) for name in ("bandit", *LIST_SCANNERS)}
    try:
        locks = sorted((root / LOCKS).glob("*.txt"))
        if not locks:
            raise ValueError("no committed lock to audit")
        pins = {lock.name: lock_pins(lock) for lock in locks}
        applicable = {lock: _applicable(declared) for lock, declared in pins.items()}
        pylock = tomllib.loads((root / PYLOCK).read_text(encoding="utf-8"))
        packages = _records(pylock.get("packages"))
        if not packages:
            raise ValueError("pylock.toml has no locked packages")
    except (OSError, UnicodeError, ValueError) as error:
        states["locks"] = INCOMPLETE
        print(f"scan evidence: cannot read the locks: {error}", file=sys.stderr)
        return states
    for lock, audited in applicable.items():
        states[f"pip-audit-{lock[:-4]}"] = _state(directory, f"pip-audit-{lock[:-4]}", audited)
    expected = {lock: len(declared) for lock, declared in pins.items()}
    expected[PYLOCK.name] = len(packages)
    try:
        states["osv-scanner"] = _osv(
            _status(directory / "osv-scanner.exit"),
            _report(directory / "osv-scanner.json"),
            (directory / "osv-scanner.log").read_text(encoding="utf-8"),
            expected,
            root,
        )
    except (OSError, UnicodeError, ValueError, TypeError):
        states["osv-scanner"] = INCOMPLETE
    return states


def main(argv: Sequence[str] | None = None) -> int:
    """Print every scan's state, keep them as ``scan-states.json``, and gate on them.

    Parameters
    ----------
    argv : Sequence[str] or None, optional
        Command-line arguments; ``sys.argv[1:]`` when omitted.

    Returns
    -------
    int
        0 when every scan is clean, otherwise 1.
    """
    parser = argparse.ArgumentParser(
        description="Classify every security scan as clean, findings or did-not-run."
    )
    parser.add_argument("--directory", type=Path, default=Path("scan-evidence"))
    parser.add_argument("--root", type=Path, default=Path("."))
    args = parser.parse_args(argv)
    states = summarise(args.directory, args.root)
    for name, state in sorted(states.items()):
        print(f"{name}: {state}")
    try:
        args.directory.mkdir(parents=True, exist_ok=True)
        (args.directory / "scan-states.json").write_text(
            json.dumps(states, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    except OSError as error:
        print(f"scan evidence: cannot keep the states: {error}", file=sys.stderr)
        return 1
    return int(any(state != CLEAN for state in states.values()))


if __name__ == "__main__":
    raise SystemExit(main())
