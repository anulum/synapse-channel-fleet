# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — measured package coverage ledger
"""Bind package and native custody measurements to the installed and checked-out sources.

``combine`` joins the certified Linux package ledgers of every interpreter with the
native Windows custody ledger of the same source, so that code which only runs on
Windows counts as covered where Windows ran it, and enforces one floor over the union.
Every ledger is bound to the checked-out source: a Linux ledger by the file's SHA-256,
the Windows ledger by the SHA-256 of the same file or of its CRLF checkout form.

``codecov`` writes the lines and branches of a combined ledger in the JSON form that
Codecov reads, so the published figure is the certified one.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from fractions import Fraction
from pathlib import Path
from typing import TypedDict, cast

# Files whose Linux package ledger leaves Windows-only lines and branches open: only
# the native Windows ledger executes them. The combined union, held to 100 % in CI,
# must close every one of them.
_LINUX_GAPS_CLOSED_ON_WINDOWS = frozenset(
    {
        "synapse_fleet/attachment_staging_lock.py",
        "synapse_fleet/claim_forward_status.py",
        "synapse_fleet/claim_forward_status_windows.py",
        "synapse_fleet/journal_atomic.py",
        "synapse_fleet/journal_filesystem.py",
        "synapse_fleet/journal_lock.py",
        "synapse_fleet/journal_lock_windows.py",
        "synapse_fleet/journal_storage.py",
        "synapse_fleet/journal_windows.py",
        "synapse_fleet/maintenance_dependencies.py",
        "synapse_fleet/maintenance_process_windows.py",
        "synapse_fleet/nt_file_api.py",
        "synapse_fleet/nt_file_ops.py",
        "synapse_fleet/nt_file_security.py",
        "synapse_fleet/otel_journal.py",
        "synapse_fleet/otel_receipt_io.py",
        "synapse_fleet/otel_receipt_windows.py",
        "synapse_fleet/safe_input_files.py",
    }
)
_EXCLUDED_LINES = {
    "synapse_fleet/__init__.py": 11,
    "synapse_fleet/argparse_types.py": 3,
    # Protocol members whose body is only a docstring and ``...``: coverage leaves
    # the whole stub out, and none of it is executable code (pyright, 2026-12-16).
    "synapse_fleet/journal_checkpoint_ops.py": 12,
    "synapse_fleet/journal_retention.py": 11,
    "synapse_fleet/maintenance_process_windows.py": 5,
    "synapse_fleet/otel_cli.py": 3,
    "synapse_fleet/peer_drain.py": 5,
    "synapse_fleet/spend_client.py": 3,
    "synapse_fleet/sync_daemon.py": 1,
    "synapse_fleet/token_source.py": 3,
}


# Branch pragmas can hide an exit without adding anything to excluded_lines.
_MANUAL_SUPPRESSION = re.compile(r"#\s*pragma[:\s]?\s*no\s*(?:cover|branch)", re.IGNORECASE)


def _sources(root: Path) -> dict[str, str]:
    """Fingerprint every module and refuse manual line or branch exclusions."""
    sources = {}
    for path in root.rglob("*.py"):
        name = path.relative_to(root).as_posix()
        raw = path.read_bytes()
        if _MANUAL_SUPPRESSION.search(raw.decode("utf-8")):
            raise ValueError(f"{name} contains a manual coverage suppression")
        sources[name] = hashlib.sha256(raw).hexdigest()
    return sources


def _inventory(roots: list[Path], checkout: Path) -> dict[Path, tuple[str, str]]:
    """Require the Fleet wheel to contain precisely the checkout's Python sources."""
    inventory: dict[Path, tuple[str, str]] = {}
    for root in roots:
        installed = _sources(root)
        if root.name == "synapse_fleet" and installed != _sources(checkout / "src" / root.name):
            raise ValueError("installed Fleet sources differ from checkout")
        for path, digest in installed.items():
            inventory[root / path] = (f"{root.name}/{path}", digest)
    return inventory


class _Totals(TypedDict):
    """Counts used to qualify an unrounded coverage.py branch report."""

    covered_lines: int
    covered_branches: int
    num_statements: int
    num_branches: int


def _measurements(
    output: Path, roots: list[Path], checkout: Path
) -> tuple[_Totals, dict[str, dict[str, object]]]:
    """Validate branch data, source identity and exclusions for either report scope."""
    report = json.loads((output / "coverage.json").read_text(encoding="utf-8"))
    if not report["meta"]["branch_coverage"]:
        raise ValueError("coverage ledger requires branch data")
    inventory = _inventory(roots, checkout)
    files: dict[str, dict[str, object]] = {}
    for name, entry in report["files"].items():
        match = inventory.pop(Path(name).resolve(), None)
        if match is None:
            raise ValueError(f"unknown or duplicate coverage source {name}")
        path, digest = match
        if len(entry["excluded_lines"]) > _EXCLUDED_LINES.get(path, 0):
            raise ValueError(f"{path} has new coverage exclusions")
        files[path] = {
            "sha256": digest,
            "summary": entry["summary"],
            "executed_lines": entry["executed_lines"],
            "executed_branches": entry["executed_branches"],
            "missing_lines": entry["missing_lines"],
            "missing_branches": entry["missing_branches"],
            "excluded_lines": entry["excluded_lines"],
        }
    if inventory or not files or len(files) != len(report["files"]):
        raise ValueError("coverage does not name every installed module exactly once")
    return report["totals"], files


def write_ledger(
    output: Path,
    roots: list[Path],
    checkout: Path,
    identity: Mapping[str, object],
    *,
    floor: float,
) -> None:
    """Record complete package measurements without exposing local runner paths.

    Read coverage.py's freshly generated report from the aggregate output directory
    in the same working directory that produced the report.
    Require each installed source exactly once and check new files before publishing
    qualified timing history. Compare the exact ratio to the decimal floor so
    that report precision cannot qualify a shortfall.
    """
    totals, files = _measurements(output, roots, checkout)
    covered = totals["covered_lines"] + totals["covered_branches"]
    possible = totals["num_statements"] + totals["num_branches"]
    if not possible:
        raise ValueError("complete package coverage has no measurable statements or branches")
    if Fraction(100 * covered, possible) < Fraction(str(floor)):
        raise ValueError(f"complete package coverage {covered}/{possible} is below {floor:g}%")
    for path, entry in files.items():
        if path not in _LINUX_GAPS_CLOSED_ON_WINDOWS and (
            entry["missing_lines"] or entry["missing_branches"]
        ):
            raise ValueError(f"{path} requires 100% statement and branch coverage")
    ledger = {"format": 1, "identity": identity, "totals": totals, "files": files}
    (output / "coverage-ledger.json").write_text(
        json.dumps(ledger, sort_keys=True) + "\n", encoding="utf-8"
    )


def write_native_ledger(
    output: Path, config: Path, identity: Mapping[str, str], contexts: set[str]
) -> None:
    """Record the selected native tests separately from the full package gate.

    Parameters
    ----------
    output : Path
        Fresh native run directory containing parallel branch measurements.
    config : Path
        Project configuration used to record every pytest batch and its children.
    identity : Mapping[str, str]
        Source, platform, interpreter, configuration and run coordinates.
    contexts : set[str]
        Digests of the verified batch plans that exercise installed Fleet code.
    """
    from coverage import Coverage, CoverageData
    from coverage.exceptions import CoverageException

    import synapse_fleet

    measured = Coverage(data_file=None, config_file=str(config))
    data = measured.get_data()
    try:
        # A helper can record no Fleet lines. Refuse an unreadable child file
        # even when the parent has already supplied the same context.
        for path in output.glob(".coverage.*"):
            if path.is_symlink() or not path.is_file() or not path.stat().st_size:
                raise ValueError("native coverage requires ordinary nonempty files")
            worker = CoverageData(basename=str(path))
            try:
                worker.read()
                if not worker.has_arcs():
                    raise ValueError("native coverage requires branch data")
                data.update(worker)
            finally:
                worker.close(force=True)
        hits = Counter(
            digest
            for name in data.measured_files()
            for labels in data.contexts_by_lineno(name).values()
            for digest in labels
        )
        if not contexts or set(hits) != contexts:
            raise ValueError("native coverage differs from the verified batch plans")
        measured.json_report(outfile=str(output / "coverage.json"))
    except CoverageException as error:
        raise ValueError("native coverage data is missing or unreadable") from error
    finally:
        data.close(force=True)
    root = Path(synapse_fleet.__file__).resolve().parent
    totals, files = _measurements(output, [root], config.parent)
    ledger = {
        "format": 1,
        "scope": "native-custody",
        "identity": identity,
        "lines_by_context": dict(hits),
        "totals": totals,
        "files": files,
    }
    with (output / "native-coverage-ledger.json").open("x", encoding="utf-8") as destination:
        destination.write(json.dumps(ledger, sort_keys=True) + "\n")


PACKAGE_LEDGER = "coverage-ledger.json"
NATIVE_LEDGER = "native-coverage-ledger.json"


def _read_ledgers(root: Path) -> list[Mapping[str, object]]:
    """Read every downloaded ledger, one artifact directory below ``root``."""
    ledgers: list[Mapping[str, object]] = []
    for path in sorted(root.glob(f"*/{PACKAGE_LEDGER}")) + sorted(root.glob(f"*/{NATIVE_LEDGER}")):
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"{path.name} must be an ordinary file")
        document = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict) or document.get("format") != 1:
            raise ValueError(f"{path.parent.name}/{path.name} is not a format 1 ledger")
        ledgers.append(document)
    return ledgers


def _check_identities(
    ledgers: Sequence[Mapping[str, object]], source: str, pythons: Sequence[str]
) -> None:
    """Require one Linux ledger per interpreter and one native Windows ledger of ``source``."""
    package: list[str] = []
    native = 0
    for ledger in ledgers:
        identity = cast(Mapping[str, object], ledger.get("identity", {}))
        if identity.get("source") != source:
            raise ValueError(f"a ledger measures {identity.get('source')!r}, not {source}")
        if ledger.get("scope") == "native-custody" and identity.get("platform") == "win32":
            native += 1
        elif "scope" not in ledger and identity.get("platform") == "linux":
            package.append(str(identity.get("python")))
        else:
            raise ValueError("a ledger is neither a Linux package nor a Windows native ledger")
    if sorted(package) != sorted(pythons) or native != 1:
        raise ValueError(
            f"expected Linux ledgers for {sorted(pythons)} and one native ledger, "
            f"found {sorted(package)} and {native}"
        )


def _union(values: Iterable[object]) -> set[tuple[int, ...]]:
    """Normalise lines and ``[from, to]`` branch arcs from several ledgers into one set."""
    merged: set[tuple[int, ...]] = set()
    for value in values:
        for item in cast(list[object], value):
            merged.add(
                tuple(cast(list[int], item)) if isinstance(item, list) else (cast(int, item),)
            )
    return merged


def _checkout_digests(checkout: Path, names: Iterable[str]) -> dict[str, tuple[str, str]]:
    """Return each measured file's SHA-256 as checked out here and in CRLF form."""
    digests: dict[str, tuple[str, str]] = {}
    for name in names:
        path = checkout / "src" / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"{name} is not an ordinary file of the checkout")
        raw = path.read_bytes()
        digests[name] = (
            hashlib.sha256(raw).hexdigest(),
            hashlib.sha256(raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")).hexdigest(),
        )
    return digests


def combine_ledgers(
    root: Path, *, source: str, pythons: Sequence[str], floor: float, checkout: Path
) -> dict[str, object]:
    """Join the certified ledgers of one source and hold the union to ``floor``.

    Parameters
    ----------
    root : Path
        Directory holding one downloaded artifact directory per ledger.
    source : str
        Commit every ledger must have measured.
    pythons : Sequence[str]
        Interpreter profiles that must each contribute exactly one Linux ledger.
    floor : float
        Minimum percentage of covered statements and branches over the union.
    checkout : Path
        Repository checkout of ``source`` whose files every ledger must have measured.

    Returns
    -------
    dict of str to object
        The combined ledger: per-file executed and missing lines and branches.

    Raises
    ------
    ValueError
        If a ledger is missing, foreign or inconsistent, the union is below the
        floor, or a file outside the Windows-closed Linux gaps is not fully covered.
    """
    ledgers = _read_ledgers(root)
    _check_identities(ledgers, source, pythons)
    measured = [cast(Mapping[str, Mapping[str, object]], ledger["files"]) for ledger in ledgers]
    names = set(measured[0])
    if any(set(files) != names for files in measured):
        raise ValueError("ledgers name different files")
    digests = _checkout_digests(checkout, names)
    native = [ledger.get("scope") == "native-custody" for ledger in ledgers]
    combined: dict[str, dict[str, object]] = {}
    covered = possible = 0
    for name in sorted(names):
        entries = [files[name] for files in measured]
        plain, crlf = digests[name]
        for entry, windows in zip(entries, native, strict=True):
            if entry["sha256"] not in ((plain, crlf) if windows else (plain,)):
                raise ValueError(f"{name} was not measured from the checked-out source")
        executed = _union(entry["executed_lines"] for entry in entries)
        missing = _union(entry["missing_lines"] for entry in entries) - executed
        taken = _union(entry["executed_branches"] for entry in entries)
        untaken = _union(entry["missing_branches"] for entry in entries) - taken
        if (missing or untaken) and name not in _LINUX_GAPS_CLOSED_ON_WINDOWS:
            raise ValueError(f"{name} requires 100% statement and branch coverage")
        covered += len(executed) + len(taken)
        possible += len(executed | missing) + len(taken | untaken)
        combined[name] = {
            "sha256": plain,
            "executed_lines": sorted(line for (line,) in executed),
            "missing_lines": sorted(line for (line,) in missing),
            "executed_branches": sorted(list(arc) for arc in taken),
            "missing_branches": sorted(list(arc) for arc in untaken),
        }
    if not possible:
        raise ValueError("combined coverage has no measurable statements or branches")
    if Fraction(100 * covered, possible) < Fraction(str(floor)):
        raise ValueError(f"combined coverage {covered}/{possible} is below {floor:g}%")
    return {
        "format": 1,
        "scope": "combined",
        "identity": {"source": source, "pythons": sorted(pythons), "native": "windows"},
        "totals": {"covered": covered, "possible": possible},
        "files": combined,
    }


def codecov_report(
    ledger: Mapping[str, object], *, source: str
) -> dict[str, dict[str, dict[str, int | str]]]:
    """Return a combined ledger in the JSON form that Codecov reads.

    Parameters
    ----------
    ledger : Mapping[str, object]
        The combined ledger of ``combine_ledgers``.
    source : str
        Commit the ledger must have measured.

    Returns
    -------
    dict[str, dict[str, dict[str, int | str]]]
        For every file of the checkout its lines: 1 when executed, 0 when missed, and
        ``taken/all`` for a line of which only some branches were taken.

    Raises
    ------
    ValueError
        If the document is not the combined ledger of ``source``.
    """
    identity = cast(Mapping[str, object], ledger.get("identity", {}))
    if ledger.get("format") != 1 or ledger.get("scope") != "combined":
        raise ValueError("Codecov takes only a combined format 1 ledger")
    if identity.get("source") != source:
        raise ValueError(f"the ledger measures {identity.get('source')!r}, not {source}")
    report: dict[str, dict[str, int | str]] = {}
    for name, entry in cast(Mapping[str, Mapping[str, object]], ledger["files"]).items():
        taken = Counter(arc[0] for arc in cast(list[list[int]], entry["executed_branches"]))
        untaken = Counter(arc[0] for arc in cast(list[list[int]], entry["missing_branches"]))
        lines: dict[int, int | str] = dict.fromkeys(cast(list[int], entry["missing_lines"]), 0)
        for line in cast(list[int], entry["executed_lines"]):
            some = f"{taken[line]}/{taken[line] + untaken[line]}"
            lines[line] = some if untaken[line] else 1
        report[f"src/{name}"] = {str(line): lines[line] for line in sorted(lines)}
    return {"coverage": report}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    combine = commands.add_parser("combine", help="join Linux and native Windows ledgers")
    combine.add_argument("--root", type=Path, required=True)
    combine.add_argument("--source", required=True)
    combine.add_argument("--python", nargs="+", required=True, dest="pythons")
    combine.add_argument("--fail-under", type=float, required=True)
    combine.add_argument("--checkout", type=Path, default=Path.cwd())
    combine.add_argument("--output", type=Path, required=True)
    codecov = commands.add_parser("codecov", help="write a combined ledger for Codecov")
    codecov.add_argument("--ledger", type=Path, required=True)
    codecov.add_argument("--source", required=True)
    codecov.add_argument("--output", type=Path, required=True)
    return parser


def _write_new(path: Path, document: Mapping[str, object]) -> None:
    """Write a JSON document to a file that must not exist yet."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as destination:
        destination.write(json.dumps(document, sort_keys=True) + "\n")


def _combine(arguments: argparse.Namespace) -> str:
    """Combine the ledgers, write the result and return the measured percentage."""
    ledger = combine_ledgers(
        arguments.root,
        source=arguments.source,
        pythons=arguments.pythons,
        floor=arguments.fail_under,
        checkout=arguments.checkout,
    )
    _write_new(arguments.output, ledger)
    totals = cast(Mapping[str, int], ledger["totals"])
    percent = 100 * Fraction(totals["covered"], totals["possible"])
    return f"{float(percent):.4f}% ({totals['covered']}/{totals['possible']})"


def _codecov(arguments: argparse.Namespace) -> str:
    """Write the report for Codecov and return how many files it names."""
    report = codecov_report(
        json.loads(arguments.ledger.read_text(encoding="utf-8")), source=arguments.source
    )
    _write_new(arguments.output, report)
    return f"{len(report['coverage'])} files written for Codecov"


def main(argv: Sequence[str] | None = None) -> int:
    """Run the chosen command and print its result, or the reason of its failure."""
    arguments = _parser().parse_args(argv)
    try:
        result = _combine(arguments) if arguments.command == "combine" else _codecov(arguments)
    except (OSError, ValueError) as error:
        print(f"combined coverage: FAIL: {error}", file=sys.stderr)
        return 1
    print(f"combined coverage: {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
