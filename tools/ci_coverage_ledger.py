# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — measured package coverage ledger
"""Bind package and native custody measurements to the installed and checked-out sources."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Mapping
from fractions import Fraction
from pathlib import Path
from typing import TypedDict

# Existing Linux gaps only. Remove paths as their last measured gap closes.
_LEGACY_GAPS = frozenset(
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
    "synapse_fleet/journal_retention.py": 11,
    "synapse_fleet/maintenance_process_windows.py": 5,
    "synapse_fleet/spend_client.py": 3,
    "synapse_fleet/sync_daemon.py": 1,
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
        if path not in _LEGACY_GAPS and (entry["missing_lines"] or entry["missing_branches"]):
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
