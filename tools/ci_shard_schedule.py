# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — deterministic complete module scheduling
"""Distribute current modules using bounded historical timing advice."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath


def validate_durations(raw: object) -> dict[str, float]:
    """Return finite module durations, refusing unsafe paths and values.

    Parameters
    ----------
    raw : object
        Relative Python module names mapped to elapsed seconds, at most one day.

    Returns
    -------
    dict[str, float]
        Validated scheduling weights.

    Raises
    ------
    ValueError
        If the mapping, a module name or an elapsed duration is invalid.
    """
    if not isinstance(raw, dict):
        raise ValueError("module durations must be a mapping")
    durations: dict[str, float] = {}
    for module, seconds in raw.items():
        if (
            not isinstance(module, str)
            or not module.endswith(".py")
            or "\\" in module
            or "\0" in module
            or PurePosixPath(module).is_absolute()
            or ".." in PurePosixPath(module).parts
            or type(seconds) not in (float, int)
            or not math.isfinite(seconds)
            or not 0 <= seconds <= 86400
        ):
            raise ValueError("invalid module duration")
        durations[module] = float(seconds)
    return durations


def _distinct(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate timing field")
        result[key] = value
    return result


def load_snapshot(path: Path) -> tuple[str, dict[str, dict[str, float]]]:
    """Read one bounded immutable scheduling input for the entire matrix.

    Parameters
    ----------
    path : Path
        Ordinary JSON file with format1 and an interpreters mapping.

    Returns
    -------
    tuple[str, dict[str, dict[str, float]]]
        File digest and validated interpreter profiles; missing history is empty.

    Raises
    ------
    OSError
        If the supplied file cannot be read.
    ValueError
        If the snapshot or any interpreter's weights violate the contract.
    """
    if path.is_symlink() or not path.is_file():
        raise ValueError("timing input must be an ordinary file")
    with path.open("rb") as source:
        content = source.read(16 * 1024 * 1024 + 1)
    if len(content) > 16 * 1024 * 1024:
        raise ValueError("timing input exceeds its byte limit")
    decoded = json.loads(content, object_pairs_hook=_distinct)
    if (
        not isinstance(decoded, dict)
        or set(decoded) != {"format", "interpreters"}
        or type(decoded["format"]) is not int
        or decoded["format"] != 1
        or not isinstance(decoded["interpreters"], dict)
    ):
        raise ValueError("invalid timing input format")
    profiles: dict[str, dict[str, float]] = {}
    for version, observations in decoded["interpreters"].items():
        if re.fullmatch(r"[0-9]+\.[0-9]+", version) is None:
            raise ValueError("invalid timing interpreter")
        profiles[version] = validate_durations(observations)
    return hashlib.sha256(content).hexdigest(), profiles


def module_partitions(
    node_ids: Sequence[str], count: int, durations: Mapping[str, float]
) -> tuple[tuple[str, ...], ...]:
    """Assign each current module once to the least-loaded worker.

    Parameters
    ----------
    node_ids : sequence of str
        Complete unique IDs produced by current pytest collection.
    count : int
        Worker population, between1 and128.
    durations : mapping of str to float
        Historical module seconds; unknown modules use their current test count.

    Returns
    -------
    tuple[tuple[str, ...], ...]
        Sorted disjoint partitions retaining whole modules and shared fixtures.

    Raises
    ------
    ValueError
        On invalid coordinates, IDs or timing values.
    """
    if type(count) is not int or not 1 <= count <= 128:
        raise ValueError("invalid worker population")
    if any(not isinstance(node, str) or not node for node in node_ids) or len(set(node_ids)) != len(
        node_ids
    ):
        raise ValueError("invalid complete collection")
    weights = validate_durations(dict(durations))
    modules: dict[str, list[str]] = {}
    for node in sorted(node_ids):
        modules.setdefault(node.split("::", 1)[0], []).append(node)
    costs = {
        module: max(weights.get(module, float(len(ids))), 1e-9) for module, ids in modules.items()
    }
    assignments: list[list[str]] = [[] for _ in range(count)]
    loads = [0.0] * count
    for module in sorted(modules, key=lambda name: (-costs[name], name)):
        worker = min(range(count), key=lambda index: (loads[index], index))
        assignments[worker].extend(modules[module])
        loads[worker] += costs[module]
    return tuple(tuple(sorted(assignment)) for assignment in assignments)


def merge_snapshots(root: Path, versions: list[str], output: Path) -> None:
    """Merge one successful profile per interpreter into the next shared input.

    Parameters
    ----------
    root : Path
        Downloaded directories containing qualified timing observations.
    versions : list of str
        Complete interpreter matrix, without duplicates.
    output : Path
        New combined timing snapshot; replacement is refused.

    Raises
    ------
    OSError
        If inputs cannot be read or the new output cannot be created.
    ValueError
        On missing, duplicate, foreign or malformed profiles.
    """
    if not versions or len(set(versions)) != len(versions):
        raise ValueError("invalid expected timing interpreters")
    observations: dict[str, dict[str, float]] = {}
    for path in sorted(root.glob("*/timings.json")):
        _, profiles = load_snapshot(path)
        if len(profiles) != 1:
            raise ValueError("timing artifact must contain exactly one interpreter")
        version = next(iter(profiles))
        if version not in versions or version in observations:
            raise ValueError("unexpected or duplicate timing interpreter")
        observations[version] = validate_durations(profiles[version])
    if set(observations) != set(versions):
        raise ValueError("missing advertised timing interpreter")
    with output.open("x", encoding="utf-8") as destination:
        destination.write(
            json.dumps({"format": 1, "interpreters": observations}, sort_keys=True) + "\n"
        )


def main() -> int:
    """Merge successful interpreter observations through the workflow's public CLI.

    Returns
    -------
    int
        Zero for complete history; one if inputs or output publication are refused.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    merge = commands.add_parser("merge")
    merge.add_argument("--root", type=Path, required=True)
    merge.add_argument("--python", nargs="+", required=True)
    merge.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        merge_snapshots(args.root, args.python, args.output)
    except (OSError, ValueError) as error:
        print(f"Timing history refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
