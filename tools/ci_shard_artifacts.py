# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — indexed package execution and complete coverage artifacts
"""Require every indexed execution before applying the complete package coverage gate."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path
from typing import cast

from coverage import Coverage, CoverageData
from coverage.exceptions import CoverageException

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.ci_shard_schedule import load_snapshot, module_partitions, validate_durations


def _distinct(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Decode one unambiguous metadata object without accepting duplicate fields."""
    record: dict[str, object] = {}
    for key, value in pairs:
        if key in record:
            raise ValueError("duplicate shard metadata field")
        record[key] = value
    return record


def _read(path: Path) -> dict[str, object]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("missing ordinary shard metadata")
    with path.open("rb") as source:
        content = source.read(16 * 1024 * 1024 + 1)
    if len(content) > 16 * 1024 * 1024:
        raise ValueError("shard metadata exceeds its byte limit")
    return _object(json.loads(content, object_pairs_hook=_distinct))


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ValueError("shard metadata must be an object")
    return cast("dict[str, object]", value)


def _text(record: dict[str, object], name: str) -> str:
    value = record.get(name)
    if not isinstance(value, str) or not value:
        raise ValueError(f"invalid shard {name}")
    return value


def _ids(record: dict[str, object], name: str) -> list[str]:
    value = record.get(name)
    if (
        not isinstance(value, list)
        or not all(isinstance(node, str) and node for node in value)
        or value != sorted(set(value))
    ):
        raise ValueError(f"invalid shard {name} inventory")
    return cast("list[str]", value)


def _position(record: dict[str, object]) -> tuple[int, int]:
    index, count = record.get("index"), record.get("count")
    if (
        type(index) is not int
        or type(count) is not int
        or not 1 <= count <= 128
        or not 0 <= index < count
    ):
        raise ValueError("invalid shard index or population")
    return index, count


def _complete(record: dict[str, object], timings: Path) -> None:
    index, count = _position(record)
    full, selected = _ids(record, "inventory"), _ids(record, "selected")
    digest, profiles = load_snapshot(timings)
    durations = profiles.get(_text(record, "python"), {})
    expected = list(module_partitions(full, count, durations)[index])
    if (
        type(record.get("format")) is not int
        or record["format"] != 1
        or record.get("success") is not True
        or type(record.get("status")) is not int
        or record["status"] != 0
        or not selected
        or selected != expected
        or _ids(record, "completed") != selected
        or set(_ids(record, "called")) | set(_ids(record, "skipped")) != set(selected)
        or not set(_ids(record, "called")).issubset(selected)
        or not set(_ids(record, "skipped")).issubset(selected)
    ):
        raise ValueError("incomplete or misidentified execution")
    if record.get("snapshot") != digest:
        raise ValueError("worker used a different common timing input")
    observed = validate_durations(record.get("durations"))
    if set(observed) != {node.split("::", 1)[0] for node in selected}:
        raise ValueError("timing observations do not match executed modules")


def _coverage_input(path: Path, digest: object | None = None) -> str:
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise ValueError("missing ordinary branch coverage data")
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest is not None and actual != digest:
        raise ValueError("altered shard coverage data")
    measured = CoverageData(basename=str(path))
    measured.read()
    if not measured.has_arcs() or not measured.measured_files():
        raise ValueError("shard lacks actual branch coverage observations")
    return actual


def pack(manifest: Path, data: Path, timings: Path, output: Path) -> None:
    """Publish only completed actual-platform execution and branch data.

    Parameters
    ----------
    manifest : Path
        Receipt from the real indexed pytest command.
    data : Path
        Accumulated branch/subprocess/container coverage produced by that worker.
    timings : Path
        Immutable shared scheduling input.
    output : Path
        New directory for the immutable indexed artifact.

    Raises
    ------
    ValueError
        If execution is incomplete, identity differs or data lacks branch observations.
    OSError
        If inputs are unreadable or the output already exists.
    """
    execution = _read(manifest)
    _complete(execution, timings)
    if (
        execution.get("platform") != sys.platform
        or execution.get("python") != f"{sys.version_info.major}.{sys.version_info.minor}"
    ):
        raise ValueError("execution platform or interpreter differs from this runner")
    digest = _coverage_input(data)
    output.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(data, output / "coverage.data")
    metadata = {"format": 1, "profile": "fleet-package", "execution": execution, "coverage": digest}
    (output / "artifact.json").write_text(
        json.dumps(metadata, sort_keys=True) + "\n", encoding="utf-8"
    )


def _bound(metadata: dict[str, object], expected: dict[str, str], count: int) -> dict[str, object]:
    if (
        set(metadata) != {"format", "profile", "execution", "coverage"}
        or type(metadata["format"]) is not int
        or metadata["format"] != 1
        or metadata["profile"] != "fleet-package"
    ):
        raise ValueError("invalid package artifact profile")
    if re.fullmatch(r"[0-9a-f]{64}", _text(metadata, "coverage")) is None:
        raise ValueError("invalid coverage digest")
    execution = _object(metadata["execution"])
    _, population = _position(execution)
    if population != count or any(execution.get(key) != value for key, value in expected.items()):
        raise ValueError("artifact source, run, interpreter, platform or configuration differs")
    return execution


def _union(records: list[dict[str, object]], count: int) -> None:
    if len(records) != count or {record["index"] for record in records} != set(range(count)):
        raise ValueError("missing or duplicate mandatory shard")
    full = _ids(records[0], "inventory")
    union: list[str] = []
    for record in records:
        if _ids(record, "inventory") != full:
            raise ValueError("complete collections differ")
        union.extend(_ids(record, "selected"))
    if sorted(union) != full:
        raise ValueError("complete union omitted or duplicated tests")


def _measure(paths: list[Path], config: Path, output: Path, floor: float) -> None:
    output.mkdir(parents=True, exist_ok=False)
    coverage = Coverage(data_file=str(output / "combined.coverage"), config_file=str(config))
    coverage.combine(data_paths=[str(path) for path in paths], strict=True, keep=True)
    coverage.save()
    total = coverage.report()
    precision = cast("int", coverage.get_option("report:precision"))
    if (floor == 100 and total < 100) or round(total, precision) < floor:
        raise ValueError(f"complete package coverage {total:.2f}% is below {floor:g}%")
    coverage.json_report(outfile=str(output / "coverage.json"))


def verify(
    root: Path,
    source: str,
    run: str,
    attempt: str,
    python: str,
    count: int,
    config: Path,
    timings: Path,
    output: Path,
    floor: float = 93,
) -> None:
    """Verify every package worker and apply the unchanged complete coverage floor.

    Parameters
    ----------
    root : Path
        Downloaded indexed artifact directories for one interpreter.
    source, run, attempt : str
        Exact current GitHub source and invocation identity.
    python : str
        Actual worker and aggregate interpreter major/minor.
    count : int
        Complete expected worker population.
    config : Path
        Original package coverage and pytest configuration.
    timings : Path
        Exact common scheduling input used by every worker.
    output : Path
        New directory for complete coverage and observed timing reports.
    floor : float, optional
        Original complete-package threshold,93percent by default.

    Raises
    ------
    ValueError
        If any binding, completion, union or coverage requirement is unsatisfied.
    OSError
        If inputs are unreadable or output creation fails.
    CoverageException
        If actual coverage data cannot be combined or reported.
    """
    if type(count) is not int or not 1 <= count <= 128 or not 0 <= floor <= 100:
        raise ValueError("invalid expected coverage profile")
    paths = sorted(root.glob("*/artifact.json"))
    expected = dict(
        source=source,
        run=run,
        attempt=attempt,
        python=python,
        platform="linux",
        configuration=hashlib.sha256(config.read_bytes()).hexdigest(),
    )
    artifacts = [_read(path) for path in paths]
    records = [_bound(artifact, expected, count) for artifact in artifacts]
    _union(records, count)
    coverage_paths: list[Path] = []
    observed: dict[str, float] = {}
    for path, artifact, execution in zip(paths, artifacts, records, strict=True):
        _complete(execution, timings)
        data = path.parent / "coverage.data"
        _coverage_input(data, artifact["coverage"])
        coverage_paths.append(data)
        observed.update(validate_durations(execution["durations"]))
    _measure(coverage_paths, config, output, floor)
    (output / "timings.json").write_text(
        json.dumps({"format": 1, "interpreters": {python: observed}}, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def main() -> int:
    """Run the public indexed package artifact commands used in CI.

    Returns
    -------
    int
        Zero on complete qualification; one on invalid or incomplete input.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    publish = commands.add_parser("pack")
    for name in ("manifest", "data", "timings", "output"):
        publish.add_argument("--" + name, type=Path, required=True)
    check = commands.add_parser("verify")
    for name in ("root", "config", "timings", "output"):
        check.add_argument("--" + name, type=Path, required=True)
    for name in ("source", "run", "attempt", "python"):
        check.add_argument("--" + name, required=True)
    check.add_argument("--count", type=int, required=True)
    check.add_argument("--fail-under", type=float, default=93)
    args = parser.parse_args()
    try:
        if args.command == "pack":
            pack(args.manifest, args.data, args.timings, args.output)
        else:
            verify(
                args.root,
                args.source,
                args.run,
                args.attempt,
                args.python,
                args.count,
                args.config,
                args.timings,
                args.output,
                args.fail_under,
            )
    except (OSError, ValueError, KeyError, TypeError, CoverageException) as error:
        print(f"Package shard refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
