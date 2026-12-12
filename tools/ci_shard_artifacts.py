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
import importlib.util
import json
import re
import shutil
import sys
import tomllib
from pathlib import Path, PurePosixPath
from typing import cast

from coverage import Coverage, CoverageData
from coverage.exceptions import CoverageException

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.ci_coverage_ledger import write_ledger
from tools.ci_shard_plan import ShardPlan, config_digest, junit_durations, load_plan

PACKAGE_FLOOR = 93.97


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


def _complete(record: dict[str, object], plan: ShardPlan) -> None:
    index, count = _position(record)
    full, selected = _ids(record, "inventory"), _ids(record, "selected")
    if (
        type(record.get("format")) is not int
        or record["format"] != 2
        or record.get("success") is not True
        or type(record.get("status")) is not int
        or record["status"] != 0
        or count != len(plan.shards)
        or tuple(full) != plan.inventory
        or tuple(selected) != plan.shards[index]
        or _ids(record, "completed") != selected
        or set(_ids(record, "called")) | set(_ids(record, "skipped")) != set(selected)
        or not set(_ids(record, "called")).issubset(selected)
        or not set(_ids(record, "skipped")).issubset(selected)
    ):
        raise ValueError("incomplete or misidentified execution")
    if record.get("plan") != plan.digest or any(
        record.get(field) != value for field, value in plan.identity.items()
    ):
        raise ValueError("worker used a different shared shard plan")


def _coverage_input(path: Path, digest: object | None = None) -> str:
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise ValueError("missing ordinary branch coverage data")
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest is not None and actual != digest:
        raise ValueError("altered shard coverage data")
    measured = CoverageData(basename=str(path))
    try:
        measured.read()
        observed = measured.has_arcs() and bool(measured.measured_files())
    finally:
        measured.close(force=True)
    if not observed:
        raise ValueError("shard lacks actual branch coverage observations")
    return actual


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _measured(data: Path) -> list[str]:
    """Return the measured file names, closing the data's SQLite connection."""
    measured = CoverageData(basename=str(data))
    try:
        measured.read()
        return sorted(measured.measured_files())
    finally:
        measured.close(force=True)


def _source_digests(data: Path) -> dict[str, str]:
    """Bind every measured source file to the bytes this worker actually executed."""
    digests: dict[str, str] = {}
    for name in _measured(data):
        source = Path(name)
        if source.is_symlink() or not source.is_file():
            raise ValueError(f"measured source {name} is not an ordinary file on this worker")
        digests[name] = _digest(source)
    return digests


def pack(manifest: Path, data: Path, plan: Path, junit: Path, output: Path) -> None:
    """Publish only completed actual-platform execution and branch data.

    The artifact also records the SHA-256 of every measured source file, so the
    aggregate can prove it reports against the same bytes the worker executed.

    Parameters
    ----------
    manifest : Path
        Receipt from the real indexed pytest command.
    data : Path
        Accumulated branch/subprocess/container coverage produced by that worker.
    plan : Path
        Immutable shared plan for this execution lane.
    junit : Path
        Successful pytest JUnit report for the planned and completed selection.
    output : Path
        New directory for the immutable indexed artifact.

    Raises
    ------
    ValueError
        If execution is incomplete, identity differs, data lacks branch observations
        or a measured source is not an ordinary file on this worker.
    OSError
        If inputs are unreadable or the output already exists.
    """
    execution = _read(manifest)
    _complete(execution, load_plan(plan))
    if (
        execution.get("platform") != sys.platform
        or execution.get("python") != f"{sys.version_info.major}.{sys.version_info.minor}"
    ):
        raise ValueError("execution platform or interpreter differs from this runner")
    digest = _coverage_input(data)
    sources = _source_digests(data)
    junit_durations(junit, _ids(execution, "selected"))
    junit_digest = _digest(junit)
    output.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(data, output / "coverage.data")
    shutil.copyfile(junit, output / "junit.xml")
    metadata = {
        "format": 3,
        "profile": "fleet-package",
        "execution": execution,
        "coverage": digest,
        "junit": junit_digest,
        "sources": sources,
    }
    (output / "artifact.json").write_text(
        json.dumps(metadata, sort_keys=True) + "\n", encoding="utf-8"
    )


def _bound(metadata: dict[str, object], expected: dict[str, str], count: int) -> dict[str, object]:
    if (
        set(metadata) != {"format", "profile", "execution", "coverage", "junit", "sources"}
        or type(metadata["format"]) is not int
        or metadata["format"] != 3
        or metadata["profile"] != "fleet-package"
    ):
        raise ValueError("invalid package artifact profile")
    if re.fullmatch(r"[0-9a-f]{64}", _text(metadata, "coverage")) is None:
        raise ValueError("invalid coverage digest")
    if re.fullmatch(r"[0-9a-f]{64}", _text(metadata, "junit")) is None:
        raise ValueError("invalid JUnit digest")
    sources = _object(metadata["sources"])
    if not sources or not all(
        isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)
        for digest in sources.values()
    ):
        raise ValueError("invalid measured source digests")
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


def _local_roots(config: Path) -> list[Path]:
    """Resolve each source in the TOML coverage configuration to its directory here.

    The configuration is read as TOML rather than through a second ``Coverage``
    object: a process that is itself measured must not start one before refusing.
    """
    with config.open("rb") as stream:
        entries: object = tomllib.load(stream)
    for key in ("tool", "coverage", "run", "source"):
        entries = cast("dict[str, object]", entries).get(key) if isinstance(entries, dict) else None
    if (
        not isinstance(entries, list)
        or not entries
        or not all(isinstance(entry, str) and entry for entry in entries)
    ):
        raise ValueError("coverage configuration names no source")
    roots: list[Path] = []
    for entry in cast("list[str]", entries):
        candidate = Path(entry)
        if candidate.is_dir():
            roots.append(candidate.resolve())
            continue
        spec = importlib.util.find_spec(entry)
        locations = list(spec.submodule_search_locations or []) if spec is not None else []
        if len(locations) != 1:
            raise ValueError(f"coverage source {entry!r} is not one importable package here")
        roots.append(Path(locations[0]).resolve())
    return roots


def _counterpart(name: str, roots: list[Path]) -> tuple[Path, Path, str]:
    """Find the local file for one measured path and the worker root it was measured under.

    A path that names a root directory more than once is refused rather than guessed,
    so a nested directory of the same name can never select the wrong worker root.
    """
    for root in roots:
        marker = f"/{root.name}/"
        if PurePosixPath(name).parent.parts.count(root.name) > 1:
            raise ValueError(f"measured source {name} names the root {root.name!r} more than once")
        index = name.find(marker)
        local = root / name[index + len(marker) :]
        if index >= 0 and local.is_file() and not local.is_symlink():
            return root, local, name[: index + len(marker) - 1]
    raise ValueError(f"measured source {name} has no local counterpart")


def _aliases(
    artifacts: list[dict[str, object]], data: list[Path], roots: list[Path]
) -> dict[str, list[str]]:
    """Map worker source roots onto local roots only where every measured file is byte-identical.

    Workers and the aggregate can run on different interpreter patch releases, so an
    installed package can sit under a different absolute prefix. A worker root is
    remapped onto the local root only after each measured file it names has the exact
    SHA-256 the worker recorded, and the recorded files equal the measured set.
    """
    remapped: dict[Path, set[str]] = {root: set() for root in roots}
    for artifact, path in zip(artifacts, data, strict=True):
        sources = cast("dict[str, str]", _object(artifact["sources"]))
        if set(sources) != set(_measured(path)):
            raise ValueError("measured source digests do not match the coverage data")
        for name, digest in sources.items():
            root, local, worker = _counterpart(name, roots)
            if _digest(local) != digest:
                raise ValueError(f"measured source {name} differs from the local file {local}")
            if worker != str(root):
                remapped[root].add(worker)
    return {
        f"source{index}": [str(root), *sorted(workers)]
        for index, (root, workers) in enumerate(remapped.items())
        if workers
    }


def _measure(
    paths: list[Path],
    artifacts: list[dict[str, object]],
    config: Path,
    output: Path,
    floor: float,
    identity: dict[str, str],
) -> None:
    roots = _local_roots(config)
    aliases = _aliases(artifacts, paths, roots)
    output.mkdir(parents=True, exist_ok=False)
    coverage = Coverage(data_file=str(output / "combined.coverage"), config_file=str(config))
    if aliases:
        coverage.set_option("paths", aliases)
    coverage.combine(data_paths=[str(path) for path in paths], strict=True, keep=True)
    # combine() already applied the aliases; clearing them stops every report from
    # re-mapping into another in-memory database that stays open until exit.
    coverage.set_option("paths", {})
    coverage.save()
    total = coverage.report()
    precision = cast("int", coverage.get_option("report:precision"))
    if (floor == 100 and total < 100) or round(total, precision) < floor:
        raise ValueError(f"complete package coverage {total:.2f}% is below {floor:g}%")
    coverage.json_report(outfile=str(output / "coverage.json"))
    write_ledger(output, roots, config.parent, identity)


def verify(
    root: Path,
    source: str,
    run: str,
    attempt: str,
    python: str,
    count: int,
    config: Path,
    plan: Path,
    output: Path,
    floor: float = PACKAGE_FLOOR,
) -> None:
    """Verify every package worker and apply the unchanged complete coverage floor.

    Workers may run on a different interpreter patch release than the aggregate, so
    the installed package can live under another absolute prefix. Such a worker root
    is mapped onto the local source root only after every measured file it names has
    the SHA-256 the worker recorded; any other difference refuses qualification.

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
    plan : Path
        Exact lane plan used by every worker.
    output : Path
        New directory for coverage, the per-file ledger and timing reports.
    floor : float, optional
        Minimum coverage for the full package. Defaults to the CI package floor.

    Raises
    ------
    ValueError
        If any binding, completion, union, source identity or coverage requirement is
        unsatisfied.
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
        configuration=config_digest(config),
    )
    schedule = load_plan(plan)
    if schedule.identity != expected or len(schedule.shards) != count:
        raise ValueError("shared plan identity or matrix population differs")
    artifacts = [_read(path) for path in paths]
    records = [_bound(artifact, expected, count) for artifact in artifacts]
    _union(records, count)
    coverage_paths: list[Path] = []
    observed: dict[str, float] = {}
    for path, artifact, execution in zip(paths, artifacts, records, strict=True):
        _complete(execution, schedule)
        data = path.parent / "coverage.data"
        _coverage_input(data, artifact["coverage"])
        coverage_paths.append(data)
        junit = path.parent / "junit.xml"
        elapsed = junit_durations(junit, _ids(execution, "selected"))
        if _digest(junit) != artifact["junit"]:
            raise ValueError("packaged JUnit report digest differs")
        observed.update(elapsed)
    _measure(coverage_paths, artifacts, config, output, floor, expected)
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
    for name in ("manifest", "data", "plan", "junit", "output"):
        publish.add_argument("--" + name, type=Path, required=True)
    check = commands.add_parser("verify")
    for name in ("root", "config", "plan", "output"):
        check.add_argument("--" + name, type=Path, required=True)
    for name in ("source", "run", "attempt", "python"):
        check.add_argument("--" + name, required=True)
    check.add_argument("--count", type=int, required=True)
    check.add_argument("--fail-under", type=float, default=PACKAGE_FLOOR)
    args = parser.parse_args()
    try:
        if args.command == "pack":
            pack(args.manifest, args.data, args.plan, args.junit, args.output)
        else:
            verify(
                args.root,
                args.source,
                args.run,
                args.attempt,
                args.python,
                args.count,
                args.config,
                args.plan,
                args.output,
                args.fail_under,
            )
    except (OSError, ValueError, KeyError, TypeError, CoverageException) as error:
        print(f"Package shard refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
