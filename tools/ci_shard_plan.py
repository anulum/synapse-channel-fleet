# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — shared CI shard plans and JUnit timing custody
"""Publish and validate a single whole-module plan per CI lane."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from tools.ci_shard_schedule import (
    current_costs,
    module_partitions,
    read_shard_json,
    validate_durations,
)

DEFAULT_TARGET = 15 * 60
IDENTITY_FIELDS = {"source", "run", "attempt", "python", "platform", "configuration"}


@dataclass(frozen=True, slots=True)
class ShardPlan:
    """Verified plan with ordered workers, complete inventory and exact run identity."""

    digest: str
    identity: dict[str, str]
    inventory: tuple[str, ...]
    shards: tuple[tuple[str, ...], ...]


def run_identity(config: Path | None) -> dict[str, str]:
    """Bind pytest collection or execution to its source, runner and configuration.

    Parameters
    ----------
    config : Path or None
        Pytest configuration file, if one was discovered.

    Returns
    -------
    dict[str, str]
        Exact CI run identity for the current invocation.
    """
    return {
        "source": os.environ.get("GITHUB_SHA", ""),
        "run": os.environ.get("GITHUB_RUN_ID", "local"),
        "attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "1"),
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "platform": sys.platform,
        "configuration": config_digest(config),
    }


def config_digest(config: Path | None) -> str:
    """Hash pytest configuration with line endings shared across runners.

    Parameters
    ----------
    config : Path or None
        Actual pytest configuration file, if present.

    Returns
    -------
    str
        SHA-256 of the configuration with normalized line endings.
    """
    contents = config.read_bytes() if config else b""
    return hashlib.sha256(contents.replace(b"\r\n", b"\n")).hexdigest()


def _module(node: str) -> str:
    return node.split("::", 1)[0]


def _nodes(value: object) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(node, str) and "::" in node for node in value)
        or value != sorted(set(value))
    ):
        raise ValueError("shard plan needs a nonempty sorted inventory of unique test IDs")
    validate_durations(dict.fromkeys((_module(node) for node in value), 0))
    return tuple(value)


def _plan(digest: str, raw: object) -> ShardPlan:
    if (
        not isinstance(raw, dict)
        or set(raw) != {"format", "identity", "inventory", "shards"}
        or type(raw["format"]) is not int
        or raw["format"] != 1
    ):
        raise ValueError("invalid shard plan format")
    identity = raw["identity"]
    if (
        not isinstance(identity, dict)
        or set(identity) != IDENTITY_FIELDS
        or not all(isinstance(value, str) and value for value in identity.values())
        or re.fullmatch(r"[0-9a-f]{40}", identity["source"]) is None
        or re.fullmatch(r"[0-9a-f]{64}", identity["configuration"]) is None
        or re.fullmatch(r"[0-9]+\.[0-9]+", identity["python"]) is None
    ):
        raise ValueError("invalid shard plan identity")
    inventory = _nodes(raw["inventory"])
    partitions = raw["shards"]
    if not isinstance(partitions, list) or not 1 <= len(partitions) <= 128:
        raise ValueError("invalid shard plan population")
    shards = tuple(_nodes(partition) for partition in partitions)
    if tuple(sorted(node for shard in shards for node in shard)) != inventory:
        raise ValueError("shard plan omitted or duplicated tests")
    modules = [{_module(node) for node in shard} for shard in shards]
    if sum(map(len, modules)) != len(set().union(*modules)):
        raise ValueError("shard plan split a test module")
    return ShardPlan(digest, identity, inventory, shards)


def load_plan(path: Path) -> ShardPlan:
    """Read one immutable plan and prove exactly-once whole-module ownership.

    Parameters
    ----------
    path : Path
        Exact lane plan downloaded from the current planner job.

    Returns
    -------
    ShardPlan
        Bound inventory and the complete indexed worker selections.
    """
    digest, raw = read_shard_json(path)
    return _plan(digest, raw)


def write_plan(
    path: Path,
    identity: dict[str, str],
    nodes: Sequence[str],
    count: int,
    durations: Mapping[str, float],
) -> None:
    """Publish a new lane plan after validating coverage of the real collection.

    Parameters
    ----------
    path : Path
        New plan file; an existing plan cannot be replaced.
    identity : dict[str, str]
        Exact run metadata recorded by the planner's pytest invocation.
    nodes : sequence of str
        Complete test IDs collected under the lane's configuration.
    count : int
        Required worker population.
    durations : mapping of str to float
        Per-module seconds from the last accepted main history.
    """
    shards = module_partitions(nodes, count, durations)
    seal_plan(path, identity, nodes, shards)
    announce_projection(f"Python {identity['python']}", nodes, shards, durations)


def seal_plan(
    path: Path,
    identity: dict[str, str],
    nodes: Sequence[str],
    shards: Sequence[Sequence[str]],
) -> None:
    """Validate and save a planner-owned selection without reassignment.

    Parameters
    ----------
    path : Path
        New plan document.
    identity : dict[str, str]
        Bound run and environment coordinates.
    nodes : sequence of str
        Complete collected inventory for this plan.
    shards : sequence of sequence of str
        Exact ordered selections copied from the planner.
    """
    raw = {
        "format": 1,
        "identity": identity,
        "inventory": sorted(nodes),
        "shards": [list(shard) for shard in shards],
    }
    _plan("", raw)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as destination:
        destination.write(json.dumps(raw, sort_keys=True) + "\n")


def announce_projection(
    lane: str,
    nodes: Sequence[str],
    shards: Sequence[Sequence[str]],
    durations: Mapping[str, float],
) -> None:
    """Report cold placement or projected shard durations and growth advice.

    Parameters
    ----------
    lane : str
        Package interpreter or native lane label.
    nodes : sequence of str
        Full suite inventory.
    shards : sequence of sequence of str
        Ordered worker selections for the current plan.
    durations : mapping of str to float
        Last accepted main JUnit durations.
    """
    modules = sorted({_module(node) for node in nodes})
    costs = current_costs(modules, durations)
    if not costs:
        print(f"Fleet {lane}: cold plan, {len(modules)} modules across {len(shards)} shards")
        return
    loads = [sum(costs[module] for module in {_module(node) for node in shard}) for shard in shards]
    longest = max(loads)
    print(f"Fleet {lane}: projected shard seconds {loads}")
    if longest <= DEFAULT_TARGET:
        return
    dominant = sorted(costs, key=lambda name: (-costs[name], name))[:3]
    suggestion = "no whole-module split can reach the target"
    if costs[dominant[0]] <= DEFAULT_TARGET:
        for count in range(len(shards) + 1, min(128, len(modules)) + 1):
            candidate = module_partitions(modules, count, costs)
            if max(sum(costs[module] for module in shard) for shard in candidate) <= DEFAULT_TARGET:
                suggestion = f"{count} shards would meet the target"
                break
    detail = ", ".join(f"{module} ({costs[module]:.0f}s)" for module in dominant)
    print(
        f"::warning::Fleet {lane} projects {longest:.0f}s against "
        f"a {DEFAULT_TARGET}s advisory target. {suggestion}. Longest modules: {detail}"
    )


def junit_durations(path: Path, selected: Sequence[str]) -> dict[str, float]:
    """Read total per-module seconds from a completed shard's pytest JUnit report.

    Parameters
    ----------
    path : Path
        Bounded xunit1 report retaining each test case's source file.
    selected : sequence of str
        Verified test IDs planned and completed by this shard.

    Returns
    -------
    dict[str, float]
        Finite elapsed seconds for exactly the executed modules.

    Raises
    ------
    ValueError
        If the report is invalid or its test counts disagree with the receipt.
    """
    if path.is_symlink() or not path.is_file():
        raise ValueError("missing ordinary shard JUnit report")
    with path.open("rb") as source:
        content = source.read(16 * 1024 * 1024 + 1)
    if len(content) > 16 * 1024 * 1024 or b"<!DOCTYPE" in content:
        raise ValueError("JUnit report exceeds its byte limit or includes a document type")
    # Imported here rather than at module level: CI loads and checks shard plans with the bare setup
    # interpreter, which has no third-party packages; only reading a JUnit report needs defusedxml.
    from defusedxml.ElementTree import ParseError, fromstring

    try:
        report = fromstring(content.decode("utf-8"), forbid_dtd=True, forbid_external=True)
    except ParseError as error:
        raise ValueError("malformed shard JUnit report") from error
    counts: Counter[str] = Counter()
    durations: dict[str, float] = {}
    for case in report.iter("testcase"):
        module = case.get("file", "").replace("\\", "/")
        if case.find("failure") is not None or case.find("error") is not None:
            raise ValueError("shard JUnit report contains a failed case")
        duration = validate_durations({module: float(case.get("time", "nan"))})[module]
        counts[module] += 1
        durations[module] = durations.get(module, 0.0) + duration
    if counts != Counter(_module(node) for node in selected):
        raise ValueError("shard JUnit case counts differ from executed modules")
    return validate_durations(durations)
