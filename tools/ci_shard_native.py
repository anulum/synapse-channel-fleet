# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — immutable Windows custody lane
"""Replay the native custody groups from a single platform-bound plan."""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from tools.ci_coverage_ledger import write_native_ledger
from tools.ci_shard_plan import (
    announce_projection,
    junit_durations,
    load_plan,
    run_identity,
    seal_plan,
)
from tools.ci_shard_schedule import load_snapshot, read_shard_json, validate_durations

NATIVE_LANE = "windows-3.12"


def plan_native(package: Path, selectors: str, timings: Path, output: Path) -> None:
    """Capture the existing native test groups from real package discovery.

    Parameters
    ----------
    package : Path
        Exact Python 3.12 package plan from the current planner.
    selectors : str
        One group of pytest selection arguments per line in original order.
    timings : Path
        Validated JUnit history carrying the native lane profile, when available.
    output : Path
        New plan for the one native worker, preserving independent pytest sessions.
    """
    discovered = load_plan(package)
    if discovered.identity["python"] != "3.12" or discovered.identity["platform"] != "linux":
        raise ValueError("native planning requires the current Linux Python 3.12 collection")
    groups = [line.split() for line in selectors.splitlines() if line.strip()]
    batches = []
    for group in groups:
        inventory: set[str] = set()
        for selector in group:
            selected = {
                node
                for node in discovered.inventory
                if node == selector or node.startswith((selector + "::", selector + "["))
            }
            if not selected or not selector.startswith("tests/") or selected & inventory:
                raise ValueError(f"unknown or duplicated native selector: {selector}")
            inventory.update(selected)
        batches.append(
            {
                "selectors": group,
                "inventory": sorted({node.split("[", 1)[0] for node in inventory}),
            }
        )
    nodes = [node for batch in batches for node in batch["inventory"]]
    modules = [{node.split("::", 1)[0] for node in batch["inventory"]} for batch in batches]
    if not batches or sum(map(len, modules)) != len(set().union(*modules)):
        raise ValueError("native custody groups must own each selected module once")
    _, profiles = load_snapshot(timings)
    identity = {**discovered.identity, "platform": "win32"}
    raw = {"format": 1, "identity": identity, "batches": batches}
    with output.open("x", encoding="utf-8") as destination:
        destination.write(json.dumps(raw, sort_keys=True) + "\n")
    announce_projection(NATIVE_LANE, nodes, (nodes,), profiles.get(NATIVE_LANE, {}))


@dataclass(frozen=True, slots=True)
class NativeGroup:
    """Validated selectors and test functions for one independent pytest session."""

    selectors: list[str]
    inventory: list[str]


def _native_groups(path: Path, identity: dict[str, str]) -> list[NativeGroup]:
    """Read the sealed platform-bound native plan before acting on selectors."""
    _, raw = read_shard_json(path)
    if (
        not isinstance(raw, dict)
        or set(raw) != {"format", "identity", "batches"}
        or type(raw["format"]) is not int
        or raw["format"] != 1
        or raw["identity"] != identity
        or not isinstance(raw["batches"], list)
        or not raw["batches"]
    ):
        raise ValueError("native plan has invalid format, inventory or runner identity")
    groups: list[NativeGroup] = []
    owned: set[str] = set()
    for batch in raw["batches"]:
        if (
            not isinstance(batch, dict)
            or set(batch) != {"selectors", "inventory"}
            or not isinstance(batch["selectors"], list)
            or not batch["selectors"]
            or not all(
                isinstance(selector, str)
                and selector.startswith("tests/")
                and selector == selector.strip()
                and len(selector.splitlines()) == 1
                for selector in batch["selectors"]
            )
            or not isinstance(batch["inventory"], list)
            or not all(isinstance(node, str) for node in batch["inventory"])
        ):
            raise ValueError("invalid native replay group")
        selectors = cast("list[str]", batch["selectors"])
        inventory = cast("list[str]", batch["inventory"])
        validate_durations(dict.fromkeys((selector.split("::", 1)[0] for selector in selectors), 0))
        modules = {node.split("::", 1)[0] for node in inventory}
        if modules & owned:
            raise ValueError("duplicate module in native replay groups")
        owned.update(modules)
        groups.append(NativeGroup(selectors, inventory))
    return groups


def prepare_native(path: Path, config: Path, output: Path) -> None:
    """Write one pytest argument file per native group in planner order.

    Parameters
    ----------
    path : Path
        Immutable native plan from the current run's planner.
    config : Path
        Exact pytest project configuration used to bind and run each group.
    output : Path
        New directory for the batches, argument files and execution evidence.
    """
    identity = run_identity(config)
    groups = _native_groups(path, identity)
    output.mkdir(parents=True)
    argument_files = []
    for index, group in enumerate(groups):
        plan = output / f"batch-{index}.json"
        seal_plan(plan, identity, group.inventory, (group.inventory,))
        args = output / f"batch-{index}.args"
        arguments = [
            f"--rcfile={config.resolve()}",
            f"--data-file={(output / '.coverage').resolve()}",
            f"--context={load_plan(plan).digest}",
            "-m",
            "pytest",
            "-q",
            "-c",
            str(config),
            "-p",
            "tools.pytest_shard",
            "--ci-shard-native-batch",
            "--ci-shard-index=0",
            "--ci-shard-count=1",
            f"--ci-shard-plan={plan}",
            f"--ci-shard-output={output / f'receipt-{index}.json'}",
            f"--junitxml={output / f'junit-{index}.xml'}",
            "-o",
            "junit_family=xunit1",
            "-o",
            "junit_duration_report=total",
            "--",
            *group.selectors,
        ]
        args.write_text("\n".join(arguments) + "\n", encoding="utf-8", newline="\n")
        argument_files.append(args.as_posix())
    (output / "arguments.txt").write_text(
        "\n".join(argument_files) + "\n", encoding="utf-8", newline="\n"
    )


def verify_native(path: Path, config: Path, output: Path) -> None:
    """Publish separate native coverage and timings after verifying every group.

    Parameters
    ----------
    path : Path
        Immutable native plan from the current run's planner.
    config : Path
        Exact pytest project configuration bound to the plan.
    output : Path
        Existing directory containing the plans, execution receipts and JUnit.
    """
    identity = run_identity(config)
    groups = _native_groups(path, identity)
    contexts: set[str] = set()
    observations: dict[str, float] = {}
    for index, group in enumerate(groups):
        xml = output / f"junit-{index}.xml"
        receipt = output / f"receipt-{index}.json"
        plan = load_plan(output / f"batch-{index}.json")
        if plan.identity != identity or list(plan.inventory) != group.inventory:
            raise ValueError("native batch differs from the lane plan")
        _, witnessed = read_shard_json(receipt)
        if not isinstance(witnessed, dict):
            raise ValueError("executed native inventory differs from its planned test functions")
        selected = witnessed.get("selected")
        if (
            not isinstance(selected, list)
            or not all(isinstance(node, str) for node in selected)
            or sorted({node.split("[", 1)[0] for node in selected}) != group.inventory
        ):
            raise ValueError("executed native inventory differs from its planned test functions")
        if (
            witnessed.get("success") is not True
            or witnessed.get("completed") != selected
            or witnessed.get("plan") != plan.digest
        ):
            raise ValueError("native execution receipt does not confirm the batch plan")
        observations.update(junit_durations(xml, selected))
        # This isolated test group exercises the console test helper alone.
        # Its receipt and JUnit remain mandatory even without a Fleet import.
        if group.selectors != ["tests/test_native_console_process_platforms.py"]:
            contexts.add(plan.digest)
    write_native_ledger(output, config, identity, contexts)
    history = {"format": 1, "interpreters": {NATIVE_LANE: observations}}
    with (output / "timings.json").open("x", encoding="utf-8") as destination:
        destination.write(json.dumps(history, sort_keys=True) + "\n")


def main() -> int:
    """Plan, prepare, or verify the native lane through its CI command.

    Returns
    -------
    int
        Zero on success, or one when planning or verification failed.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    planner = commands.add_parser("plan")
    planner.add_argument("--package", required=True, type=Path)
    planner.add_argument("--timings", required=True, type=Path)
    planner.add_argument("--output", required=True, type=Path)
    for name in ("prepare", "verify"):
        command = commands.add_parser(name)
        command.add_argument("--plan", required=True, type=Path)
        command.add_argument("--config", required=True, type=Path)
        command.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.command == "plan":
            plan_native(
                args.package, os.environ.get("NATIVE_CUSTODY", ""), args.timings, args.output
            )
        elif args.command == "prepare":
            prepare_native(args.plan, args.config, args.output)
        else:
            verify_native(args.plan, args.config, args.output)
    except (OSError, ValueError) as error:
        print(f"Native custody refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
