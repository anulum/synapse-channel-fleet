# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual indexed pytest collection and completion receipts
"""Record full discovery and actual outcomes for a complete Fleet CI shard."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import cast

import pytest
from tools.ci_shard_plan import ShardPlan, load_plan, run_identity, write_plan
from tools.ci_shard_schedule import load_snapshot


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register the complete indexed runner profile.

    Parameters
    ----------
    parser : pytest.Parser
        Active pytest command parser receiving the planning and execution options.
    """
    group = parser.getgroup("fleet-ci-shards")
    for name in ("index", "count"):
        group.addoption("--ci-shard-" + name, type=int)
    for name in ("output", "timings", "plan"):
        group.addoption("--ci-shard-" + name, type=Path)
    group.addoption("--ci-shard-native-batch", action="store_true")


def pytest_configure(config: pytest.Config) -> None:
    """Use real collection to plan a lane or execute one preplanned shard.

    Parameters
    ----------
    config : pytest.Config
        Active pytest invocation with optional complete shard coordinates.

    Raises
    ------
    pytest.UsageError
        If activation is partial, the run is unbound or its immutable input is invalid.
    """
    index = cast("int | None", config.getoption("ci_shard_index"))
    count = cast("int | None", config.getoption("ci_shard_count"))
    output = cast("Path | None", config.getoption("ci_shard_output"))
    timings = cast("Path | None", config.getoption("ci_shard_timings"))
    path = cast("Path | None", config.getoption("ci_shard_plan"))
    native = bool(config.getoption("ci_shard_native_batch"))
    if not native and (index, count, output, timings, path) == (None, None, None, None, None):
        return
    identity = run_identity(config.inipath)
    if (
        count is None
        or not 1 <= count <= 128
        or path is None
        or re.fullmatch(r"[0-9a-f]{40}", identity["source"]) is None
    ):
        raise pytest.UsageError("complete shards require all options and an exact source SHA")
    if (
        config.getoption("collectonly")
        and not native
        and index is None
        and output is None
        and timings is not None
    ):
        try:
            _, profiles = load_snapshot(timings)
        except (OSError, ValueError) as error:
            raise pytest.UsageError(f"invalid shared timing input: {error}") from error
        config.pluginmanager.register(
            PlanningCollection(path, identity, count, profiles.get(identity["python"], {}))
        )
        return
    if (
        index is None
        or not 0 <= index < count
        or output is None
        or timings is not None
        or (native and count != 1)
    ):
        raise pytest.UsageError("complete shards require all options and valid worker coordinates")
    try:
        plan = load_plan(path)
        if len(plan.shards) != count or plan.identity != identity:
            raise ValueError("matrix population or run identity differs")
    except (OSError, ValueError) as error:
        raise pytest.UsageError(f"invalid shared shard plan: {error}") from error
    config.pluginmanager.register(ShardExecution(config, index, output, plan, native=native))


class PlanningCollection:
    """Publish a single immutable plan after successful collect-only discovery."""

    def __init__(
        self, path: Path, identity: dict[str, str], count: int, durations: dict[str, float]
    ) -> None:
        self.path, self.identity, self.count, self.durations = path, identity, count, durations

    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        """Persist the complete selection only after successful pytest discovery.

        Parameters
        ----------
        session : pytest.Session
            Collection session with the actual discovered test items.
        exitstatus : int
            Original collection status.
        """
        if exitstatus == 0:
            try:
                write_plan(
                    self.path,
                    self.identity,
                    [item.nodeid for item in session.items],
                    self.count,
                    self.durations,
                )
            except (OSError, ValueError) as error:
                raise pytest.UsageError(f"cannot publish shard plan: {error}") from error


class ShardExecution:
    """Retain complete collection and teardown observations for one indexed worker.

    Parameters
    ----------
    config : pytest.Config
        Active invocation and its actual pytest configuration path.
    index : int
        Zero-based worker index in the plan.
    output : Path
        Receipt destination for successful or unsuccessful execution.
    plan : ShardPlan
        Authoritative run identity, complete inventory and per-worker selection.
    native : bool
        Expand only the variants of the planned test functions on Windows.
    """

    def __init__(
        self,
        config: pytest.Config,
        index: int,
        output: Path,
        plan: ShardPlan,
        *,
        native: bool,
    ) -> None:
        self.config, self.index, self.output, self.plan = config, index, output, plan
        self.native = native
        self.inventory: list[str] = []
        self.selected: list[str] = []
        self.completed: set[str] = set()
        self.called: set[str] = set()
        self.skipped: set[str] = set()
        self.failed = False

    @pytest.hookimpl(trylast=True)
    def pytest_collection_modifyitems(self, items: list[pytest.Item]) -> None:
        """Select whole modules while preserving pytest's execution order.

        Parameters
        ----------
        items : list of pytest.Item
            Actual complete collection, reduced in place to this worker's modules.

        Raises
        ------
        pytest.UsageError
            If the actual collection has drifted from the planner's inventory.
        """
        self.inventory = sorted(item.nodeid for item in items)
        planned_inventory = (
            tuple(sorted({node.split("[", 1)[0] for node in self.inventory}))
            if self.native
            else tuple(self.inventory)
        )
        if planned_inventory != self.plan.inventory or len(set(self.inventory)) != len(
            self.inventory
        ):
            raise pytest.UsageError("actual pytest collection differs from the shared shard plan")
        self.selected = self.inventory if self.native else list(self.plan.shards[self.index])
        chosen = set(self.selected)
        deselected = [item for item in items if item.nodeid not in chosen]
        items[:] = [item for item in items if item.nodeid in chosen]
        self.config.hook.pytest_deselected(items=deselected)

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        """Observe actual setup, call and teardown results.

        Parameters
        ----------
        report : pytest.TestReport
            Actual phase outcome.
        """
        self.failed = self.failed or report.failed
        if report.when == "call":
            self.called.add(report.nodeid)
        if report.skipped:
            self.skipped.add(report.nodeid)
        if report.when == "teardown":
            self.completed.add(report.nodeid)

    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        """Record actual completion and refuse a premature successful exit.

        Parameters
        ----------
        session : pytest.Session
            Finishing invocation, whose successful status becomes failure if incomplete.
        exitstatus : int
            Original pytest status before complete-execution validation.
        """
        success = (
            exitstatus == 0
            and not self.failed
            and bool(self.selected)
            and self.completed == set(self.selected)
        )
        if exitstatus == 0 and not success:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
        record = {
            "format": 2,
            **self.plan.identity,
            "index": self.index,
            "count": len(self.plan.shards),
            "plan": self.plan.digest,
            "inventory": self.inventory,
            "selected": self.selected,
            "completed": sorted(self.completed),
            "called": sorted(self.called),
            "skipped": sorted(self.skipped),
            "success": success,
            "status": int(session.exitstatus),
        }
        self.output.parent.mkdir(parents=True, exist_ok=True)
        self.output.write_text(json.dumps(record, sort_keys=True) + "\n", encoding="utf-8")
