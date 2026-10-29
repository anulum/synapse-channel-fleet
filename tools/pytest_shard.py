# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual indexed pytest collection and completion receipts
"""Record full discovery and actual outcomes for a complete Fleet CI shard."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import cast

import pytest
from tools.ci_shard_schedule import load_snapshot, module_partitions


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register the complete indexed runner profile.

    Parameters
    ----------
    parser : pytest.Parser
        Active pytest command parser receiving the four shard options.
    """
    group = parser.getgroup("fleet-ci-shards")
    for name in ("index", "count"):
        group.addoption("--ci-shard-" + name, type=int)
    for name in ("output", "timings"):
        group.addoption("--ci-shard-" + name, type=Path)


def pytest_configure(config: pytest.Config) -> None:
    """Refuse partial profiles and malformed history before test execution.

    Parameters
    ----------
    config : pytest.Config
        Active pytest invocation with optional complete shard coordinates.

    Raises
    ------
    pytest.UsageError
        If activation is partial, the source is not exact or timing input is invalid.
    """
    index = cast("int | None", config.getoption("ci_shard_index"))
    count = cast("int | None", config.getoption("ci_shard_count"))
    output = cast("Path | None", config.getoption("ci_shard_output"))
    timings = cast("Path | None", config.getoption("ci_shard_timings"))
    if (index, count, output, timings) == (None, None, None, None):
        return
    if (
        index is None
        or count is None
        or output is None
        or timings is None
        or not 1 <= count <= 128
        or not 0 <= index < count
        or re.fullmatch(r"[0-9a-f]{40}", os.environ.get("GITHUB_SHA", "")) is None
    ):
        raise pytest.UsageError("complete shards require all options and an exact source SHA")
    try:
        snapshot, profiles = load_snapshot(timings)
        durations = profiles.get(f"{sys.version_info.major}.{sys.version_info.minor}", {})
    except (OSError, ValueError) as error:
        raise pytest.UsageError(f"invalid shared timing input: {error}") from error
    config.pluginmanager.register(ShardExecution(config, index, count, output, snapshot, durations))


class ShardExecution:
    """Retain complete collection and teardown observations for one indexed worker.

    Parameters
    ----------
    config : pytest.Config
        Active invocation and its actual pytest configuration path.
    index, count : int
        Zero-based worker index and complete worker population.
    output : Path
        Receipt destination for successful or unsuccessful execution.
    snapshot : str
        SHA-256 of the shared immutable timing input.
    durations : dict[str, float]
        Validated historical module costs in seconds for this interpreter.
    """

    def __init__(
        self,
        config: pytest.Config,
        index: int,
        count: int,
        output: Path,
        snapshot: str,
        durations: dict[str, float],
    ) -> None:
        self.config, self.index, self.count = config, index, count
        self.output, self.snapshot, self.durations = output, snapshot, durations
        self.inventory: list[str] = []
        self.selected: list[str] = []
        self.completed: set[str] = set()
        self.called: set[str] = set()
        self.skipped: set[str] = set()
        self.observed: dict[str, float] = {}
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
            On duplicate collection identities or an empty worker selection.
        """
        self.inventory = sorted(item.nodeid for item in items)
        try:
            self.selected = list(
                module_partitions(self.inventory, self.count, self.durations)[self.index]
            )
        except ValueError as error:
            raise pytest.UsageError(str(error)) from error
        if not self.selected:
            raise pytest.UsageError("indexed worker has no tests")
        chosen = set(self.selected)
        deselected = [item for item in items if item.nodeid not in chosen]
        items[:] = [item for item in items if item.nodeid in chosen]
        self.config.hook.pytest_deselected(items=deselected)

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        """Observe actual setup, call and teardown results and elapsed durations.

        Parameters
        ----------
        report : pytest.TestReport
            Actual phase outcome and elapsed duration in seconds.
        """
        module = report.nodeid.split("::", 1)[0]
        self.observed[module] = self.observed.get(module, 0.0) + report.duration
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
        configuration = self.config.inipath.read_bytes() if self.config.inipath else b""
        record = {
            "format": 1,
            "source": os.environ["GITHUB_SHA"],
            "run": os.environ.get("GITHUB_RUN_ID", "local"),
            "attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "1"),
            "python": f"{sys.version_info.major}.{sys.version_info.minor}",
            "platform": sys.platform,
            "configuration": hashlib.sha256(configuration).hexdigest(),
            "index": self.index,
            "count": self.count,
            "snapshot": self.snapshot,
            "inventory": self.inventory,
            "selected": self.selected,
            "completed": sorted(self.completed),
            "called": sorted(self.called),
            "skipped": sorted(self.skipped),
            "durations": self.observed,
            "success": success,
            "status": int(session.exitstatus),
        }
        self.output.parent.mkdir(parents=True, exist_ok=True)
        self.output.write_text(json.dumps(record, sort_keys=True) + "\n", encoding="utf-8")
