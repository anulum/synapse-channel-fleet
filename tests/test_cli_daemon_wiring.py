# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator CLI
"""Daemon callback, idle wake and export argument wiring."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path

import pytest

from cli_legacy_support import (
    _CapturingDaemon,
)
from synapse_fleet import daemon_lifecycle


async def test_run_daemon_registers_signal_handler_that_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Forward the stop callback and wake an idle daemon without cancellation."""
    handlers = {}

    class FakeLoop:
        """Expose the signal registration contract required by the wiring scenario."""

        def add_signal_handler(self, signum: int, handler: Callable[[], None]) -> None:
            """Capture or reject event-loop callback registration for this test."""
            handlers[signum] = handler

    daemon = _CapturingDaemon()
    with monkeypatch.context() as context:
        context.setattr(asyncio, "get_running_loop", FakeLoop)
        await daemon_lifecycle.run_daemon(daemon, str(tmp_path), once=False)
    assert daemon.state_dir == str(tmp_path)
    assert daemon.sleeper is not None
    await daemon.sleeper(0)
    assert daemon.observed_export_file is None
    assert daemon.observed_source_id is None
    assert daemon.stop is not None
    assert daemon.stop() is False
    next(iter(handlers.values()))()
    await asyncio.wait_for(daemon.sleeper(3600), timeout=0.5)
    assert daemon.stop is not None
    assert daemon.stop() is True


async def test_run_daemon_tolerates_loop_without_signal_support(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Run once when the platform lacks event-loop signal registration."""

    class FakeLoop:
        """Expose the signal registration contract required by the wiring scenario."""

        def add_signal_handler(self, signum: int, handler: Callable[[], None]) -> None:
            """Capture or reject event-loop callback registration for this test."""
            raise NotImplementedError

    monkeypatch.setattr(asyncio, "get_running_loop", FakeLoop)
    daemon = _CapturingDaemon()
    await daemon_lifecycle.run_daemon(daemon, str(tmp_path), once=True)
    assert daemon.observed_export_file is None
    assert daemon.observed_source_id is None
    assert daemon.stop is not None
    assert daemon.stop() is True


async def test_run_daemon_forwards_the_studio_export_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Preserve the paired export destination and stable source identity."""

    class FakeLoop:
        """Expose the signal registration contract required by the wiring scenario."""

        def add_signal_handler(self, signum: int, handler: Callable[[], None]) -> None:
            """Capture or reject event-loop callback registration for this test."""
            raise NotImplementedError

    monkeypatch.setattr(asyncio, "get_running_loop", FakeLoop)
    daemon = _CapturingDaemon()
    export_file = tmp_path / "mirror.json"

    await daemon_lifecycle.run_daemon(
        daemon,
        str(tmp_path),
        once=True,
        export_file=str(export_file),
        source_id="lab",
    )

    assert daemon.observed_export_file == str(export_file)
    assert daemon.observed_source_id == "lab"
    assert daemon.metrics_bind is None
    assert daemon.stop is not None
    assert daemon.stop() is True


async def test_run_daemon_forwards_metrics_bind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Forward optional --metrics-bind address through daemon_lifecycle to SyncDaemon.run."""

    class FakeLoop:
        """Expose the signal registration contract required by the wiring scenario."""

        def add_signal_handler(self, signum: int, handler: Callable[[], None]) -> None:
            """Capture or reject event-loop callback registration for this test."""
            raise NotImplementedError

    monkeypatch.setattr(asyncio, "get_running_loop", FakeLoop)
    daemon = _CapturingDaemon()
    await daemon_lifecycle.run_daemon(
        daemon,
        str(tmp_path),
        once=True,
        metrics_bind="127.0.0.1:9108",
    )
    assert daemon.metrics_bind == "127.0.0.1:9108"
