# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — owned maintenance process qualification
"""Own one finite interactive child and preserve real maintenance observations."""

from __future__ import annotations

import asyncio
import contextlib
import os
import subprocess
import sys
from collections.abc import AsyncIterator
from pathlib import Path

from cli_offline_runtime_support import Runtime, config_fixture, prepare_root
from hang_guard import HANG_GUARD_SECONDS
from licence_test_support import write_licence_material
from synapse_fleet.maintenance_preflight import build_maintenance_preview
from synapse_fleet.maintenance_report import MaintenanceReport


def maintenance_fixture(root: Path) -> tuple[Runtime, Path]:
    """Bind real maintenance inputs to a reserved, nonlistening owned endpoint."""
    runtime = prepare_root(root)
    material = write_licence_material(root, hub_limit=2)
    config = config_fixture(runtime, material.licence_path, material.trust_path)
    return runtime, config


def service_finding(report: MaintenanceReport) -> tuple[str, str]:
    """Require the public report's sole service finding before asserting its state."""
    findings = [item for item in report.findings if item.check == "service"]
    assert len(findings) == 1
    return findings[0].state, findings[0].reason


def preview(config: Path, pid: int, *, capped_until: float | None = None) -> MaintenanceReport:
    """Use the real public preview against isolated owned configuration and state."""
    return build_maintenance_preview(
        config,
        config,
        config.parent / "unused-owned-rollback",
        report=None,
        service_pid=pid,
        capped_until=capped_until,
    )


@contextlib.asynccontextmanager
async def owned_worker() -> AsyncIterator[asyncio.subprocess.Process]:
    """Join one actual child through its pipe and bound every cleanup operation."""
    child = await asyncio.create_subprocess_exec(
        sys.executable,
        "-u",
        "-c",
        "import sys;print('READY',flush=True);sys.stdin.readline();print('DONE',flush=True)",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        assert child.stdout is not None
        ready = await asyncio.wait_for(child.stdout.readline(), timeout=HANG_GUARD_SECONDS)
        assert ready.splitlines() == [b"READY"]
        yield child
    finally:
        if child.returncode is None:
            assert child.stdin is not None
            child.stdin.write(b"finish\n")
            await child.stdin.drain()
            try:
                await asyncio.wait_for(child.communicate(), timeout=5)
            except TimeoutError:
                if os.name == "nt":
                    result = subprocess.run(
                        ["taskkill.exe", "/PID", str(child.pid), "/T", "/F"],
                        text=True,
                        capture_output=True,
                        timeout=HANG_GUARD_SECONDS,
                        check=False,
                    )
                    assert result.returncode == 0
                else:
                    child.kill()
                await asyncio.wait_for(child.communicate(), timeout=HANG_GUARD_SECONDS)
        assert child.returncode is not None
