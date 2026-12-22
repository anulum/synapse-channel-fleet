# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual maintenance process liveness parity
"""Distinguish owned live and exited PIDs through public preview and CLI entry points."""

from __future__ import annotations

import asyncio
import hashlib
import os
import time
from pathlib import Path
from typing import Literal, cast

import pytest

from cli_offline_runtime_support import document, object_map, receipt
from hang_guard import HANG_GUARD_SECONDS
from maintenance_process_support import maintenance_fixture, owned_worker, preview, service_finding
from runtime_type_support import raises_for_invalid_argument
from synapse_fleet.maintenance_preflight import build_maintenance_preview
from synapse_fleet.maintenance_process_windows import process_alive
from synapse_fleet.maintenance_recovery import verify_maintenance_recovery


async def test_public_maintenance_observes_owned_process_without_signalling(tmp_path: Path) -> None:
    """Preserve a live worker and report its actual completed PID as inactive."""
    runtime, config = maintenance_fixture(tmp_path / "maintenance-process")
    observations: list[dict[str, object]] = []
    try:
        async with owned_worker() as child:
            assert child.returncode is None
            assert service_finding(preview(config, child.pid)) == ("ok", "service_active")
            args = [
                "maintenance",
                "preview",
                "--config",
                str(config),
                "--replacement-config",
                str(config),
                "--rollback-state-dir",
                str(runtime.root / "unused-owned-rollback"),
                "--service-pid",
                str(child.pid),
                "--json",
            ]
            report = document(runtime.invoke(args, 1))
            findings = report["findings"]
            assert isinstance(findings, list)
            service = [
                object_map(item) for item in findings if object_map(item)["check"] == "service"
            ]
            assert len(service) == 1 and service[0]["reason"] == "service_active"
            assert child.returncode is None
            assert child.stdin is not None
            child.stdin.write(b"finish\n")
            await child.stdin.drain()
            stdout, stderr = await asyncio.wait_for(child.communicate(), timeout=HANG_GUARD_SECONDS)
            assert child.returncode == 0 and stdout.splitlines() == [b"DONE"] and stderr == b""
            assert service_finding(preview(config, child.pid)) == ("blocked", "service_inactive")
            stopped = document(runtime.invoke(args, 1))
            stopped_findings = stopped["findings"]
            assert isinstance(stopped_findings, list)
            assert any(
                object_map(item)["check"] == "service"
                and object_map(item)["reason"] == "service_inactive"
                for item in stopped_findings
            )
            assert service_finding(preview(config, child.pid, capped_until=time.time() - 1)) == (
                "blocked",
                "inactive_capped_test",
            )
            observations.append(
                {
                    "owned_pid": child.pid,
                    "live_preserved": True,
                    "joined": True,
                    "exit_code": child.returncode,
                    "completed_classified_inactive": True,
                }
            )
        receipt(
            runtime.root / "process-observations.json",
            {
                "observations": observations,
                "registered_CLI_calls": len(runtime.calls),
                "standing_services_changed": False,
                "hubs_started": 0,
            },
        )
    finally:
        runtime.close()


def test_public_maintenance_refuses_invalid_pid_and_unsupported_native_api(tmp_path: Path) -> None:
    """Refuse invalid PID inputs without querying a process group or wrapping huge integers."""
    runtime, config = maintenance_fixture(tmp_path / "maintenance-invalid")
    try:
        for pid in (0, -1, True, 1 << 64):
            assert service_finding(preview(config, pid)) == ("blocked", "invalid_process_reference")
            with pytest.raises(ValueError, match="positive Windows DWORD"):
                process_alive(pid)
        if os.name != "nt":
            with pytest.raises(OSError, match="native Windows process observation is unavailable"):
                process_alive(os.getpid())
        else:
            assert process_alive(0xFFFFFFFF) is False
        receipt(
            runtime.root / "process-control-observations.json",
            {
                "invalid_PID_cases": 4,
                "invalid_references_blocked": True,
                "native_boundary_checked": True,
                "standing_services_changed": False,
            },
        )
    finally:
        runtime.close()


@pytest.mark.parametrize("kind", ["service", "tunnel"])
@pytest.mark.parametrize(
    "unit",
    [
        "",
        "dbu?.service",
        "fleet@*.service",
        "worker[12].service",
        "fleet@.service",
        "123",
        "dir/name.service",
    ],
)
def test_public_maintenance_rejects_ambiguous_unit_without_mutating_config(
    tmp_path: Path, kind: str, unit: str
) -> None:
    """Classify a missing or ambiguous unit reference as invalid through API and CLI.

    Parameters
    ----------
    tmp_path : Path
        Owned signed configuration and reserved nonlistening peer endpoint.
    kind : str
        Service or tunnel dependency.
    unit : str
        An empty name, a pattern or a numeric selector.
    """
    runtime, config = maintenance_fixture(tmp_path / "maintenance-invalid-unit")
    before = hashlib.sha256(config.read_bytes()).hexdigest()
    try:
        rollback = runtime.root / "unused-owned-rollback"
        if kind == "service":
            report = build_maintenance_preview(
                config, config, rollback, report=None, service_unit=unit
            )
        else:
            report = build_maintenance_preview(
                config, config, rollback, report=None, service_pid=os.getpid(), tunnel_unit=unit
            )
        items = [item for item in report.findings if item.check == kind]
        assert len(items) == 1
        assert (items[0].state, items[0].reason) == ("blocked", "invalid_process_reference")
        args = [
            "maintenance",
            "preview",
            "--config",
            str(config),
            "--replacement-config",
            str(config),
            "--rollback-state-dir",
            str(rollback),
            "--" + kind + "-unit",
            unit,
            "--json",
        ]
        if kind == "tunnel":
            args.extend(["--service-pid", str(os.getpid())])
        document_value = document(runtime.invoke(args, 1))
        values = document_value["findings"]
        assert isinstance(values, list)
        findings = [object_map(item) for item in values if object_map(item)["check"] == kind]
        assert len(findings) == 1
        assert findings[0]["state"] == "blocked"
        assert findings[0]["reason"] == "invalid_process_reference"
        assert hashlib.sha256(config.read_bytes()).hexdigest() == before
        receipt(
            runtime.root / "invalid-unit-observations.json",
            {
                "kind": kind,
                "API_and_registered_CLI_invalid_reference": True,
                "configuration_unchanged": True,
                "registered_CLI_calls": len(runtime.calls),
                "standing_services_changed": False,
                "hubs_started": 0,
            },
        )
    finally:
        runtime.close()


def test_recovery_rejects_ambiguous_dependencies_before_reading_baseline(tmp_path: Path) -> None:
    """Reject conflicting process selectors and unsupported scopes before opening any file."""
    config = tmp_path / "absent.json"
    baseline = tmp_path / "absent-baseline.json"
    rollback = tmp_path / "absent-state"
    with pytest.raises(ValueError, match="choose one service"):
        verify_maintenance_recovery(
            config,
            baseline,
            rollback,
            report=None,
            service_pid=os.getpid(),
            service_unit="fleet.service",
        )
    with pytest.raises(ValueError, match="choose one tunnel"):
        verify_maintenance_recovery(
            config,
            baseline,
            rollback,
            report=None,
            tunnel_pid=os.getpid(),
            tunnel_unit="fleet-tunnel.service",
        )
    with raises_for_invalid_argument(
        ValueError, match="unit scope must be user or system", untyped=True
    ):
        verify_maintenance_recovery(
            config,
            baseline,
            rollback,
            report=None,
            unit_scope=cast(Literal["user", "system"], "unsupported"),
        )
    assert not list(tmp_path.iterdir())


def test_preview_accepts_literal_instance_unit_names(tmp_path: Path) -> None:
    """Pass an escaped instance name to the controller and preserve the supplied configuration."""
    runtime, config = maintenance_fixture(tmp_path / "instance")
    before = config.read_bytes()
    try:
        report = build_maintenance_preview(
            config,
            config,
            runtime.root / "absent-rollback",
            report=None,
            service_unit=r"fleet-maintenance-test@hub\x2db.service",
        )
        assert service_finding(report) in {
            ("unknown", "service_state_unavailable"),
            ("blocked", "service_inactive"),
        }
        assert config.read_bytes() == before
    finally:
        runtime.close()
