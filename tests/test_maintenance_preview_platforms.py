# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — public maintenance refusal qualification
"""Refuse invalid public inputs and distinguish unavailable units and exited tunnels."""

from __future__ import annotations

import asyncio
import hashlib
import os
import uuid
from pathlib import Path
from typing import Literal, cast

import pytest

from cli_offline_runtime_support import document, object_map, receipt
from hang_guard import HANG_GUARD_SECONDS
from maintenance_live_support import preview_args
from maintenance_process_support import maintenance_fixture, owned_worker, service_finding
from runtime_type_support import raises_for_invalid_argument
from synapse_fleet.maintenance_preflight import build_maintenance_preview


@pytest.mark.parametrize("value", [float("nan"), float("inf"), -float("inf"), 10**400, True])
def test_preview_refuses_nonfinite_or_boolean_clock_before_state_creation(
    tmp_path: Path,
    value: float,
) -> None:
    """Reject actual malformed caller clocks before reading any config or creating state.

    Parameters
    ----------
    tmp_path : Path
        Fresh owned root whose nonexistent child must remain absent.
    value : float
        Supplied nonfinite or boolean UNIX clock value.
    """
    root = tmp_path / "uncreated"

    def clock() -> float:
        """Return the actual malformed argument admitted by the public caller boundary."""
        return value

    with pytest.raises(ValueError, match="maintenance clock must be finite"):
        build_maintenance_preview(
            root / "current", root / "replacement", root, report=None, clock=clock
        )
    assert not root.exists()


@pytest.mark.parametrize("kind", ["service", "tunnel"])
def test_preview_refuses_conflicting_process_and_unit_before_state_creation(
    tmp_path: Path,
    kind: str,
) -> None:
    """Reject ambiguous dependencies through API and actual CLI argument validation.

    Parameters
    ----------
    tmp_path : Path
        Owned configuration namespace.
    kind : str
        Service or tunnel dependency with conflicting references.
    """
    runtime, config = maintenance_fixture(tmp_path / "conflicting-reference")
    before = config.read_bytes()
    try:
        rollback = runtime.root / "uncreated-rollback"
        with pytest.raises(ValueError, match="choose one " + kind):
            if kind == "service":
                build_maintenance_preview(
                    config,
                    config,
                    rollback,
                    report=None,
                    service_pid=os.getpid(),
                    service_unit="owned-invalid.service",
                )
            else:
                build_maintenance_preview(
                    config,
                    config,
                    rollback,
                    report=None,
                    tunnel_pid=os.getpid(),
                    tunnel_unit="owned-invalid.service",
                )
        args = preview_args(config, rollback)
        args.extend(["--" + kind + "-unit", "owned-invalid.service"])
        if kind == "tunnel":
            args.extend(["--tunnel-pid", str(os.getpid())])
        result = runtime.invoke(args, 2)
        assert result["stdout"] == "" and "not allowed with argument" in str(result["stderr"])
        assert (
            config.read_bytes() == before and not runtime.state.exists() and not rollback.exists()
        )
    finally:
        runtime.close()


def test_preview_refuses_unknown_unit_scope_before_state_creation(tmp_path: Path) -> None:
    """Keep unsupported scope input away from state reads and controller invocation."""
    runtime, config = maintenance_fixture(tmp_path / "invalid-scope")
    try:
        rollback = runtime.root / "uncreated-rollback"
        with raises_for_invalid_argument(
            ValueError, match="unit scope must be user or system", untyped=True
        ):
            build_maintenance_preview(
                config,
                config,
                rollback,
                report=None,
                unit_scope=cast(Literal["user", "system"], "unsupported"),
            )
        result = runtime.invoke([*preview_args(config, rollback), "--unit-scope", "unsupported"], 2)
        assert result["stdout"] == "" and "invalid choice" in str(result["stderr"])
        assert not runtime.state.exists() and not rollback.exists()
    finally:
        runtime.close()


@pytest.mark.parametrize("kind", ["current", "replacement"])
def test_preview_reports_actual_invalid_config_without_rewriting_it(
    tmp_path: Path, kind: str
) -> None:
    """Keep malformed operator files intact and refuse replacement readiness.

    Parameters
    ----------
    tmp_path : Path
        Owned signed configuration namespace and malformed candidate.
    kind : str
        Current or proposed configuration that is malformed.
    """
    runtime, config = maintenance_fixture(tmp_path / "invalid-config")
    try:
        invalid = runtime.root / "malformed.json"
        invalid.write_bytes(b"{")
        current, replacement = (invalid, config) if kind == "current" else (config, invalid)
        rollback = runtime.root / "uncreated-rollback"
        report = build_maintenance_preview(
            current,
            replacement,
            rollback,
            report=None,
            service_pid=os.getpid(),
        )
        assert any(
            f.check == kind + "_config" and f.reason == "config_invalid" for f in report.findings
        )
        assert not report.ready_for_operator and not report.replacement_valid
        args = preview_args(current, rollback)
        args[args.index("--replacement-config") + 1] = str(replacement)
        doc = document(runtime.invoke(args, 1))
        findings = doc["findings"]
        assert isinstance(findings, list)
        assert any(
            object_map(f)["check"] == kind + "_config"
            and object_map(f)["reason"] == "config_invalid"
            for f in findings
        )
        assert doc["ready_for_operator"] is False and invalid.read_bytes() == b"{"
    finally:
        runtime.close()


@pytest.mark.parametrize("scope", ["user", "system"])
def test_preview_observes_nonexistent_unit_without_creating_or_starting_it(
    tmp_path: Path,
    scope: Literal["user", "system"],
) -> None:
    """Treat an unavailable controller or missing service as unproven readiness.

    Parameters
    ----------
    tmp_path : Path
        Owned signed configuration and nonlistening reserved peer endpoint.
    scope : {"user", "system"}
        Actual read-only controller scope queried by the public API and CLI.
    """
    runtime, config = maintenance_fixture(tmp_path / "missing-unit")
    before = hashlib.sha256(config.read_bytes()).hexdigest()
    unit = "synapse-fleet-qualification-" + uuid.uuid4().hex + ".service"
    try:
        rollback = runtime.root / "uncreated-rollback"
        report = build_maintenance_preview(
            config,
            config,
            rollback,
            report=None,
            service_unit=unit,
            unit_scope=scope,
        )
        service = [f for f in report.findings if f.check == "service"]
        assert len(service) == 1
        assert (service[0].state, service[0].reason) in {
            ("unknown", "service_state_unavailable"),
            ("blocked", "service_inactive"),
        }
        args = preview_args(config, rollback)
        position = args.index("--service-pid")
        args[position : position + 2] = ["--service-unit", unit]
        doc = document(runtime.invoke([*args, "--unit-scope", scope], 1))
        assert doc["ready_for_operator"] is False
        assert hashlib.sha256(config.read_bytes()).hexdigest() == before
        receipt(
            runtime.root / "unit-observations.json",
            {
                "scope": scope,
                "unit": unit,
                "state": service[0].state,
                "reason": service[0].reason,
                "registered_CLI_calls": len(runtime.calls),
                "configuration_unchanged": True,
                "standing_services_changed": False,
            },
        )
    finally:
        runtime.close()


async def test_preview_distinguishes_actual_live_and_exited_tunnel(tmp_path: Path) -> None:
    """Preserve a live owned tunnel and deny readiness once that exact process exits."""
    runtime, config = maintenance_fixture(tmp_path / "tunnel-process")
    try:
        rollback = runtime.root / "uncreated-rollback"
        async with owned_worker() as child:
            args = [*preview_args(config, rollback), "--tunnel-pid", str(child.pid)]
            doc = document(runtime.invoke(args, 1))
            findings = doc["findings"]
            assert isinstance(findings, list)
            assert any(
                object_map(f)["check"] == "tunnel" and object_map(f)["reason"] == "service_active"
                for f in findings
            )
            assert child.returncode is None and child.stdin is not None
            child.stdin.write(b"finish\n")
            await child.stdin.drain()
            await asyncio.wait_for(child.communicate(), timeout=HANG_GUARD_SECONDS)
            assert child.returncode == 0
            report = build_maintenance_preview(
                config,
                config,
                rollback,
                report=None,
                service_pid=os.getpid(),
                tunnel_pid=child.pid,
            )
            assert any(
                f.check == "tunnel" and f.reason == "tunnel_disconnected" for f in report.findings
            )
            doc = document(runtime.invoke(args, 1))
            findings = doc["findings"]
            assert isinstance(findings, list)
            assert any(
                object_map(f)["check"] == "tunnel"
                and object_map(f)["reason"] == "tunnel_disconnected"
                for f in findings
            )
            receipt(
                runtime.root / "tunnel-observations.json",
                {
                    "owned_pid": child.pid,
                    "live_preserved": True,
                    "joined": True,
                    "exit_code": child.returncode,
                    "registered_CLI_calls": len(runtime.calls),
                    "tunnel_disconnected": True,
                    "standing_services_changed": False,
                },
            )
    finally:
        runtime.close()


@pytest.mark.parametrize("system_role", ["service", "tunnel"])
def test_preview_observes_system_process_without_mutating_it(
    tmp_path: Path, system_role: str
) -> None:
    """Check kernel visibility independently for the service and tunnel via API and CLI.

    Parameters
    ----------
    tmp_path : Path
        Fresh directory for the preview configuration.
    system_role : str
        Dependency observed using a system PID while the other uses the test process.
    """
    pid = 4 if os.name == "nt" else 1
    alive: bool | None = True
    if os.name == "nt":
        from synapse_fleet.maintenance_process_windows import process_alive

        alive = process_alive(pid)
    else:
        try:
            os.kill(pid, 0)
        except PermissionError:
            alive = None
    assert alive is not False
    expected = (
        ("unknown", "service_state_unavailable") if alive is None else ("ok", "service_active")
    )
    runtime, config = maintenance_fixture(tmp_path / "system-process-observation")
    original = config.read_bytes()
    try:
        rollback = runtime.root / "uncreated-rollback"
        pids = {"service": os.getpid(), "tunnel": os.getpid()}
        pids[system_role] = pid
        report = build_maintenance_preview(
            config,
            config,
            rollback,
            report=None,
            service_pid=pids["service"],
            tunnel_pid=pids["tunnel"],
        )
        assert not report.ready_for_operator
        args = preview_args(config, rollback)
        args[args.index("--service-pid") + 1] = str(pids["service"])
        args.extend(["--tunnel-pid", str(pids["tunnel"])])
        doc = document(runtime.invoke(args, 1))
        findings = doc["findings"]
        assert isinstance(findings, list)
        for role in pids:
            outcome = expected if role == system_role else ("ok", "service_active")
            api = [(f.state, f.reason) for f in report.findings if f.check == role]
            cli = [object_map(item) for item in findings if object_map(item)["check"] == role]
            assert api == [outcome]
            assert [(item["state"], item["reason"]) for item in cli] == [outcome]
        assert doc["ready_for_operator"] is False
        assert config.read_bytes() == original and not runtime.state.exists()
        assert not rollback.exists()
        receipt(runtime.root / "system-process-observation.json", {"pid": pid, "observable": alive})
    finally:
        runtime.close()


def test_preview_refuses_target_unit_without_main_process(tmp_path: Path) -> None:
    """Keep a real non-service target or unavailable controller from proving readiness."""
    runtime, config = maintenance_fixture(tmp_path / "target-unit-observation")
    original = config.read_bytes()
    try:
        rollback = runtime.root / "uncreated-rollback"
        report = build_maintenance_preview(
            config, config, rollback, report=None, service_unit="default.target", unit_scope="user"
        )
        assert service_finding(report) == ("unknown", "service_state_unavailable")
        args = preview_args(config, rollback)
        position = args.index("--service-pid")
        args[position : position + 2] = ["--service-unit", "default.target"]
        doc = document(runtime.invoke([*args, "--unit-scope", "user"], 1))
        findings = doc["findings"]
        assert isinstance(findings, list)
        service = [object_map(item) for item in findings if object_map(item)["check"] == "service"]
        assert len(service) == 1
        assert (service[0]["state"], service[0]["reason"]) == (
            "unknown",
            "service_state_unavailable",
        )
        assert doc["ready_for_operator"] is False
        assert config.read_bytes() == original and not runtime.state.exists()
        assert not rollback.exists()
    finally:
        runtime.close()
