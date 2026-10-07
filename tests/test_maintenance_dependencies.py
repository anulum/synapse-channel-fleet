# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — read-only service and tunnel state boundary
"""Check systemd output and process failures without altering a real unit."""

from __future__ import annotations

import os
import subprocess

import pytest

from synapse_fleet import maintenance_dependencies as dependencies


def test_systemd_state_requires_active_unit_and_running_main_pid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Accept only a running named unit and preserve user-manager scope."""
    commands: list[list[str]] = []

    def show(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, "ActiveState=active\nMainPID=42\n", "")

    monkeypatch.setattr(subprocess, "run", show)
    finding = dependencies._dependency_finding(
        "service", pid=None, unit="synapse-fleet.service", scope="user", now=1.0
    )
    assert (finding.state, finding.reason) == ("ok", "service_active")
    assert commands == [
        [
            "systemctl",
            "--user",
            "show",
            "synapse-fleet.service",
            "--property=ActiveState",
            "--property=MainPID",
        ]
    ]

    def inactive(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 0, "ActiveState=inactive\nMainPID=0\n", "")

    monkeypatch.setattr(subprocess, "run", inactive)
    disconnected = dependencies._dependency_finding(
        "tunnel", pid=None, unit="fleet-tunnel.service", scope="system", now=1.0
    )
    assert (disconnected.state, disconnected.reason) == ("blocked", "tunnel_disconnected")


def test_systemd_and_process_failures_remain_unavailable_or_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Treat malformed responses, timeouts and invalid ids as failed evidence."""
    for output, code in (
        ("ActiveState=active\n", 0),
        ("ActiveState=active\nMainPID=no\n", 0),
        ("", 1),
    ):

        def reply(
            command: list[str], *, _output: str = output, _code: int = code, **_: object
        ) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(command, _code, _output, "")

        monkeypatch.setattr(
            subprocess,
            "run",
            reply,
        )
        finding = dependencies._dependency_finding(
            "service", pid=None, unit="fleet.service", scope="system", now=1.0
        )
        assert (finding.state, finding.reason) == ("unknown", "service_state_unavailable")

    def timeout(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(command, 5)

    monkeypatch.setattr(subprocess, "run", timeout)
    timed_out = dependencies._dependency_finding(
        "service", pid=None, unit="fleet.service", scope="system", now=1.0
    )
    assert timed_out.reason == "service_state_unavailable"
    invalid = dependencies._dependency_finding("service", pid=0, unit=None, scope="system", now=1.0)
    assert invalid.reason == "invalid_process_reference"
    missing = dependencies._dependency_finding(
        "service", pid=None, unit=None, scope="system", now=1.0
    )
    assert missing.reason == "service_state_unavailable"

    def forbidden(_pid: int, _signal: int) -> None:
        raise PermissionError

    if os.name != "nt":
        monkeypatch.setattr(os, "kill", forbidden)
        permission_limited = dependencies._dependency_finding(
            "service", pid=123, unit=None, scope="system", now=1.0
        )
        assert (permission_limited.state, permission_limited.reason) == (
            "unknown",
            "service_state_unavailable",
        )
