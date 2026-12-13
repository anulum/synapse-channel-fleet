# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — read-only service dependency checks
"""Read service and tunnel process state without changing them.

The subprocess import only supports a fixed read-only systemctl command.
"""

from __future__ import annotations

import math
import os
import re
import subprocess  # nosec B404
from typing import Literal

from synapse_fleet.maintenance_report import MaintenanceFinding


def _validate_dependency_options(
    *,
    service_pid: int | None,
    service_unit: str | None,
    tunnel_pid: int | None,
    tunnel_unit: str | None,
    unit_scope: Literal["user", "system"],
) -> None:
    """Reject ambiguous dependencies before preview or verification reads any state."""
    if service_pid is not None and service_unit is not None:
        raise ValueError("choose one service process or systemd unit")
    if tunnel_pid is not None and tunnel_unit is not None:
        raise ValueError("choose one tunnel process or systemd unit")
    if unit_scope not in ("user", "system"):
        raise ValueError("unit scope must be user or system")


def _process_state(pid: int) -> bool | None:
    """Check whether the kernel still has one exact positive process id."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("process id must be positive")
    try:
        if os.name == "nt":
            from synapse_fleet.maintenance_process_windows import process_alive

            return process_alive(pid)
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OverflowError:
        raise ValueError("process id exceeds the operating system range") from None
    except OSError:
        # Only a missing PID proves inactivity. Permission and other OS errors are inconclusive.
        return None
    return True


def _unit_state(unit: str, scope: Literal["user", "system"]) -> bool | None:
    """Read a systemd unit's active state without starting or stopping it."""
    # systemctl show also accepts glob patterns, paths and numeric job identifiers.
    if (
        unit.startswith("-")
        or unit.isdecimal()
        or re.fullmatch(r"[^@]*@(?:\.[^.]+)?", unit)
        or not re.fullmatch(r"(?:[a-zA-Z0-9:_.@-]|\\x[0-9a-fA-F]{2})+", unit)
    ):
        raise ValueError("service unit must be one exact systemd unit name")
    command = ["systemctl"]
    if scope == "user":
        command.append("--user")
    command.extend(["show", unit, "--property=ActiveState", "--property=MainPID"])
    try:
        # Fixed systemctl executable, validated single unit argument, no shell.
        completed = subprocess.run(  # nosec B603
            command, capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    fields = dict(line.split("=", 1) for line in completed.stdout.splitlines() if "=" in line)
    active = fields.get("ActiveState")
    pid = fields.get("MainPID")
    if active is None or pid is None or not pid.isdecimal():
        return None
    return active == "active" and int(pid) > 0


def _dependency_finding(
    kind: str,
    *,
    pid: int | None,
    unit: str | None,
    scope: Literal["user", "system"],
    now: float,
    capped_until: float | None = None,
) -> MaintenanceFinding:
    """Distinguish live, unknown, and explicitly bounded inactive service states."""
    try:
        alive = (
            _process_state(pid)
            if pid is not None
            else _unit_state(unit, scope)
            if unit is not None
            else None
        )
    except ValueError:
        return MaintenanceFinding(kind, "blocked", "invalid_process_reference")
    if alive is None:
        return MaintenanceFinding(kind, "unknown", "service_state_unavailable")
    if alive:
        return MaintenanceFinding(kind, "ok", "service_active")
    if kind == "tunnel":
        return MaintenanceFinding(kind, "blocked", "tunnel_disconnected")
    if capped_until is not None and math.isfinite(capped_until) and now >= capped_until:
        return MaintenanceFinding(kind, "blocked", "inactive_capped_test")
    return MaintenanceFinding(kind, "blocked", "service_inactive")
