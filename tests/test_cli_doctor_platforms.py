# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real offline operator workflow process
"""Exercise real doctor refusal and diagnostic workflows on the current operating system."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from cli_offline_runtime_support import object_map
from hang_guard import HANG_GUARD_SECONDS
from licence_test_support import write_licence_material


@pytest.mark.parametrize(
    ("phase", "expected_commands"), [("bindings", 8), ("coordinates", 4), ("diagnostics", 7)]
)
def test_doctor_real_workflow_preserves_safe_diagnostics(
    tmp_path: Path, phase: str, expected_commands: int
) -> None:
    """Keep bound credentials, failed connectivity and corrupt-state findings caller-safe."""
    material = write_licence_material(tmp_path, hub_limit=2)
    root = tmp_path / "doctor-proof"
    child = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).with_name("cli_doctor_process_support.py")),
            "--root",
            str(root),
            "--licence",
            str(material.licence_path),
            "--trust",
            str(material.trust_path),
            "--phase",
            phase,
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert child.returncode == 0, (child.stdout, child.stderr)
    proof = object_map(json.loads((root / "installed-doctor-proof.json").read_text()))
    assert object_map(json.loads(child.stdout)) == proof
    assert proof["phase"] == phase and proof["hubs_started"] == 0
    assert proof["standing_services_changed"] is False
    commands = proof["actual_cli_commands"]
    assert isinstance(commands, list) and len(commands) == expected_commands
    for value in commands:
        command = object_map(value)
        assert command["joined"] is True and command["deadline_exceeded"] is False
        assert (
            object_map(json.loads((root / f"command-{command['owned_pid']}.json").read_text()))
            == command
        )
