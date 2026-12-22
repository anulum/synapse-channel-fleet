# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real offline CLI platform regressions
"""Exercise durable advisory exports and safe administration on each actual operating system."""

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
    ("phase", "expected_commands"),
    [("observed", 7), ("corrupt", 3), ("health", 6), ("pools", 5), ("federation", 11)],
)
def test_cli_offline_workflow_preserves_operator_contract(
    tmp_path: Path, phase: str, expected_commands: int
) -> None:
    """Run registered CLI children against real owned files and preserve every outcome."""
    material = write_licence_material(tmp_path, hub_limit=2)
    root = tmp_path / "offline-proof"
    child = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).with_name("cli_offline_process_support.py")),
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
    proof = object_map(json.loads((root / "installed-offline-proof.json").read_text()))
    assert object_map(json.loads(child.stdout)) == proof
    assert proof["phase"] == phase
    assert proof["standing_services_changed"] is False and proof["hubs_started"] == 0
    commands = proof["actual_cli_commands"]
    assert isinstance(commands, list) and len(commands) == expected_commands
    for value in commands:
        command = object_map(value)
        assert command["joined"] is True and command["deadline_exceeded"] is False
        original = root / f"command-{command['owned_pid']}.json"
        assert object_map(json.loads(original.read_text())) == command
