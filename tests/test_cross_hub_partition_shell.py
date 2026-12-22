# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub partition shell-boundary regressions
"""Exercise the shipped shell parser and non-executable safety library."""

from __future__ import annotations

import subprocess
from pathlib import Path

from cross_hub_partition_test_support import BASH_BIN, ROOT, run_phase
from hang_guard import HANG_GUARD_SECONDS


def test_script_refuses_secret_and_network_command_injection(tmp_path: Path) -> None:
    """Keep raw secrets and arbitrary link-control commands out of the ceremony."""
    for option in ("--token", "--drop-command", "--heal-command"):
        result = run_phase("baseline", (option, "unsafe"))
        assert result.returncode == 2
        assert "is forbidden" in result.stderr
        assert not list(tmp_path.iterdir())


def test_common_library_refuses_direct_execution() -> None:
    """Keep the sourced safety boundary from becoming a second CLI surface."""
    common = ROOT / "demos" / "cross-hub" / "partition_drill_common.sh"
    result = subprocess.run(
        [str(BASH_BIN), str(common)],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert result.returncode == 2
    assert "must be sourced" in result.stderr


def test_script_refuses_duplicate_and_phase_foreign_options() -> None:
    """Reject ambiguous repeats and options outside a phase allowlist."""
    duplicate = run_phase("offline", ("--out", "one", "--out", "two"))
    assert duplicate.returncode == 2
    assert "may be supplied only once" in duplicate.stderr

    foreign = run_phase("offline", ("--edge-uri", "ws://127.0.0.1:1"))
    assert foreign.returncode == 2
    assert "is not valid for offline" in foreign.stderr
