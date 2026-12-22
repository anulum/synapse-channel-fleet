# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real public CLI process signal regressions
"""Require native orderly stop and cold replay through registered CLI processes."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from hang_guard import HANG_GUARD_SECONDS
from licence_test_support import write_licence_material


@pytest.mark.parametrize("stop_signal", ["INT", "BREAK"] if os.name == "nt" else ["INT", "TERM"])
def test_cli_owned_signal_drains_and_releases_writer(tmp_path: Path, stop_signal: str) -> None:
    """Stop an isolated daemon during backoff and cold-replay its two original events."""
    material = write_licence_material(tmp_path, hub_limit=2)
    root = tmp_path / "signal-proof"
    child = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).with_name("cli_signal_process_support.py")),
            "--root",
            str(root),
            "--licence",
            str(material.licence_path),
            "--trust",
            str(material.trust_path),
            "--signal",
            stop_signal,
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert child.returncode == 0, (child.stdout, child.stderr)
    proof = json.loads((root / "installed-signal-observation.json").read_text())
    assert proof["observed_stop"]["exit_code"] == 0
    assert proof["observed_stop"]["signal_deadline_exceeded"] is False
    assert proof["observed_stop"]["forced_cleanup"] is None
    assert proof["original_two_events_replayed_after_stop"] is True
    assert proof["standing_services_changed"] is False
