# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual native console process identity qualification
"""Retain real process birth and parent identities without emulating Windows APIs."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from hang_guard import HANG_GUARD_SECONDS
from native_console_process_support import hold_process_identities


@pytest.mark.parametrize("pids", [[], [0], [-1], [True], [0x100000000], [1, 1], list(range(1, 18))])
def test_console_audience_refuses_invalid_pid_sets_before_native_access(pids: list[int]) -> None:
    """Refuse invalid, duplicate and over-budget audiences before any process observation."""
    with pytest.raises(ValueError, match="unique positive Windows PIDs"):
        with hold_process_identities(pids):
            pytest.fail("invalid console audience was admitted")


def test_console_identities_use_actual_host_processes(tmp_path: Path) -> None:
    """Observe a real child on Windows and refuse native API access on other hosts."""
    if os.name != "nt":
        with pytest.raises(OSError, match="native Windows process identities are unavailable"):
            with hold_process_identities([os.getpid()]):
                pytest.fail("another platform manufactured native Windows process identities")
        return
    marker = tmp_path / "ready"
    child = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "from pathlib import Path; import sys,time; "
            "Path(sys.argv[1]).write_text('ready'); time.sleep(20)",
            str(marker),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        import time

        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while not marker.exists():
            assert child.poll() is None
            assert time.monotonic() < deadline, "owned child did not become ready"
            time.sleep(0.01)
        with hold_process_identities([os.getpid(), child.pid]) as first:
            assert len(first) == 2
            by_pid = {row["pid"]: row for row in first}
            assert by_pid[child.pid]["parent"] == os.getpid()
            birth = by_pid[child.pid]["birth_ticks"]
            assert isinstance(birth, int) and birth > 0
            with hold_process_identities([child.pid]) as second:
                assert second[0]["birth_ticks"] == birth
                assert second[0]["parent"] == os.getpid()
            assert child.poll() is None
    finally:
        if child.poll() is None:
            child.terminate()
        child.wait(timeout=HANG_GUARD_SECONDS)
