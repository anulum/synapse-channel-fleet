# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — CLI admission without POSIX locking support
"""Keep help accessible while unsupported writers refuse before mutation."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

_NO_POSIX_LOCKS = """
import importlib.abc
import sys

class NoPosixLocks(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'fcntl':
            raise ModuleNotFoundError('fcntl is unavailable', name='fcntl')
        return None

sys.modules.pop('fcntl', None)
sys.meta_path.insert(0, NoPosixLocks())
"""


@pytest.mark.parametrize("command", [[], ["config"], ["sync"], ["forward"], ["journal"]])
def test_public_help_without_posix_locks(command: list[str]) -> None:
    script = _NO_POSIX_LOCKS + "\nfrom synapse_fleet.cli import main\nraise SystemExit(main())"
    result = subprocess.run(
        [sys.executable, "-c", script, *command, "--help"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert "usage:" in result.stdout
    assert result.stderr == ""


@pytest.mark.parametrize("writer", ["journal", "claim_metrics"])
def test_unsupported_writer_refuses_before_creating_state(tmp_path: Path, writer: str) -> None:
    state = tmp_path / "unavailable-writer"
    operation = (
        "from synapse_fleet.journal_lock import StateDirectoryLock, JournalLockError\n"
        "error = JournalLockError\n"
        "def write():\n"
        "    with StateDirectoryLock(state, 'windows-custody-test'):\n"
        "        raise AssertionError('unsupported lock acquired')\n"
        if writer == "journal"
        else "from synapse_fleet.claim_forward_status import (\n"
        "    record_forward_metrics, ForwardStatusError,\n)\n"
        "error = ForwardStatusError\n"
        "def write():\n"
        "    record_forward_metrics(state, dict.fromkeys(\n"
        "        ['forwarded', 'granted', 'denied', 'failed', 'retries', 'deduplicated'], 0))\n"
    )
    script = (
        _NO_POSIX_LOCKS
        + "\nimport json\nfrom pathlib import Path\nstate = Path(sys.argv[1])\n"
        + operation
        + "try:\n    write()\nexcept error as exc:\n"
        "    print(json.dumps({'refused': True, 'error': str(exc), "
        "'state_created': state.exists()}))\n"
        "else:\n    raise AssertionError('unsupported writer accepted')\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script, str(state)],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["refused"] is True
    assert "unavailable on this platform" in report["error"]
    assert report["state_created"] is False
    assert result.stderr == ""
    assert not state.exists()
