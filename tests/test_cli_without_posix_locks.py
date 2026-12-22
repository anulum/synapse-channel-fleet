# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — CLI admission without POSIX locking support
"""Keep help accessible and admit writers only with an actual kernel backend."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from hang_guard import HANG_GUARD_SECONDS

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
    """Keep public command help usable when POSIX locking imports are unavailable."""
    script = _NO_POSIX_LOCKS + "\nfrom synapse_fleet.cli import main\nraise SystemExit(main())"
    result = subprocess.run(
        [sys.executable, "-c", script, *command, "--help"],
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert result.returncode == 0, result.stderr
    assert "usage:" in result.stdout
    assert result.stderr == ""


@pytest.mark.parametrize("writer", ["journal", "claim_metrics"])
def test_writer_admission_without_posix_locks(tmp_path: Path, writer: str) -> None:
    """Admit native Windows writers and refuse unsupported POSIX writers before creation."""
    state = tmp_path / "writer-platform-proof"
    operation = (
        "from synapse_fleet.journal_lock import StateDirectoryLock, JournalLockError\n"
        "error = JournalLockError\n"
        "def write():\n"
        "    if os.name == 'nt':\n"
        "        from synapse_channel.core.persistence import StoredEvent\n"
        "        from synapse_fleet.peer_journal import PeerJournal\n"
        "        journal = PeerJournal(state)\n"
        "        event = StoredEvent(1, 1.0, 'chat', {'payload': 'native-writer'})\n"
        "        with journal.writer_lock('native-custody-test'):\n"
        "            assert journal.append_events('native-peer', [event]) == 1\n"
        "        assert journal.cursor('native-peer') == 1\n"
        "        assert journal.read_events('native-peer') == [event]\n"
        "        return\n"
        "    with StateDirectoryLock(state, 'windows-custody-test'):\n"
        "        raise AssertionError('unsupported lock acquired')\n"
        if writer == "journal"
        else "from synapse_fleet.claim_forward_status import (\n"
        "    record_forward_metrics, ForwardStatusError,\n)\n"
        "error = ForwardStatusError\n"
        "def write():\n"
        "    from synapse_fleet.claim_forward_status import read_forward_status\n"
        "    delta = dict.fromkeys(\n"
        "        ['forwarded', 'granted', 'denied', 'failed', 'retries', 'deduplicated'], 0)\n"
        "    delta['forwarded'] = 1\n"
        "    result = record_forward_metrics(state, delta)\n"
        "    assert result['counters'] == delta\n"
        "    assert read_forward_status(state) == result\n"
    )
    script = (
        _NO_POSIX_LOCKS
        + "\nimport json\nimport os\nfrom pathlib import Path\nstate = Path(sys.argv[1])\n"
        + operation
        + "try:\n    write()\nexcept error as exc:\n"
        "    print(json.dumps({'refused': True, 'error': str(exc), "
        "'state_created': state.exists(), 'platform': os.name}))\n"
        "else:\n"
        "    assert os.name == 'nt', 'unsupported writer accepted'\n"
        "    print(json.dumps({'refused': False, 'state_created': state.exists(), "
        "'platform': os.name}))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script, str(state)],
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["platform"] == os.name
    assert report["refused"] is (os.name != "nt")
    assert report["state_created"] is (os.name == "nt")
    if os.name != "nt":
        assert "unavailable on this platform" in report["error"]
    assert result.stderr == ""
    assert state.exists() is (os.name == "nt")


def test_reader_refuses_locked_snapshot_without_posix_locks(tmp_path: Path) -> None:
    """Refuse a locked POSIX snapshot when fcntl is absent while admitting native reads."""
    from synapse_fleet.claim_forward_status import record_forward_metrics

    state = tmp_path / "reader-platform-proof"
    delta = dict.fromkeys(
        ("forwarded", "granted", "denied", "failed", "retries", "deduplicated"), 0
    )
    delta["forwarded"] = 2
    expected = record_forward_metrics(state, delta, clock=lambda: 1.0)
    script = (
        _NO_POSIX_LOCKS + "\nimport json\nimport os\nfrom pathlib import Path\n"
        "from synapse_fleet.claim_forward_status import ForwardStatusError, read_forward_status\n"
        "state = Path(sys.argv[1])\n"
        "try:\n"
        "    snapshot = read_forward_status(state)\n"
        "except ForwardStatusError as exc:\n"
        "    print(json.dumps({'refused': True, 'error': str(exc), 'platform': os.name}))\n"
        "else:\n"
        "    print(json.dumps({'refused': False, 'snapshot': snapshot, 'platform': os.name}))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script, str(state)],
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    report = json.loads(result.stdout)
    assert report["platform"] == os.name
    if os.name == "nt":
        assert report["refused"] is False
        assert report["snapshot"] == expected
    else:
        assert report["refused"] is True
        assert report["error"] == "claim-forward status snapshot locking is unavailable"
