# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — peer-journal crash-durability tests
"""Inject every persistence-boundary failure and kill a real append process."""

import stat
import subprocess  # nosec B404
import sys
import time

import pytest

from journal_test_support import cursor_path, event, journal_path
from synapse_fleet import journal_storage
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal


@pytest.mark.parametrize(
    ("target", "occurrence"),
    [
        ("_write_all", 1),
        ("_sync_file", 1),
        ("_sync_directory", 1),
        ("_write_all", 2),
        ("_sync_file", 2),
        ("_replace", 1),
        ("_sync_directory", 2),
    ],
)
def test_failure_at_each_persistence_boundary_never_leaves_cursor_ahead(
    tmp_path,
    monkeypatch,
    target,
    occurrence,
):
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [event(1)])
    original = getattr(journal_storage, target)
    calls = 0

    def fail_selected(*args):
        nonlocal calls
        calls += 1
        if calls != occurrence:
            return original(*args)
        if target == "_write_all" and occurrence == 1:
            descriptor, data = args
            original(descriptor, data[: max(1, len(data) // 2)])
        raise OSError(f"injected {target} failure at call {occurrence}")

    monkeypatch.setattr(journal_storage, target, fail_selected)
    with pytest.raises(JournalIntegrityError, match="cannot persist"):
        journal.append_events("hub-b", [event(2)])

    reopened = PeerJournal(state)
    report = reopened.inspect("hub-b")
    if report.cursor is not None and report.tail is not None:
        assert report.cursor <= report.tail
    if report.healthy:
        assert [stored.seq for stored in reopened.read_events("hub-b")] == [1, 2]
    else:
        with pytest.raises(JournalIntegrityError):
            reopened.read_events("hub-b")
    assert not list((state / "cursor").glob("*.tmp"))


def test_journal_and_cursor_are_owner_only_and_unique_temps_are_removed(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(state)

    journal.append_events("hub-b", [event(1)])

    assert stat.S_IMODE(journal_path(state).stat().st_mode) == 0o600
    assert stat.S_IMODE(cursor_path(state).stat().st_mode) == 0o600
    assert not list((state / "cursor").glob(".*.tmp"))


def test_read_only_journal_refuses_without_advancing_cursor(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [event(1)])
    path = journal_path(state)
    path.chmod(0o400)
    try:
        with pytest.raises(JournalIntegrityError, match="cannot persist journal"):
            journal.append_events("hub-b", [event(2)])
    finally:
        path.chmod(0o600)

    assert journal.cursor("hub-b") == 1
    assert [stored.seq for stored in journal.read_events("hub-b")] == [1]


def test_invalid_batch_is_refused_before_any_write(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [event(1)])
    before_journal = journal_path(state).read_bytes()
    before_cursor = cursor_path(state).read_bytes()

    with pytest.raises(JournalIntegrityError, match="non-monotonic"):
        journal.append_events("hub-b", [event(2), event(2)])

    assert journal_path(state).read_bytes() == before_journal
    assert cursor_path(state).read_bytes() == before_cursor


def test_zero_progress_write_refuses_without_advancing_cursor(tmp_path, monkeypatch):
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [event(1)])
    original_write = journal_storage.os.write
    calls = 0

    def stop_first_write(file_descriptor, data):
        nonlocal calls
        calls += 1
        if calls == 1:
            return 0
        return original_write(file_descriptor, data)

    monkeypatch.setattr(journal_storage.os, "write", stop_first_write)

    with pytest.raises(JournalIntegrityError, match="write returned no progress"):
        journal.append_events("hub-b", [event(2)])

    assert journal.cursor("hub-b") == 1
    assert [stored.seq for stored in journal.read_events("hub-b")] == [1]


def test_sigkill_between_journal_fsync_and_cursor_replace_never_skips(tmp_path):
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [event(1)])
    marker = tmp_path / "replace-ready"
    script = """
import sys
import time
from pathlib import Path
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent
from synapse_fleet import journal_storage
from synapse_fleet.peer_journal import PeerJournal

state = Path(sys.argv[1])
marker = Path(sys.argv[2])

def pause_before_replace(source, destination):
    marker.write_text("journal-and-temp-fsynced", encoding="utf-8")
    time.sleep(60)

journal_storage._replace = pause_before_replace
PeerJournal(state).append_events(
    "hub-b",
    [StoredEvent(2, 1002.0, EventKind.TASK_UPDATE, {"n": 2})],
)
"""
    process = subprocess.Popen(  # nosec B603
        [sys.executable, "-c", script, str(state), str(marker)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10.0
        while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        if not marker.exists():
            process.kill()
            _stdout, stderr = process.communicate(timeout=5.0)
            pytest.fail(f"child did not reach replace boundary: {stderr}")
        process.kill()
        process.wait(timeout=5.0)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5.0)

    reopened = PeerJournal(state)
    report = reopened.inspect("hub-b")
    assert report.status == "cursor_behind"
    assert report.cursor == 1
    assert report.tail == 2
    with pytest.raises(JournalIntegrityError, match="behind"):
        reopened.read_events("hub-b")
