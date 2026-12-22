# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — peer-journal crash-durability tests
"""Inject every persistence-boundary failure and kill a real append process."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import cast

import pytest

from hang_guard import HANG_GUARD_SECONDS
from journal_test_support import cursor_path, event, journal_path
from synapse_fleet import journal_storage
from synapse_fleet.journal_storage import (
    MAX_ACTIVE_JOURNAL_BYTES,
    MAX_CURSOR_BYTES,
    MAX_JOURNAL_APPEND_BYTES,
    cursor_exists_at,
    read_cursor,
    replace_cursor,
    replace_cursor_at,
)
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from synapse_fleet.safe_input_files import DEFAULT_MAX_INPUT_FILE_BYTES, read_owner_only_file_at


@pytest.mark.parametrize(
    ("target", "occurrence"),
    [
        ("_write_all", 1),
        ("_sync_file", 1),
        ("_sync_parent_descriptor", 2),
        ("_write_all", 2),
        ("_sync_file", 2),
        ("_replace", 1),
        ("_sync_parent_descriptor", 1),
    ],
)
def test_failure_at_each_persistence_boundary_never_leaves_cursor_ahead(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str, occurrence: int
) -> None:
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [event(1)])
    original = cast(Callable[..., None], getattr(journal_storage, target))
    calls = 0

    def fail_selected(*args: object) -> None:
        nonlocal calls
        calls += 1
        if calls != occurrence:
            return original(*args)
        if target == "_write_all" and occurrence == 1:
            descriptor = cast(int, args[0])
            data = cast(bytes, args[1])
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


def test_journal_and_cursor_are_owner_only_and_unique_temps_are_removed(tmp_path: Path) -> None:
    state = tmp_path / "state"
    journal = PeerJournal(state)

    journal.append_events("hub-b", [event(1)])

    assert stat.S_IMODE(journal_path(state).stat().st_mode) == 0o600
    assert stat.S_IMODE(cursor_path(state).stat().st_mode) == 0o600
    assert not list((state / "cursor").glob(".*.tmp"))


def test_read_only_journal_refuses_without_advancing_cursor(tmp_path: Path) -> None:
    """Preserve the last durable event and cursor when the journal is read-only."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [event(1)])
    path = journal_path(state)
    path.chmod(0o400)
    try:
        with pytest.raises(JournalIntegrityError, match="journal for 'hub-b' is unreadable"):
            journal.append_events("hub-b", [event(2)])
    finally:
        path.chmod(0o600)

    assert journal.cursor("hub-b") == 1
    assert [stored.seq for stored in journal.read_events("hub-b")] == [1]


def test_invalid_batch_is_refused_before_any_write(tmp_path: Path) -> None:
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [event(1)])
    before_journal = journal_path(state).read_bytes()
    before_cursor = cursor_path(state).read_bytes()

    with pytest.raises(JournalIntegrityError, match="non-monotonic"):
        journal.append_events("hub-b", [event(2), event(2)])

    assert journal_path(state).read_bytes() == before_journal
    assert cursor_path(state).read_bytes() == before_cursor


def test_active_journal_refuses_unsafe_paths_and_preserves_targets(tmp_path: Path) -> None:
    """Refuse a journal symlink without changing the target bytes or permissions."""
    state = tmp_path / "state"
    journal_dir = state / "journal"
    journal_dir.mkdir(parents=True, mode=0o700)
    victim = tmp_path / "victim"
    victim.write_bytes(b"victim")
    victim.chmod(0o644)
    path = journal_dir / "hub-b.jsonl"
    path.symlink_to(victim)

    with pytest.raises(JournalIntegrityError, match="cannot persist journal"):
        journal_storage.append_journal(path, "hub-b", b"event\n")
    with pytest.raises(JournalIntegrityError, match="journal for 'hub-b' is unreadable"):
        journal_storage.read_journal(path, "hub-b")

    assert victim.read_bytes() == b"victim"
    assert stat.S_IMODE(victim.stat().st_mode) == 0o644


def test_active_journal_refuses_redirected_parent(tmp_path: Path) -> None:
    """Refuse journal access through a symlinked parent and preserve its target."""
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    target_dir = tmp_path / "target"
    target_dir.mkdir(mode=0o700)
    target = target_dir / "hub-b.jsonl"
    target.write_bytes(b"original\n")
    journal_dir = state / "journal"
    journal_dir.symlink_to(target_dir, target_is_directory=True)
    path = journal_dir / target.name

    with pytest.raises(JournalIntegrityError, match="cannot persist journal"):
        journal_storage.append_journal(path, "hub-b", b"event\n")
    with pytest.raises(JournalIntegrityError, match="journal for 'hub-b' is unreadable"):
        journal_storage.read_journal(path, "hub-b")

    assert target.read_bytes() == b"original\n"


def test_active_journal_read_stays_bound_to_validated_parent_during_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    journal_dir = tmp_path / "journal"
    replacement = tmp_path / "replacement"
    original = tmp_path / "original"
    journal_dir.mkdir(mode=0o700)
    replacement.mkdir(mode=0o700)
    path = journal_dir / "hub-b.jsonl"
    path.write_bytes(b"validated-original")
    path.chmod(0o600)
    replacement_path = replacement / path.name
    replacement_path.write_bytes(b"replacement-other")
    replacement_path.chmod(0o600)
    real_read = read_owner_only_file_at

    def swap_then_read(
        parent_descriptor: int,
        name: str,
        *,
        label: str,
        max_bytes: int = DEFAULT_MAX_INPUT_FILE_BYTES,
        expected_posix_mode: int | None = None,
        require_single_link: bool = False,
    ) -> bytes:
        journal_dir.rename(original)
        replacement.rename(journal_dir)
        return real_read(
            parent_descriptor,
            name,
            label=label,
            max_bytes=max_bytes,
            expected_posix_mode=expected_posix_mode,
            require_single_link=require_single_link,
        )

    monkeypatch.setattr(journal_storage, "read_owner_only_file_at", swap_then_read)

    assert journal_storage.read_journal(path, "hub-b") == b"validated-original"
    assert path.read_bytes() == b"replacement-other"


def test_active_journal_refuses_special_hardlinked_and_oversized_inputs(tmp_path: Path) -> None:
    """Refuse FIFO, linked and oversized journals without modifying retained data."""
    state = tmp_path / "state"
    journal_dir = state / "journal"
    journal_dir.mkdir(parents=True, mode=0o700)
    path = journal_dir / "hub-b.jsonl"
    os.mkfifo(path)
    with pytest.raises(JournalIntegrityError, match="journal for 'hub-b' is unreadable"):
        journal_storage.read_journal(path, "hub-b")
    with pytest.raises(JournalIntegrityError, match="cannot persist journal"):
        journal_storage.append_journal(path, "hub-b", b"event\n")

    path.unlink()
    victim = tmp_path / "victim"
    victim.write_bytes(b"victim")
    os.link(victim, path)
    with pytest.raises(JournalIntegrityError, match="cannot persist journal for 'hub-b'"):
        journal_storage.append_journal(path, "hub-b", b"event\n")
    assert victim.read_bytes() == b"victim"

    path.unlink()
    path.write_bytes(b"")
    path.chmod(0o600)
    os.truncate(path, MAX_ACTIVE_JOURNAL_BYTES + 1)
    with pytest.raises(JournalIntegrityError, match="journal for 'hub-b' is unreadable"):
        journal_storage.read_journal(path, "hub-b")
    with pytest.raises(JournalIntegrityError, match="exceeds"):
        journal_storage.append_journal(path, "hub-b", b"x" * (MAX_JOURNAL_APPEND_BYTES + 1))

    os.truncate(path, MAX_ACTIVE_JOURNAL_BYTES)
    with pytest.raises(JournalIntegrityError, match="cannot persist journal for 'hub-b'"):
        journal_storage.append_journal(path, "hub-b", b"x")
    assert path.stat().st_size == MAX_ACTIVE_JOURNAL_BYTES


def test_active_journal_maps_metadata_read_failure_to_integrity_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Map a journal metadata failure to the fixed caller-safe refusal."""
    journal_dir = tmp_path / "journal"
    journal_dir.mkdir(mode=0o700)
    path = journal_dir / "hub-b.jsonl"
    original_stat = os.stat

    def fail_target_stat(
        candidate: str, *, dir_fd: int | None = None, follow_symlinks: bool = True
    ) -> os.stat_result:
        if candidate == path.name:
            raise OSError("metadata unavailable")
        return original_stat(candidate, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(os, "stat", fail_target_stat)

    with pytest.raises(JournalIntegrityError, match="journal for 'hub-b' is unreadable"):
        journal_storage.read_journal(path, "hub-b")


def test_active_journal_refuses_without_secure_append_capability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refuse journal publication when the host lacks no-follow open support."""
    journal_dir = tmp_path / "journal"
    journal_dir.mkdir(mode=0o700)
    monkeypatch.setattr(os, "O_NOFOLLOW", 0)

    with pytest.raises(JournalIntegrityError, match="cannot persist journal for 'hub-b'"):
        journal_storage.append_journal(journal_dir / "hub-b.jsonl", "hub-b", b"event\n")


def test_descriptor_relative_storage_rejects_invalid_names_and_maps_exists_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refuse nested names and bound a cursor metadata failure to its public error."""
    tmp_path.chmod(0o700)
    parent_descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(JournalIntegrityError, match="cannot persist journal for 'hub-b'"):
            journal_storage.append_journal_at(
                parent_descriptor,
                "nested/hub-b.jsonl",
                "hub-b",
                b"event\n",
            )
        with pytest.raises(JournalIntegrityError, match="cannot persist cursor for 'hub-b'"):
            replace_cursor_at(
                parent_descriptor,
                "nested/hub-b.cursor",
                "hub-b",
                1,
            )
        monkeypatch.setattr(
            journal_storage,
            "_owner_file_exists",
            lambda *_args: (_ for _ in ()).throw(OSError("injected stat refusal")),
        )
        with pytest.raises(JournalIntegrityError, match="cursor file for 'hub-b' is unreadable"):
            cursor_exists_at(parent_descriptor, "hub-b.cursor", "hub-b")
    finally:
        os.close(parent_descriptor)


def test_descriptor_relative_append_refuses_without_secure_capability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refuse descriptor-relative appends when no-follow protection is unavailable."""
    tmp_path.chmod(0o700)
    parent_descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        monkeypatch.setattr(os, "O_NOFOLLOW", 0)
        with pytest.raises(JournalIntegrityError, match="cannot persist journal for 'hub-b'"):
            journal_storage.append_journal_at(
                parent_descriptor,
                "hub-b.jsonl",
                "hub-b",
                b"event\n",
            )
    finally:
        os.close(parent_descriptor)


def test_active_journal_refuses_filesystem_anchor() -> None:
    """Refuse the filesystem root as an appendable journal file."""
    with pytest.raises(JournalIntegrityError, match="cannot persist journal for 'hub-b'"):
        journal_storage.append_journal(Path("/"), "hub-b", b"event\n")


def test_active_journal_requires_owner_only_parent(tmp_path: Path) -> None:
    """Refuse publication into a journal directory accessible to other users."""
    journal_dir = tmp_path / "journal"
    journal_dir.mkdir(mode=0o700)
    journal_dir.chmod(0o755)

    with pytest.raises(
        JournalIntegrityError,
        match="cannot persist journal for 'hub-b'",
    ):
        journal_storage.append_journal(journal_dir / "hub-b.jsonl", "hub-b", b"event\n")


def test_active_journal_rejects_open_nonregular_descriptor(tmp_path: Path) -> None:
    """Refuse a FIFO journal while retaining the independently opened reader."""
    journal_dir = tmp_path / "journal"
    journal_dir.mkdir(mode=0o700)
    path = journal_dir / "hub-b.jsonl"
    os.mkfifo(path)
    reader = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        with pytest.raises(JournalIntegrityError, match="cannot persist journal for 'hub-b'"):
            journal_storage.append_journal(path, "hub-b", b"event\n")
    finally:
        os.close(reader)


def test_active_journal_rejects_foreign_owner_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refuse an append when file ownership differs from the effective caller."""
    journal_dir = tmp_path / "journal"
    journal_dir.mkdir(mode=0o700)
    effective_user = os.geteuid()
    calls = 0

    def change_effective_user_after_parent_check() -> int:
        nonlocal calls
        calls += 1
        return effective_user if calls == 1 else effective_user + 1

    monkeypatch.setattr(os, "geteuid", change_effective_user_after_parent_check)

    with pytest.raises(JournalIntegrityError, match="cannot persist journal for 'hub-b'"):
        journal_storage.append_journal(journal_dir / "hub-b.jsonl", "hub-b", b"event\n")


def test_zero_progress_write_refuses_without_advancing_cursor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Retain the previous event and cursor when an append writes no bytes."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [event(1)])
    original_write = os.write
    calls = 0

    def stop_first_write(file_descriptor: int, data: bytes) -> int:
        nonlocal calls
        calls += 1
        if calls == 1:
            return 0
        return original_write(file_descriptor, data)

    monkeypatch.setattr(os, "write", stop_first_write)

    with pytest.raises(JournalIntegrityError, match="cannot persist journal for 'hub-b'"):
        journal.append_events("hub-b", [event(2)])

    assert journal.cursor("hub-b") == 1
    assert [stored.seq for stored in journal.read_events("hub-b")] == [1]


def test_sigkill_between_journal_fsync_and_cursor_replace_never_skips(tmp_path: Path) -> None:
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [event(1)])
    marker = tmp_path / "replace-ready"
    script = """
import sys
import time
from pathlib import Path
from collections.abc import Callable
from typing import cast
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent
from synapse_fleet import journal_storage
from synapse_fleet.peer_journal import PeerJournal

state = Path(sys.argv[1])
marker = Path(sys.argv[2])

def pause_before_replace(*_args):
    marker.write_text("journal-and-temp-fsynced", encoding="utf-8")
    time.sleep(60)

journal_storage._replace = pause_before_replace
PeerJournal(state).append_events(
    "hub-b",
    [StoredEvent(2, 1002.0, EventKind.TASK_UPDATE, {"n": 2})],
)
"""
    process = subprocess.Popen(
        [sys.executable, "-c", script, str(state), str(marker)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        if not marker.exists():
            process.kill()
            _stdout, stderr = process.communicate(timeout=HANG_GUARD_SECONDS)
            pytest.fail(f"child did not reach replace boundary: {stderr}")
        process.kill()
        process.wait(timeout=HANG_GUARD_SECONDS)
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=HANG_GUARD_SECONDS)

    reopened = PeerJournal(state)
    report = reopened.inspect("hub-b")
    assert report.status == "cursor_behind"
    assert report.cursor == 1
    assert report.tail == 2
    with pytest.raises(JournalIntegrityError, match="behind"):
        reopened.read_events("hub-b")


def test_cursor_refuses_links_oversize_and_redirected_parent(tmp_path: Path) -> None:
    """Refuse unsafe cursor leaves and parents before trusting their contents."""
    cursor_dir = tmp_path / "cursor"
    cursor_dir.mkdir(mode=0o700)
    path = cursor_dir / "hub-b.cursor"
    victim = tmp_path / "victim.cursor"
    victim.write_text("7", encoding="ascii")
    victim.chmod(0o600)
    path.symlink_to(victim)
    with pytest.raises(JournalIntegrityError, match="cursor file for 'hub-b' is unreadable"):
        read_cursor(path, "hub-b")

    path.unlink()
    os.link(victim, path)
    with pytest.raises(JournalIntegrityError, match="cursor file for 'hub-b' is unreadable"):
        read_cursor(path, "hub-b")

    path.unlink()
    path.write_bytes(b"1" * (MAX_CURSOR_BYTES + 1))
    path.chmod(0o600)
    with pytest.raises(JournalIntegrityError, match="cursor file for 'hub-b' is unreadable"):
        read_cursor(path, "hub-b")

    path.write_bytes(b"\xff")
    path.chmod(0o600)
    with pytest.raises(JournalIntegrityError, match="unreadable"):
        read_cursor(path, "hub-b")

    path.unlink()
    cursor_dir.rmdir()
    redirected = tmp_path / "redirected"
    redirected.mkdir(mode=0o700)
    cursor_dir.symlink_to(redirected, target_is_directory=True)
    with pytest.raises(JournalIntegrityError, match="cursor file for 'hub-b' is unreadable"):
        read_cursor(path, "hub-b")
    with pytest.raises(JournalIntegrityError, match="cannot persist cursor"):
        replace_cursor(path, "hub-b", 8)
    assert list(redirected.iterdir()) == []


def test_cursor_read_stays_bound_to_validated_parent_during_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cursor_dir = tmp_path / "cursor"
    replacement = tmp_path / "replacement"
    original = tmp_path / "original"
    cursor_dir.mkdir(mode=0o700)
    replacement.mkdir(mode=0o700)
    path = cursor_dir / "hub-b.cursor"
    path.write_text("7", encoding="ascii")
    path.chmod(0o600)
    replacement_path = replacement / path.name
    replacement_path.write_text("99", encoding="ascii")
    replacement_path.chmod(0o600)
    real_read = read_owner_only_file_at

    def swap_then_read(
        parent_descriptor: int,
        name: str,
        *,
        label: str,
        max_bytes: int = DEFAULT_MAX_INPUT_FILE_BYTES,
        expected_posix_mode: int | None = None,
        require_single_link: bool = False,
    ) -> bytes:
        cursor_dir.rename(original)
        replacement.rename(cursor_dir)
        return real_read(
            parent_descriptor,
            name,
            label=label,
            max_bytes=max_bytes,
            expected_posix_mode=expected_posix_mode,
            require_single_link=require_single_link,
        )

    monkeypatch.setattr(journal_storage, "read_owner_only_file_at", swap_then_read)

    assert read_cursor(path, "hub-b") == 7
    assert path.read_text(encoding="ascii") == "99"
