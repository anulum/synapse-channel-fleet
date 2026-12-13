# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real public journal storage and recovery tests
"""Exercise path and held-directory storage without replacing kernel operations."""

from __future__ import annotations

import errno
import os
from pathlib import Path

import pytest

from journal_kernel_support import kernel_refusal
from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    ensure_owner_directory,
    open_owner_directory_nofollow,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_filesystem import stat_at
from synapse_fleet.journal_storage import (
    MAX_ACTIVE_JOURNAL_BYTES,
    MAX_CURSOR_BYTES,
    MAX_JOURNAL_APPEND_BYTES,
    append_journal,
    append_journal_at,
    cursor_exists_at,
    read_cursor,
    read_cursor_at,
    read_journal,
    read_journal_at,
    replace_cursor,
    replace_cursor_at,
)


def test_public_cursor_failure_removes_its_temporary_file_and_preserves_recovery(
    tmp_path: Path,
) -> None:
    """A real kernel refusal preserves the old cursor and journal without a temporary leak.

    Parameters
    ----------
    tmp_path : Path
        Disposable private directory containing an existing durable peer.
    """
    root = tmp_path / "cursor-persistence-refusal"
    ensure_owner_directory(root, label="journal directory")
    journal = root / "peer.jsonl"
    cursor = root / "peer.cursor"
    append_journal(journal, "peer", b"retained\n")
    replace_cursor(cursor, "peer", 7)
    original = cursor.stat()
    if os.name == "nt":
        held = os.open(cursor, os.O_RDONLY)
        try:
            with pytest.raises(JournalIntegrityError, match="^cannot persist cursor for 'peer'$"):
                replace_cursor(cursor, "peer", 123)
            assert os.read(held, MAX_CURSOR_BYTES) == b"7"
        finally:
            os.close(held)
    else:
        proof = kernel_refusal(cursor, "cursor-write")
        assert proof["refusal"] == "cannot persist cursor for 'peer'"
    after = cursor.stat()
    assert (after.st_dev, after.st_ino, after.st_mode, after.st_size) == (
        original.st_dev,
        original.st_ino,
        original.st_mode,
        original.st_size,
    )
    assert read_cursor(cursor, "peer") == 7
    assert read_journal(journal, "peer") == b"retained\n"
    assert sorted(path.name for path in root.iterdir()) == [cursor.name, journal.name]
    replace_cursor(cursor, "peer", 8)
    assert read_cursor(cursor, "peer") == 8
    assert read_journal(journal, "peer") == b"retained\n"
    assert sorted(path.name for path in root.iterdir()) == [cursor.name, journal.name]


@pytest.mark.parametrize("held", [False, True])
def test_public_storage_round_trip_preserves_an_absent_and_then_durable_peer(
    tmp_path: Path, held: bool
) -> None:
    """Both public storage forms preserve absence, exact bytes and durable cursor replacement."""
    root = tmp_path / "owned-storage"
    ensure_owner_directory(root, label="journal directory")
    journal = root / "peer.jsonl"
    cursor = root / "peer.cursor"
    parent = open_owner_directory_nofollow(root, label="journal directory")
    assert parent is not None
    try:
        assert read_journal(journal, "peer") == b""
        assert read_cursor(cursor, "peer") == 0
        assert read_journal_at(parent, journal.name, "peer") == b""
        assert read_cursor_at(parent, cursor.name, "peer") == 0
        assert not cursor_exists_at(parent, cursor.name, "peer")
        assert list(root.iterdir()) == []
        if held:
            append_journal_at(parent, journal.name, "peer", b"first\n")
            append_journal_at(parent, journal.name, "peer", b"second\n")
            replace_cursor_at(parent, cursor.name, "peer", 2)
        else:
            append_journal(journal, "peer", b"first\n")
            append_journal(journal, "peer", b"second\n")
            replace_cursor(cursor, "peer", 2)
        assert read_journal(journal, "peer") == b"first\nsecond\n"
        assert read_journal_at(parent, journal.name, "peer") == b"first\nsecond\n"
        assert read_cursor(cursor, "peer") == read_cursor_at(parent, cursor.name, "peer") == 2
        assert cursor_exists_at(parent, cursor.name, "peer")
        replace_cursor(cursor, "peer", 3)
        assert read_cursor_at(parent, cursor.name, "peer") == 3
        assert sorted(path.name for path in root.iterdir()) == [cursor.name, journal.name]
    finally:
        os.close(parent)


@pytest.mark.parametrize("kind", ["empty", "dot", "parent", "escape", "nested", "absolute", "nul"])
def test_public_held_storage_refuses_nonliteral_leaf_without_probing_outside(
    tmp_path: Path, kind: str
) -> None:
    """Public metadata and storage readers refuse invalid leaves and retain recovery.

    Parameters
    ----------
    tmp_path : Path
        Fresh owned root containing a held directory and independent sibling.
    kind : str
        Actual relative-name, absolute-name, or NUL boundary violation.
    """
    fixture = tmp_path / "storage-fixture"
    ensure_owner_directory(fixture, label="fixture root")
    root = fixture / "held-storage"
    ensure_owner_directory(root, label="journal directory")
    nested = root / "nested"
    ensure_owner_directory(nested, label="nested fixture")
    outside = fixture / "outside.cursor"
    atomic_replace_bytes(outside, b"19", label="outside fixture")
    atomic_replace_bytes(nested / "outside.cursor", b"23", label="nested fixture")
    journal = root / "peer.jsonl"
    cursor = root / "peer.cursor"
    append_journal(journal, "peer", b"retained\n")
    replace_cursor(cursor, "peer", 7)
    name = {
        "empty": "",
        "dot": ".",
        "parent": "..",
        "escape": "../outside.cursor",
        "nested": "nested/outside.cursor",
        "absolute": str(outside),
        "nul": "PRIVATE_NUL_MARKER\x00.cursor",
    }[kind]
    parent = open_owner_directory_nofollow(root, label="journal directory")
    assert parent is not None
    try:
        with pytest.raises(OSError) as metadata_refusal:
            stat_at(parent, name)
        assert metadata_refusal.value.errno == errno.EINVAL
        assert metadata_refusal.value.strerror == "name must be one relative leaf"
        with pytest.raises(JournalIntegrityError, match="^journal for 'peer' is unreadable$"):
            read_journal_at(parent, name, "peer")
        with pytest.raises(JournalIntegrityError, match="^cursor file for 'peer' is unreadable$"):
            read_cursor_at(parent, name, "peer")
        with pytest.raises(JournalIntegrityError, match="^cursor file for 'peer' is unreadable$"):
            cursor_exists_at(parent, name, "peer")
        with pytest.raises(JournalIntegrityError, match="^cannot persist journal for 'peer'$"):
            append_journal_at(parent, name, "peer", b"must-not-append\n")
        with pytest.raises(JournalIntegrityError, match="^cannot persist cursor for 'peer'$"):
            replace_cursor_at(parent, name, "peer", 8)
        assert read_journal_at(parent, journal.name, "peer") == b"retained\n"
        assert read_cursor_at(parent, cursor.name, "peer") == 7
        assert cursor_exists_at(parent, cursor.name, "peer")
        assert outside.read_bytes() == b"19"
        assert (nested / "outside.cursor").read_bytes() == b"23"
        assert sorted(path.name for path in root.iterdir()) == ["nested", cursor.name, journal.name]
    finally:
        os.close(parent)


@pytest.mark.parametrize("held", [False, True])
@pytest.mark.parametrize("cursor", [-1, True, 10**MAX_CURSOR_BYTES])
def test_public_cursor_writer_refuses_unreadable_value_before_mutation(
    tmp_path: Path, held: bool, cursor: int
) -> None:
    """Both writers preserve valid storage when a cursor cannot be read back.

    Parameters
    ----------
    tmp_path : Path
        Actual private journal and cursor retained across the refused update.
    held : bool
        Exercise path-based or held-directory cursor replacement.
    cursor : int
        Negative, boolean, or oversized actual caller value.
    """
    root = tmp_path / "cursor-value-boundary"
    ensure_owner_directory(root, label="journal directory")
    path = root / "peer.cursor"
    journal = root / "peer.jsonl"
    append_journal(journal, "peer", b"retained\n")
    replace_cursor(path, "peer", 7)
    parent = open_owner_directory_nofollow(root, label="cursor directory")
    assert parent is not None
    try:
        with pytest.raises(JournalIntegrityError) as refused:
            if held:
                replace_cursor_at(parent, path.name, "peer", cursor)
            else:
                replace_cursor(path, "peer", cursor)
        assert str(refused.value) == (
            "cursor for 'peer' must be a non-negative integer below " + str(10**MAX_CURSOR_BYTES)
        )
        assert read_cursor_at(parent, path.name, "peer") == 7
        assert read_journal(journal, "peer") == b"retained\n"
        assert sorted(p.name for p in root.iterdir()) == [path.name, journal.name]
        replace_cursor_at(parent, path.name, "peer", 0)
        assert read_cursor(path, "peer") == 0
        largest = 10**MAX_CURSOR_BYTES - 1
        replace_cursor(path, "peer", largest)
        assert path.stat().st_size == MAX_CURSOR_BYTES
        assert read_cursor_at(parent, path.name, "peer") == largest
    finally:
        os.close(parent)


@pytest.mark.parametrize("damaged", [b"\xff", b"not-a-decimal\n"])
def test_public_cursor_reader_preserves_corrupt_bytes_and_recovers_after_explicit_restore(
    tmp_path: Path, damaged: bytes
) -> None:
    """Actual invalid cursor bytes refuse and remain available for operator recovery."""
    root = tmp_path / "cursor-recovery"
    ensure_owner_directory(root, label="cursor directory")
    path = root / "peer.cursor"
    replace_cursor(path, "peer", 7)
    original = path.read_bytes()
    atomic_replace_bytes(path, damaged, label="damaged cursor")
    with pytest.raises(JournalIntegrityError):
        read_cursor(path, "peer")
    assert path.read_bytes() == damaged
    atomic_replace_bytes(path, original, label="restored cursor")
    assert read_cursor(path, "peer") == 7


def test_public_append_size_refusal_preserves_the_existing_journal_and_cursor(
    tmp_path: Path,
) -> None:
    """An oversized real append refuses before changing either durable storage leaf."""
    root = tmp_path / "bounded-append"
    ensure_owner_directory(root, label="journal directory")
    journal = root / "peer.jsonl"
    cursor = root / "peer.cursor"
    append_journal(journal, "peer", b"original\n")
    replace_cursor(cursor, "peer", 1)
    with pytest.raises(JournalIntegrityError, match="exceeds"):
        append_journal(journal, "peer", b"x" * (MAX_JOURNAL_APPEND_BYTES + 1))
    assert read_journal(journal, "peer") == b"original\n"
    assert read_cursor(cursor, "peer") == 1
    assert sorted(path.name for path in root.iterdir()) == [cursor.name, journal.name]


def test_public_storage_refuses_a_real_redirected_parent_without_mutating_its_target(
    tmp_path: Path,
) -> None:
    """All path storage entry points refuse a linked parent and preserve original data."""
    root = tmp_path / "real-storage"
    ensure_owner_directory(root, label="journal directory")
    journal = root / "peer.jsonl"
    cursor = root / "peer.cursor"
    append_journal(journal, "peer", b"original\n")
    replace_cursor(cursor, "peer", 1)
    alias = tmp_path / "PRIVATE_PARENT_MARKER"
    alias.symlink_to(root, target_is_directory=True)
    with pytest.raises(JournalIntegrityError, match="^journal for 'peer' is unreadable$"):
        read_journal(alias / journal.name, "peer")
    with pytest.raises(JournalIntegrityError, match="^cursor file for 'peer' is unreadable$"):
        read_cursor(alias / cursor.name, "peer")
    with pytest.raises(JournalIntegrityError, match="^cannot persist journal for 'peer'$"):
        append_journal(alias / journal.name, "peer", b"must-not-append\n")
    with pytest.raises(JournalIntegrityError, match="^cannot persist cursor for 'peer'$"):
        replace_cursor(alias / cursor.name, "peer", 2)
    assert read_journal(journal, "peer") == b"original\n"
    assert read_cursor(cursor, "peer") == 1
    assert alias.is_symlink()
    assert sorted(path.name for path in root.iterdir()) == [cursor.name, journal.name]


@pytest.mark.parametrize("held", [False, True])
def test_public_append_refuses_a_full_active_journal_and_recovers_after_restoration(
    tmp_path: Path, held: bool
) -> None:
    """Refuse an actual full journal before appending, retaining cursor and recovery.

    Parameters
    ----------
    tmp_path : Path
        Disposable directory for the real bounded storage fixture.
    held : bool
        Exercise the path writer or the held-directory writer.
    """
    root = tmp_path / "full-journal"
    ensure_owner_directory(root, label="journal directory")
    journal = root / "peer.jsonl"
    cursor = root / "peer.cursor"
    original = b"original\n"
    append_journal(journal, "peer", original)
    replace_cursor(cursor, "peer", 7)
    os.truncate(journal, MAX_ACTIVE_JOURNAL_BYTES)
    parent = open_owner_directory_nofollow(root, label="journal directory")
    assert parent is not None
    before = journal.stat()
    try:
        with pytest.raises(JournalIntegrityError, match="^cannot persist journal for 'peer'$"):
            if held:
                append_journal_at(parent, journal.name, "peer", b"must-not-append\n")
            else:
                append_journal(journal, "peer", b"must-not-append\n")
        after = journal.stat()
        assert (after.st_dev, after.st_ino, after.st_size) == (
            before.st_dev,
            before.st_ino,
            MAX_ACTIVE_JOURNAL_BYTES,
        )
        with journal.open("rb") as retained:
            assert retained.read(len(original)) == original
        assert read_cursor_at(parent, cursor.name, "peer") == 7
        assert sorted(path.name for path in root.iterdir()) == [cursor.name, journal.name]
    finally:
        os.close(parent)
        os.truncate(journal, len(original))
    append_journal(journal, "peer", b"recovered\n")
    assert read_journal(journal, "peer") == original + b"recovered\n"
    assert read_cursor(cursor, "peer") == 7


@pytest.mark.parametrize("held", [False, True])
@pytest.mark.parametrize("kind", ["hardlink", "nonregular"])
def test_public_append_refuses_linked_or_nonregular_objects_without_mutation(
    tmp_path: Path, held: bool, kind: str
) -> None:
    """Refuse actual unsafe journal objects and recover without changing peer state.

    Parameters
    ----------
    tmp_path : Path
        Disposable private journal directory.
    held : bool
        Exercise path-based or held-directory append.
    kind : str
        A real hardlink, or a POSIX FIFO with a reader/native directory.
    """
    root = tmp_path / "journal-object-boundary"
    ensure_owner_directory(root, label="journal directory")
    journal = root / "peer.jsonl"
    cursor = root / "peer.cursor"
    unsafe = root / "unsafe.jsonl"
    original = b"retained\n"
    append_journal(journal, "peer", original)
    replace_cursor(cursor, "peer", 7)
    reader = -1
    if kind == "hardlink":
        os.link(journal, unsafe)
        assert unsafe.stat().st_nlink == journal.stat().st_nlink == 2
    elif os.name == "posix":
        os.mkfifo(unsafe, 0o600)
        reader = os.open(unsafe, os.O_RDONLY | os.O_NONBLOCK)
    else:
        ensure_owner_directory(unsafe, label="nonregular journal fixture")
    before = unsafe.stat()
    parent = open_owner_directory_nofollow(root, label="journal directory")
    assert parent is not None
    try:
        with pytest.raises(JournalIntegrityError, match="^cannot persist journal for 'peer'$"):
            if held:
                append_journal_at(parent, unsafe.name, "peer", b"must-not-append\n")
            else:
                append_journal(unsafe, "peer", b"must-not-append\n")
        after = unsafe.stat()
        assert (after.st_dev, after.st_ino, after.st_mode, after.st_nlink, after.st_size) == (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_nlink,
            before.st_size,
        )
        assert journal.read_bytes() == original
        if kind == "hardlink":
            assert unsafe.read_bytes() == original
        assert read_cursor_at(parent, cursor.name, "peer") == 7
        assert sorted(path.name for path in root.iterdir()) == [
            cursor.name,
            journal.name,
            unsafe.name,
        ]
    finally:
        os.close(parent)
        if reader >= 0:
            os.close(reader)
        if unsafe.is_dir():
            unsafe.rmdir()
        else:
            unsafe.unlink()
    append_journal(journal, "peer", b"recovered\n")
    assert read_journal(journal, "peer") == original + b"recovered\n"
    assert read_cursor(cursor, "peer") == 7


def test_public_storage_refuses_a_held_regular_file_as_its_parent_and_recovers(
    tmp_path: Path,
) -> None:
    """Map actual invalid parent-object failures without changing valid storage.

    Parameters
    ----------
    tmp_path : Path
        Disposable owned directory retaining journal and cursor generations.
    """
    root = tmp_path / "parent-object-boundary"
    ensure_owner_directory(root, label="journal directory")
    journal = root / "peer.jsonl"
    cursor = root / "peer.cursor"
    append_journal(journal, "peer", b"retained\n")
    replace_cursor(cursor, "peer", 7)
    descriptor = os.open(cursor, os.O_RDONLY)
    try:
        with pytest.raises(OSError) as metadata_refusal:
            stat_at(descriptor, "attempt.jsonl")
        assert metadata_refusal.value.errno == errno.ENOTDIR
        assert metadata_refusal.value.strerror == "metadata parent must be a directory"
        with pytest.raises(JournalIntegrityError, match="^journal for 'peer' is unreadable$"):
            read_journal_at(descriptor, "attempt.jsonl", "peer")
        with pytest.raises(JournalIntegrityError, match="^cursor file for 'peer' is unreadable$"):
            read_cursor_at(descriptor, "attempt.cursor", "peer")
        with pytest.raises(JournalIntegrityError, match="^cursor file for 'peer' is unreadable$"):
            cursor_exists_at(descriptor, "attempt.cursor", "peer")
        with pytest.raises(JournalIntegrityError, match="^cannot persist journal for 'peer'$"):
            append_journal_at(descriptor, "attempt.jsonl", "peer", b"must-not-append\n")
        with pytest.raises(JournalIntegrityError, match="^cannot persist cursor for 'peer'$"):
            replace_cursor_at(descriptor, "attempt.cursor", "peer", 8)
        assert journal.read_bytes() == b"retained\n"
        assert cursor.read_bytes() == b"7"
        assert sorted(path.name for path in root.iterdir()) == [cursor.name, journal.name]
    finally:
        os.close(descriptor)
    append_journal(journal, "peer", b"recovered\n")
    replace_cursor(cursor, "peer", 8)
    assert read_journal(journal, "peer") == b"retained\nrecovered\n"
    assert read_cursor(cursor, "peer") == 8


def test_append_journal_fails_closed_without_secure_directory_capability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Appending refuses when POSIX O_DIRECTORY support is unavailable."""
    if os.name != "posix":
        return
    root = tmp_path / "append-capability"
    ensure_owner_directory(root, label="journal directory")
    journal = root / "peer.jsonl"
    append_journal(journal, "peer", b"first\n")
    monkeypatch.setattr(os, "O_DIRECTORY", 0)

    with pytest.raises(JournalIntegrityError, match="^cannot persist journal for 'peer'$"):
        append_journal(journal, "peer", b"second\n")

    monkeypatch.undo()
    assert read_journal(journal, "peer") == b"first\n"
