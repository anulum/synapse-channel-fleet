# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual directory namespace and read-only custody tests
"""Qualify public read-only state and distinct peer names on each host kernel."""

from __future__ import annotations

import ctypes
import errno
import os
from pathlib import Path

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from synapse_fleet.claim_forward_status import ForwardStatusError, read_forward_status
from synapse_fleet.journal_atomic import ensure_owner_directory, open_owner_directory_nofollow
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_filesystem import names_at
from synapse_fleet.peer_journal import PeerJournal


def _make_uninitialised_owned_directory(root: Path) -> None:
    """Create an actual owner-only directory with the native case flag disabled."""
    if os.name != "nt":
        root.mkdir(mode=0o700)
        return
    from synapse_fleet.journal_windows import open_directory, reopen_directory_for_write
    from synapse_fleet.nt_file_api import native_file_api
    from synapse_fleet.nt_file_ops import open_leaf_at

    parent = open_directory(root.parent, owner_only=False)
    try:
        writable = reopen_directory_for_write(parent)
        try:
            descriptor = open_leaf_at(
                writable, root.name, kind="directory", access="write", disposition="create"
            )
            try:
                native_file_api().set_information(descriptor, ctypes.c_uint32(0), 71)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.fsync(writable)
        finally:
            os.close(writable)
    finally:
        os.close(parent)


def _native_case_flag(root: Path) -> int:
    """Query the real directory flag without requiring or configuring it."""
    from synapse_fleet.journal_windows import open_directory
    from synapse_fleet.nt_file_api import native_file_api
    from synapse_fleet.nt_file_types import IoStatusBlock

    descriptor = open_directory(root, owner_only=False)
    try:
        api = native_file_api()
        flag = ctypes.c_uint32()
        status = IoStatusBlock()
        api.check_status(
            int(
                api.function("nt", "NtQueryInformationFile")(
                    api.handle(descriptor),
                    ctypes.byref(status),
                    ctypes.byref(flag),
                    ctypes.sizeof(flag),
                    71,
                )
            )
        )
        return int(flag.value)
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("surface", ["counter", "journal"])
def test_public_readers_preserve_uninitialised_owned_directory(
    tmp_path: Path, surface: str
) -> None:
    """A read refuses an uninitialised native namespace without modifying it."""
    root = tmp_path / "uninitialised-state"
    _make_uninitialised_owned_directory(root)
    before = root.stat()
    if os.name == "nt":
        assert _native_case_flag(root) == 0
        error = ForwardStatusError if surface == "counter" else JournalIntegrityError
        with pytest.raises(error) as refused:
            if surface == "counter":
                read_forward_status(root)
            else:
                PeerJournal(root, create=False).peers()
        expected = (
            "claim-forward status directory is unavailable"
            if surface == "counter"
            else "cannot open Fleet state directory"
        )
        assert str(refused.value) == expected
        assert _native_case_flag(root) == 0
    elif surface == "counter":
        assert read_forward_status(root) is None
    else:
        assert PeerJournal(root, create=False).peers() == []
    after = root.stat()
    assert (after.st_ino, after.st_ctime_ns, after.st_mtime_ns) == (
        before.st_ino,
        before.st_ctime_ns,
        before.st_mtime_ns,
    )
    assert list(root.iterdir()) == []
    ensure_owner_directory(root, label="explicitly initialised owned state")
    if os.name == "nt":
        assert _native_case_flag(root) == 1
    assert read_forward_status(root) is None
    assert PeerJournal(root, create=False).peers() == []
    assert list(root.iterdir()) == []


def test_populated_native_namespace_requires_explicit_migration(tmp_path: Path) -> None:
    """Existing evidence remains intact when its namespace cannot be configured."""
    root = tmp_path / "populated-state"
    _make_uninitialised_owned_directory(root)
    sentinel = root / "sentinel"
    sentinel.write_bytes(b"owned evidence must remain unchanged")
    if os.name == "nt":
        with pytest.raises(JournalIntegrityError, match="cannot prepare"):
            ensure_owner_directory(root, label="populated owned state")
        assert _native_case_flag(root) == 0
    else:
        ensure_owner_directory(root, label="populated owned state")
    assert sentinel.read_bytes() == b"owned evidence must remain unchanged"
    assert sorted(p.name for p in root.iterdir()) == ["sentinel"]


def test_case_distinct_peer_identities_preserve_independent_replay(tmp_path: Path) -> None:
    """Peer names differing only in case retain distinct durable histories."""
    root = tmp_path / "case-distinct-peers"
    journal = PeerJournal(root)
    upper = StoredEvent(1, 1.0, EventKind.LEDGER_TASK, {"task_id": "Upper"})
    lower = StoredEvent(1, 2.0, EventKind.LEDGER_TASK, {"task_id": "lower"})
    with journal.writer_lock("case-distinct-owner"):
        assert journal.append_events("Peer", [upper]) == 1
        assert journal.append_events("peer", [lower]) == 1
        checkpoint = journal.create_checkpoint(clock=lambda: 3.0)
    reopened = PeerJournal(root, create=False)
    assert reopened.peers() == ["Peer", "peer"]
    assert reopened.read_events("Peer") == [upper]
    assert reopened.read_events("peer") == [lower]
    assert set(checkpoint.peers) == {"Peer", "peer"}
    assert reopened.verified_checkpoint() == checkpoint
    assert reopened.inspect("Peer").healthy
    assert reopened.inspect("peer").healthy


@pytest.mark.parametrize("surface", ["journal", "cursor"])
@pytest.mark.parametrize("codepoint,invalid_byte", [(0xD800, 0xFF), (0xDC00, 0xFE)])
def test_public_inventory_bounds_unpaired_native_names_without_losing_events(
    tmp_path: Path, surface: str, codepoint: int, invalid_byte: int
) -> None:
    """Native UTF-16 refuses safely; POSIX byte names and all durable events survive."""
    journal = PeerJournal(tmp_path / "unpaired-name-state")
    stored = StoredEvent(1, 1.0, EventKind.TASK_UPDATE, {"task_id": "unpaired-name-proof"})
    assert journal.append_events("peer", [stored]) == 1
    paths = [journal.state_dir / "journal/peer.jsonl", journal.state_dir / "cursor/peer.cursor"]
    before = {path: path.read_bytes() for path in paths}
    directory = journal.state_dir / surface
    name = chr(codepoint) if os.name == "nt" else os.fsdecode(bytes([invalid_byte]))
    leaf = directory / (name + ".noise")
    leaf.write_bytes(b"actual unpaired filesystem name")
    with os.scandir(directory) as entries:
        assert leaf.name in [entry.name for entry in entries]
    descriptor = open_owner_directory_nofollow(directory, label="unpaired fixture directory")
    assert descriptor is not None
    identity = os.fstat(descriptor)
    try:
        if os.name == "nt":
            with pytest.raises(OSError) as refused:
                list(names_at(descriptor))
            assert refused.value.errno == errno.EINVAL
            assert refused.value.strerror == "native directory name is not valid Unicode"
        else:
            assert leaf.name in list(names_at(descriptor))
        retained = os.fstat(descriptor)
        assert (retained.st_dev, retained.st_ino) == (identity.st_dev, identity.st_ino)
    finally:
        os.close(descriptor)
    if os.name == "nt":
        expected = (
            "peer-journal directory is unreadable"
            if surface == "journal"
            else "peer-cursor directory is unreadable"
        )
        with pytest.raises(JournalIntegrityError) as refused_inventory:
            journal.peers()
        assert str(refused_inventory.value) == expected
    else:
        assert journal.peers() == ["peer"]
    assert leaf.read_bytes() == b"actual unpaired filesystem name"
    assert all(path.read_bytes() == contents for path, contents in before.items())
    assert journal.read_events("peer") == [stored]
    leaf.unlink()
    assert journal.peers() == ["peer"]
    assert journal.append_events("peer", [StoredEvent(2, 2.0, EventKind.TASK_UPDATE, {})]) == 2
    assert len(journal.read_events("peer")) == 2
