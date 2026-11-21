# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real daemon status parity and custody tests
"""Exercise held-root status reads, publication and refusals on the actual host."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from types import FrameType
from typing import cast

import pytest

from synapse_fleet.cli import main
from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    durable_rename,
    ensure_owner_directory,
    open_owner_directory_nofollow,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.sync_status import (
    MAX_STATUS_BYTES,
    MAX_STATUS_PEERS,
    PeerSyncStatus,
    SyncStatus,
    read_status,
    read_status_at,
    write_status,
    write_status_at,
)


@pytest.mark.parametrize("held_writer", [False, True])
def test_snapshot_publication_keeps_a_held_reader_generation(
    tmp_path: Path,
    held_writer: bool,
) -> None:
    """Publish a new snapshot while a real reader retains the previous file.

    Native readers share deletion but still exclude in-place mutation. The
    publisher and a new public reader see the new generation; the retained
    handle continues to read the complete old document.
    """
    state = tmp_path / "snapshot-reader"
    first = SyncStatus("snapshot-reader", 1.0)
    second = SyncStatus("snapshot-reader", 2.0)
    path = write_status(state, first)
    original = path.read_bytes()
    directory = open_owner_directory_nofollow(state, label="snapshot reader fixture")
    assert directory is not None
    if os.name == "nt":
        from synapse_fleet.nt_file_ops import open_leaf_at

        reader = open_leaf_at(directory, path.name, allow_replacement=True)
    else:
        reader = os.open(path.name, os.O_RDONLY, dir_fd=directory)
    try:
        if os.name == "nt":
            with pytest.raises(OSError):
                writer = open_leaf_at(directory, path.name, access="write")
                os.close(writer)
        if held_writer:
            write_status_at(directory, second)
        else:
            write_status(state, second)
        assert os.read(reader, len(original) + 1) == original
        assert read_status(state) == second.to_dict()
        assert read_status_at(directory) == second.to_dict()
    finally:
        os.close(reader)
        os.close(directory)


@pytest.mark.parametrize("mutation", ["replace", "hardlink"])
def test_public_snapshot_read_reconciles_real_namespace_change(
    tmp_path: Path,
    mutation: str,
) -> None:
    """Change the actual namespace after admission without replacing reader operations.

    A profile observer pauses at the admitted descriptor boundary. It invokes
    the real publisher or creates a real alias; all reader and kernel calls
    remain unchanged. Only a native snapshot replacement admits the bytes it
    already held. A POSIX replacement is read again and returns the snapshot
    the publisher installed. An alias made during the read is still refused.
    """
    state = tmp_path / "public-reader-race"
    first = SyncStatus("public-reader-race", 1.0)
    second = SyncStatus("public-reader-race", 2.0)
    path = write_status(state, first)
    alias = state / "snapshot-alias.json"
    changed = False

    def observe(frame: FrameType, event: str, argument: object) -> None:
        """Perform one real mutation after the reader obtained its initial metadata."""
        nonlocal changed
        if (
            not changed
            and event == "c_call"
            and argument is os.read
            and frame.f_globals.get("__name__") == "synapse_fleet.safe_input_files"
            and frame.f_code.co_name == "_read_regular_file"
            and "metadata" in frame.f_locals
            and "raw" not in frame.f_locals
        ):
            changed = True
            if mutation == "replace":
                write_status(state, second)
            else:
                os.link(path, alias)

    previous = sys.getprofile()
    assert previous is None
    sys.setprofile(observe)
    try:
        if mutation == "hardlink":
            with pytest.raises(JournalIntegrityError, match="changed while it was being read"):
                read_status(state)
        elif os.name == "nt":
            assert read_status(state) == first.to_dict()
        else:
            assert read_status(state) == second.to_dict()
    finally:
        sys.setprofile(previous)
    assert changed
    if mutation == "hardlink":
        assert alias.read_bytes() == path.read_bytes()
        alias.unlink()
    assert read_status(state) == (second if mutation == "replace" else first).to_dict()


def test_snapshot_is_readable_before_publisher_releases_rename_handle(tmp_path: Path) -> None:
    """Read real published bytes while the native rename handle is still held.

    A profile observer pauses after the actual rename syscall completes,
    before its caller closes the publication handle. No filesystem call is
    replaced; Windows must admit reads and continue refusing in-place writes.
    """
    state = tmp_path / "publication-handle"
    first = SyncStatus("publication-handle", 1.0)
    second = SyncStatus("publication-handle", 2.0)
    write_status(state, first)
    observed = False

    def observe(frame: FrameType, event: str, argument: object) -> None:
        nonlocal observed
        native_rename = (
            event == "return"
            and frame.f_globals.get("__name__") == "synapse_fleet.nt_file_api"
            and frame.f_code.co_name == "set_information"
            and frame.f_locals.get("kind") == 65
        )
        posix_rename = event == "c_return" and argument is os.replace
        if not observed and (native_rename if os.name == "nt" else posix_rename):
            observed = True
            assert read_status(state) == second.to_dict()
            if os.name == "nt":
                from synapse_fleet.nt_file_ops import open_leaf_at

                parent = open_owner_directory_nofollow(state, label="publication observer")
                assert parent is not None
                try:
                    with pytest.raises(OSError):
                        writer = open_leaf_at(parent, "status.json", access="write")
                        os.close(writer)
                finally:
                    os.close(parent)

    assert sys.getprofile() is None
    sys.setprofile(observe)
    try:
        write_status(state, second)
    finally:
        sys.setprofile(None)
    assert observed
    assert read_status(state) == second.to_dict()
    assert sorted(path.name for path in state.iterdir()) == ["status.json"]


def _stable_metadata(metadata: os.stat_result) -> tuple[int, ...]:
    """Compare custody and content metadata; genuine reads may advance access time."""
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _invalid_status_documents() -> list[tuple[bytes, str]]:
    """Supply actual malformed operator documents for each public schema boundary."""
    cases = [
        (b"{PRIVATE_STATUS_MARKER", "invalid"),
        (b"[]", "JSON object"),
        (b"\xffPRIVATE_STATUS_MARKER", "invalid"),
        (
            b"[" * 16_384 + b"0" + b"]" * 16_384,
            "invalid",
        ),
        (b'{"local_id":"a","local_id":"b","written_at":1,"peers":[]}', "repeats field"),
        (b'{"local_id":"a","written_at":NaN,"peers":[]}', "invalid"),
    ]
    root: dict[str, object] = {"local_id": "schema-probe", "written_at": 1.0, "peers": []}
    generation: dict[str, object] = {
        "version": 1,
        "device": 12,
        "inode": 34,
        "marker": "a" * 32,
    }
    generations: list[object] = [None]
    for field, value in [
        ("version", 2),
        ("version", True),
        ("device", True),
        ("device", -1),
        ("inode", "34"),
        ("marker", "A" * 32),
        ("marker", "a" * 31),
        ("marker", 123),
    ]:
        generations.append({**generation, field: value})
    for invalid in generations:
        cases.append(
            (json.dumps({**root, "writer_generation": invalid}).encode(), "writer generation")
        )
    peer: dict[str, object] = {"peer_id": "peer-a", "cursor": 0, "consecutive_failures": 0}
    mutations: list[tuple[dict[str, object], str]] = [
        ({"local_id": ""}, "local_id"),
        ({"written_at": True}, "written_at"),
        ({"peers": {}}, "peer array"),
        ({"peers": [None]}, "must be an object"),
        ({"peers": [{**peer, "peer_id": ""}]}, "peer_id"),
        ({"peers": [{**peer, "cursor": True}]}, "cursor"),
        ({"peers": [{**peer, "consecutive_failures": -1}]}, "failure count"),
        ({"peers": [{**peer, "last_error": 7}]}, "last_error"),
        ({"peers": [peer, {**peer, "cursor": 1}]}, "repeats peer"),
    ]
    for mutation, message in mutations:
        cases.append((json.dumps({**root, **mutation}).encode(), message))
    return cases


def test_public_daemon_status_initial_absence_does_not_create_state(tmp_path: Path) -> None:
    """Distinguish a fresh state root from a missing snapshot without mutations."""
    state = tmp_path / "status-absence"
    assert read_status(state) is None
    assert not state.exists()
    ensure_owner_directory(state, label="status absence fixture")
    descriptor = open_owner_directory_nofollow(state, label="status absence fixture")
    assert descriptor is not None
    before = state.stat()
    try:
        assert read_status_at(descriptor) is None
        assert read_status(state) is None
        assert list(state.iterdir()) == []
        assert _stable_metadata(before) == _stable_metadata(state.stat())
    finally:
        os.close(descriptor)


def test_public_daemon_status_round_trip_and_cli_use_retained_generation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Publish and read the actual operator snapshot through both public readers and CLI."""
    state = tmp_path / "status-round-trip"
    original = SyncStatus(
        local_id="status-platform-probe",
        written_at=1.0,
        peers=[PeerSyncStatus(peer_id="offline-peer", cursor=7, consecutive_failures=1)],
    )
    path = write_status(state, original)
    descriptor = open_owner_directory_nofollow(state, label="status round trip")
    assert descriptor is not None
    try:
        metadata = os.fstat(descriptor)
        proposed = SyncStatus(
            local_id=original.local_id,
            written_at=2.0,
            peers=[PeerSyncStatus(peer_id="offline-peer", cursor=9)],
            writer_generation=(metadata.st_dev, metadata.st_ino, "a" * 32),
        )
        assert read_status_at(descriptor) == original.to_dict()
        write_status_at(descriptor, proposed)
        assert read_status_at(descriptor) == proposed.to_dict()
        assert read_status(state) == proposed.to_dict()
        assert json.loads(path.read_bytes()) == proposed.to_dict()
        assert main(["sync", "status", "--state-dir", str(state), "--json"]) == 0
        output = capsys.readouterr()
        assert output.err == ""
        assert json.loads(output.out) == proposed.to_dict()
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("kind", ["hardlink", "directory"])
def test_public_daemon_status_refuses_actual_unsafe_objects_and_recovers(
    tmp_path: Path, kind: str
) -> None:
    """Preserve the held generation and backup while refusing actual unsafe snapshot objects."""
    state = tmp_path / "status-object-refusal"
    original = SyncStatus(local_id="status-custody-probe", written_at=1.0)
    status = write_status(state, original)
    backup = state / "PRIVATE_STATUS_BACKUP"
    before = status.read_bytes()
    durable_rename(status, backup, label="status fixture backup")
    if kind == "hardlink":
        os.link(backup, status)
        assert status.stat().st_nlink == backup.stat().st_nlink == 2
    else:
        ensure_owner_directory(status, label="nonregular status fixture")
    metadata = status.stat()
    descriptor = open_owner_directory_nofollow(state, label="status refusal fixture")
    assert descriptor is not None
    try:
        with pytest.raises(JournalIntegrityError):
            read_status(state)
        with pytest.raises(JournalIntegrityError):
            read_status_at(descriptor)
        after = status.stat()
        assert (after.st_dev, after.st_ino, after.st_mode, after.st_nlink, after.st_size) == (
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_mode,
            metadata.st_nlink,
            metadata.st_size,
        )
        assert backup.read_bytes() == before
        if kind == "hardlink":
            assert status.read_bytes() == before
        else:
            assert list(status.iterdir()) == []
    finally:
        os.close(descriptor)
        if kind == "hardlink":
            status.unlink()
        else:
            status.rmdir()
        durable_rename(backup, status, label="status fixture restoration")
    assert read_status(state) == original.to_dict()
    recovered = SyncStatus(local_id=original.local_id, written_at=2.0)
    write_status(state, recovered)
    assert read_status(state) == recovered.to_dict()


def test_public_daemon_status_refuses_actual_closed_root_without_mutation(tmp_path: Path) -> None:
    """Bound a real invalid-descriptor read and preserve the existing snapshot."""
    state = tmp_path / "status-invalid-descriptor"
    original = SyncStatus(local_id="status-descriptor-probe", written_at=1.0)
    status = write_status(state, original)
    before, metadata = status.read_bytes(), status.stat()
    descriptor = open_owner_directory_nofollow(state, label="status descriptor fixture")
    assert descriptor is not None
    os.close(descriptor)
    with pytest.raises(JournalIntegrityError) as refusal:
        read_status_at(descriptor)
    assert str(refusal.value) == "sync status snapshot is unavailable"
    assert status.read_bytes() == before
    assert _stable_metadata(status.stat()) == _stable_metadata(metadata)
    assert read_status(state) == original.to_dict()


@pytest.mark.parametrize(
    ("raw", "message"),
    _invalid_status_documents(),
    ids=[f"schema-{i}" for i in range(len(_invalid_status_documents()))],
)
def test_public_daemon_status_refuses_protected_malformed_documents(
    tmp_path: Path, raw: bytes, message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Reach schema checks using genuine owner-protected publication on either OS."""
    state = tmp_path / "status-schema"
    ensure_owner_directory(state, label="status schema fixture")
    path = state / "status.json"
    atomic_replace_bytes(path, raw, label="status schema fixture")
    before = path.stat()
    with pytest.raises(JournalIntegrityError, match=message) as refusal:
        read_status(state)
    if message == "invalid":
        assert str(refusal.value) == "sync status snapshot is invalid"
    assert path.read_bytes() == raw and _stable_metadata(path.stat()) == _stable_metadata(before)
    assert main(["sync", "status", "--state-dir", str(state), "--json"]) == 1
    output = capsys.readouterr()
    assert output.out == "" and output.err == f"error: {refusal.value}\n"
    assert path.read_bytes() == raw and _stable_metadata(path.stat()) == _stable_metadata(before)
    recovered = SyncStatus(local_id="schema-probe", written_at=2.0)
    write_status(state, recovered)
    assert read_status(state) == recovered.to_dict()


def test_public_daemon_status_refuses_protected_peer_row_overflow(tmp_path: Path) -> None:
    """Reject an actual oversized peer array before exposing it to an operator."""
    state = tmp_path / "status-peer-limit"
    ensure_owner_directory(state, label="status peer bound fixture")
    document = {
        "local_id": "schema-peer-probe",
        "written_at": 1.0,
        "peers": [
            {"peer_id": f"peer-{index}", "cursor": 0, "consecutive_failures": 0}
            for index in range(MAX_STATUS_PEERS + 1)
        ],
    }
    raw = json.dumps(document).encode()
    path = state / "status.json"
    atomic_replace_bytes(path, raw, label="status peer bound fixture")
    before = path.stat()
    with pytest.raises(JournalIntegrityError, match="peer safety bound"):
        read_status(state)
    assert path.read_bytes() == raw and _stable_metadata(path.stat()) == _stable_metadata(before)
    recovered = SyncStatus(local_id="schema-peer-probe", written_at=2.0)
    write_status(state, recovered)
    assert read_status(state) == recovered.to_dict()


@pytest.mark.parametrize(
    "kind", ["nonfinite", "unsupported-caller", "nested-caller", "byte-overflow"]
)
def test_public_daemon_status_refuses_invalid_writer_before_publication(
    tmp_path: Path, kind: str
) -> None:
    """Preserve the previous real snapshot after invalid caller data or encoding bounds."""
    state = tmp_path / "status-writer-bound"
    original = SyncStatus(local_id="writer-probe", written_at=1.0)
    path = write_status(state, original)
    raw, before = path.read_bytes(), path.stat()
    if kind == "nonfinite":
        invalid = SyncStatus(local_id=original.local_id, written_at=float("nan"))
        message = "cannot encode"
    else:
        error = (
            cast(str, tmp_path / "unsupported-error.txt")
            if kind == "unsupported-caller"
            else "x" * MAX_STATUS_BYTES
        )
        if kind == "nested-caller":
            nested: object = "PRIVATE_STATUS_WRITER_MARKER"
            for _ in range(16_384):
                nested = [nested]
            error = cast(str, nested)
        invalid = SyncStatus(
            local_id=original.local_id,
            written_at=2.0,
            peers=[PeerSyncStatus(peer_id="peer-a", cursor=0, last_error=error)],
        )
        message = "exceeds" if kind == "byte-overflow" else "cannot encode"
    with pytest.raises(JournalIntegrityError, match=message) as refusal:
        write_status(state, invalid)
    if message == "cannot encode":
        assert str(refusal.value) == "cannot encode sync status snapshot"
    assert path.read_bytes() == raw and _stable_metadata(path.stat()) == _stable_metadata(before)
    assert read_status(state) == original.to_dict()
    recovered = SyncStatus(local_id=original.local_id, written_at=3.0)
    write_status(state, recovered)
    assert read_status(state) == recovered.to_dict()
