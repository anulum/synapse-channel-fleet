# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the status surface
"""Snapshot write/read round-trip on real files."""

import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from synapse_fleet import sync_status as sync_status_module
from synapse_fleet.journal_atomic import atomic_replace_bytes
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.safe_input_files import DEFAULT_MAX_INPUT_FILE_BYTES, read_owner_only_file_at
from synapse_fleet.sync_status import (
    MAX_STATUS_BYTES,
    MAX_STATUS_PEERS,
    STATUS_FILE_NAME,
    PeerSyncStatus,
    SyncStatus,
    read_status,
    write_status,
)
from synapse_fleet.wire_compatibility import WireCompatibility


def _snapshot() -> SyncStatus:
    """Provide actual peer progress, wire and failure fields for persisted round trips."""
    return SyncStatus(
        local_id="fleet-a",
        written_at=12345.0,
        peers=[
            PeerSyncStatus(
                peer_id="hub-b",
                cursor=42,
                last_success_at=12340.0,
                earlier_failures=2,
                next_attempt_at=12345.0,
                wire_compatibility=WireCompatibility(
                    local_version=2,
                    peer_version=1,
                    effective_version=1,
                    warning="peer wire protocol version 1 is older than local version 2",
                    observed_at=12340.0,
                ),
                caught_up=False,
                budget_exhausted_reason="pages",
                last_cycle_pages=4,
                last_cycle_events=80,
                last_cycle_elapsed_seconds=1.25,
            ),
            PeerSyncStatus(
                peer_id="hub-c",
                cursor=0,
                consecutive_failures=3,
                last_error="ConnectionError: refused",
                next_attempt_at=12400.0,
            ),
        ],
    )


def test_round_trip_preserves_every_field(tmp_path: Path) -> None:
    """Round-trip all persisted status, peer progress and wire observation fields."""
    write_status(tmp_path, _snapshot())
    snapshot = read_status(tmp_path)
    assert snapshot == {
        "local_id": "fleet-a",
        "written_at": 12345.0,
        "peers": [
            {
                "peer_id": "hub-b",
                "cursor": 42,
                "last_success_at": 12340.0,
                "consecutive_failures": 0,
                "earlier_failures": 2,
                "last_error": None,
                "next_attempt_at": 12345.0,
                "clock_skew_seconds": None,
                "wire_compatibility": {
                    "local_version": 2,
                    "peer_version": 1,
                    "effective_version": 1,
                    "warning": "peer wire protocol version 1 is older than local version 2",
                    "observed_at": 12340.0,
                },
                "caught_up": False,
                "budget_exhausted_reason": "pages",
                "last_cycle_pages": 4,
                "last_cycle_events": 80,
                "last_cycle_elapsed_seconds": 1.25,
            },
            {
                "peer_id": "hub-c",
                "cursor": 0,
                "last_success_at": None,
                "consecutive_failures": 3,
                "earlier_failures": 0,
                "last_error": "ConnectionError: refused",
                "next_attempt_at": 12400.0,
                "clock_skew_seconds": None,
                "wire_compatibility": None,
                "caught_up": None,
                "budget_exhausted_reason": None,
                "last_cycle_pages": 0,
                "last_cycle_events": 0,
                "last_cycle_elapsed_seconds": None,
            },
        ],
    }


def test_rewrite_replaces_previous_snapshot(tmp_path: Path) -> None:
    """Replace the previous status document with the new timestamp and peer set."""
    write_status(tmp_path, _snapshot())
    write_status(tmp_path, SyncStatus(local_id="fleet-a", written_at=99.0))
    snapshot = read_status(tmp_path)
    assert snapshot is not None
    assert snapshot["written_at"] == 99.0
    assert snapshot["peers"] == []


def test_writer_is_owner_only_and_replaces_a_temporary_symlink_without_following_it(
    tmp_path: Path,
) -> None:
    """Publish privately without modifying a target reached by a temporary symlink."""
    victim = tmp_path / "victim.txt"
    victim.write_text("preserve", encoding="utf-8")
    (tmp_path / "status.json.new").symlink_to(victim)
    previous = os.umask(0o022)
    try:
        path = write_status(tmp_path, _snapshot())
    finally:
        os.umask(previous)

    assert victim.read_text(encoding="utf-8") == "preserve"
    assert not path.is_symlink()
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_writer_refuses_state_directory_swap_before_shared_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refuse a redirected state directory before publishing into its target."""
    state = tmp_path / "state"
    original = tmp_path / "original"
    redirect = tmp_path / "redirect"
    redirect.mkdir(mode=0o700)
    real_atomic_replace = atomic_replace_bytes

    def swap_then_replace(
        path: Path, data: bytes, *, label: str, allow_open_readers: bool = False
    ) -> None:
        """Redirect the state pathname before publication without dropping sharing options."""
        state.rename(original)
        state.symlink_to(redirect, target_is_directory=True)
        real_atomic_replace(path, data, label=label, allow_open_readers=allow_open_readers)

    monkeypatch.setattr(sync_status_module, "atomic_replace_bytes", swap_then_replace)

    with pytest.raises(JournalIntegrityError, match="cannot open sync status snapshot directory"):
        write_status(state, _snapshot())

    assert list(original.iterdir()) == []
    assert list(redirect.iterdir()) == []


def test_reader_stays_bound_to_validated_directory_during_ordinary_swap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Read the admitted status descriptor after its directory pathname changes."""
    state = tmp_path / "state"
    replacement = tmp_path / "replacement"
    original = tmp_path / "original"
    write_status(state, SyncStatus(local_id="validated-original", written_at=1.0))
    write_status(replacement, SyncStatus(local_id="replacement-other", written_at=2.0))
    real_read = read_owner_only_file_at

    def swap_then_read(
        directory_descriptor: int,
        name: str,
        *,
        label: str,
        max_bytes: int = DEFAULT_MAX_INPUT_FILE_BYTES,
        expected_posix_mode: int | None = None,
        require_single_link: bool = False,
        require_read_only: bool = False,
        allow_replacement: bool = False,
    ) -> bytes:
        """Swap the real pathname while the public reader retains its validated descriptor."""
        state.rename(original)
        replacement.rename(state)
        return real_read(
            directory_descriptor,
            name,
            label=label,
            max_bytes=max_bytes,
            expected_posix_mode=expected_posix_mode,
            require_single_link=require_single_link,
            require_read_only=require_read_only,
            allow_replacement=allow_replacement,
        )

    monkeypatch.setattr(sync_status_module, "read_owner_only_file_at", swap_then_read)

    snapshot = read_status(state)

    assert snapshot is not None
    assert snapshot["local_id"] == "validated-original"
    assert json.loads((state / STATUS_FILE_NAME).read_text())["local_id"] == "replacement-other"


@pytest.mark.parametrize(
    "raw, message",
    [
        (b"{", "invalid"),
        (b"[]", "JSON object"),
        (
            b'{"local_id":"a","local_id":"b","written_at":1,"peers":[]}',
            "repeats field",
        ),
        (b'{"local_id":"a","written_at":NaN,"peers":[]}', "invalid"),
        (b'{"local_id":"a","written_at":1' + b"0" * 400 + b',"peers":[]}', "finite written_at"),
    ],
)
def test_reader_refuses_malformed_or_ambiguous_status(
    tmp_path: Path, raw: bytes, message: str
) -> None:
    """Refuse malformed, duplicate-key and non-finite persisted status documents."""
    path = tmp_path / "status.json"
    path.write_bytes(raw)
    path.chmod(0o600)
    with pytest.raises(JournalIntegrityError, match=message):
        read_status(tmp_path)


def test_reader_refuses_symlink_and_oversized_status(tmp_path: Path) -> None:
    """Refuse redirected, writable-by-others and oversized status files."""
    target = tmp_path / "target.json"
    target.write_text(json.dumps(_snapshot().to_dict()), encoding="utf-8")
    status = tmp_path / "status.json"
    status.symlink_to(target)
    with pytest.raises(JournalIntegrityError, match="unavailable"):
        read_status(tmp_path)

    status.unlink()
    target.chmod(0o600)
    os.link(target, status)
    with pytest.raises(JournalIntegrityError, match="exactly one link"):
        read_status(tmp_path)

    status.unlink()
    status.write_bytes(b" " * (MAX_STATUS_BYTES + 1))
    status.chmod(0o600)
    with pytest.raises(JournalIntegrityError, match="exceeds"):
        read_status(tmp_path)


def test_writer_refuses_non_finite_and_oversized_snapshots(tmp_path: Path) -> None:
    """Refuse non-finite timestamps and excessive encoded snapshots before writing."""
    with pytest.raises(JournalIntegrityError, match="cannot encode"):
        write_status(tmp_path, SyncStatus(local_id="fleet-a", written_at=float("nan")))

    oversized = SyncStatus(
        local_id="fleet-a",
        written_at=1.0,
        peers=[
            PeerSyncStatus(
                peer_id="hub-b",
                cursor=0,
                last_error="x" * MAX_STATUS_BYTES,
            )
        ],
    )
    with pytest.raises(JournalIntegrityError, match="exceeds"):
        write_status(tmp_path, oversized)


def test_reader_maps_status_metadata_failure_to_integrity_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Expose a bounded integrity error when status metadata cannot be read."""
    status = tmp_path / "status.json"
    status.write_text("{}", encoding="utf-8")
    status.chmod(0o600)

    def refuse_metadata(
        path: int | str | os.PathLike[str],
        *,
        dir_fd: int | None = None,
        follow_symlinks: bool = True,
    ) -> os.stat_result:
        """Refuse the status metadata operation, the only stat the reader makes."""
        assert path == STATUS_FILE_NAME and dir_fd is not None and not follow_symlinks
        raise PermissionError("metadata denied")

    monkeypatch.setattr(os, "stat", refuse_metadata)
    with pytest.raises(JournalIntegrityError, match="unavailable"):
        read_status(tmp_path)


def test_reader_refuses_redirected_empty_state_directory(tmp_path: Path) -> None:
    """Refuse a redirected directory even when it contains no status snapshot."""
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    redirected = tmp_path / "redirected"
    redirected.symlink_to(target, target_is_directory=True)

    with pytest.raises(JournalIntegrityError, match="not a directory"):
        read_status(redirected)


def test_read_without_snapshot_returns_none(tmp_path: Path) -> None:
    """Return absence for an empty state directory and a missing state directory."""
    assert read_status(tmp_path) is None
    assert read_status(tmp_path / "missing") is None


def test_clock_skew_round_trips_through_the_snapshot(tmp_path: Path) -> None:
    """Persist signed clock skew and preserve a peer with no skew observation."""
    status = SyncStatus(
        local_id="fleet-a",
        written_at=1000.0,
        peers=[
            PeerSyncStatus(peer_id="hub-b", cursor=7, clock_skew_seconds=-1.25),
            PeerSyncStatus(peer_id="hub-c", cursor=0),
        ],
    )
    write_status(tmp_path, status)
    snapshot = read_status(tmp_path)
    assert snapshot is not None
    peers = snapshot["peers"]
    assert isinstance(peers, list)
    assert peers[0]["clock_skew_seconds"] == -1.25
    assert peers[1]["clock_skew_seconds"] is None


def test_versioned_writer_generation_round_trip_and_invalid_field_refusal(tmp_path: Path) -> None:
    """Persist writer identity and refuse an invalid generation before publication."""
    status = SyncStatus(
        local_id="fleet-a",
        written_at=1000.0,
        writer_generation=(12, 34, "a" * 32),
    )
    write_status(tmp_path, status)
    document = read_status(tmp_path)
    assert document is not None
    assert document["writer_generation"] == {
        "version": 1,
        "device": 12,
        "inode": 34,
        "marker": "a" * 32,
    }

    path = tmp_path / STATUS_FILE_NAME
    for invalid in (None, {"version": 2, "device": 12, "inode": 34, "marker": "a" * 32}):
        malformed = dict(document)
        malformed["writer_generation"] = invalid
        path.write_text(json.dumps(malformed), encoding="utf-8")
        with pytest.raises(JournalIntegrityError, match="writer generation"):
            read_status(tmp_path)


@pytest.mark.parametrize(
    "generation",
    [
        {"version": True, "device": 12, "inode": 34, "marker": "a" * 32},
        {"version": 1, "device": True, "inode": 34, "marker": "a" * 32},
        {"version": 1, "device": -1, "inode": 34, "marker": "a" * 32},
        {"version": 1, "device": 12, "inode": "34", "marker": "a" * 32},
        {"version": 1, "device": 12, "inode": 34, "marker": "A" * 32},
        {"version": 1, "device": 12, "inode": 34, "marker": "a" * 31},
        {"version": 1, "device": 12, "inode": 34, "marker": 123},
    ],
)
def test_reader_refuses_forged_writer_generation_on_disk(
    tmp_path: Path, generation: object
) -> None:
    """Refuse persisted writer-generation objects that violate the identity schema."""
    document = _snapshot().to_dict()
    document["writer_generation"] = generation
    path = tmp_path / STATUS_FILE_NAME
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(0o600)

    with pytest.raises(JournalIntegrityError, match="writer generation"):
        read_status(tmp_path)


@pytest.mark.parametrize(
    "mutation, message",
    [
        ({"local_id": ""}, "local_id"),
        ({"written_at": True}, "written_at"),
        ({"peers": {}}, "peer array"),
        ({"peers": [None]}, "must be an object"),
        ({"peers": [{"peer_id": "", "cursor": 0, "consecutive_failures": 0}]}, "peer_id"),
        ({"peers": [{"peer_id": "a", "cursor": True, "consecutive_failures": 0}]}, "cursor"),
        ({"peers": [{"peer_id": "a", "cursor": 0, "consecutive_failures": -1}]}, "failure count"),
        (
            {"peers": [{"peer_id": "a", "cursor": 0, "consecutive_failures": 0, "last_error": 7}]},
            "last_error",
        ),
        (
            {
                "peers": [
                    {"peer_id": "a", "cursor": 0, "consecutive_failures": 0},
                    {"peer_id": "a", "cursor": 1, "consecutive_failures": 0},
                ]
            },
            "repeats peer",
        ),
    ],
)
def test_reader_refuses_invalid_status_fields_on_disk(
    tmp_path: Path, mutation: dict[str, object], message: str
) -> None:
    """Refuse invalid persisted status fields before exposing a decoded snapshot."""
    document = {"local_id": "fleet-a", "written_at": 1.0, "peers": []}
    document.update(mutation)
    path = tmp_path / STATUS_FILE_NAME
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(0o600)

    with pytest.raises(JournalIntegrityError, match=message):
        read_status(tmp_path)


def test_reader_refuses_status_with_too_many_real_peer_rows(tmp_path: Path) -> None:
    """Refuse an on-disk snapshot whose peer list exceeds the declared bound."""
    document = {
        "local_id": "fleet-a",
        "written_at": 1.0,
        "peers": [
            {"peer_id": f"peer-{index}", "cursor": 0, "consecutive_failures": 0}
            for index in range(MAX_STATUS_PEERS + 1)
        ],
    }
    path = tmp_path / STATUS_FILE_NAME
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(0o600)

    with pytest.raises(JournalIntegrityError, match="peer safety bound"):
        read_status(tmp_path)


def test_writer_refuses_invalid_python_caller_value_before_publication(tmp_path: Path) -> None:
    """Refuse a non-string error value before creating the status file."""
    invalid_error: Any = tmp_path / "error.txt"
    status = SyncStatus(
        local_id="fleet-a",
        written_at=1.0,
        peers=[PeerSyncStatus(peer_id="peer-a", cursor=0, last_error=invalid_error)],
    )
    with pytest.raises(JournalIntegrityError, match="cannot encode"):
        write_status(tmp_path, status)
    assert not (tmp_path / STATUS_FILE_NAME).exists()


def test_export_error_round_trips_and_invalid_type_refuses(tmp_path: Path) -> None:
    """Persist optional export_error when set, omit when None, and refuse non-strings."""
    write_status(tmp_path, SyncStatus(local_id="fleet-a", written_at=10.0))
    clean = read_status(tmp_path)
    assert clean is not None
    assert "export_error" not in clean

    write_status(
        tmp_path,
        SyncStatus(
            local_id="fleet-a",
            written_at=20.0,
            export_error="complete export exceeds byte limit",
        ),
    )
    degraded = read_status(tmp_path)
    assert degraded is not None
    assert degraded["export_error"] == "complete export exceeds byte limit"

    path = tmp_path / STATUS_FILE_NAME
    bad = dict(degraded)
    bad["export_error"] = 42
    path.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(JournalIntegrityError, match="export_error"):
        read_status(tmp_path)
