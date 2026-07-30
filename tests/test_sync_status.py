# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the status surface
"""Snapshot write/read round-trip on real files."""

import json
import os
import stat

import pytest

from synapse_fleet import sync_status as sync_status_module
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.sync_status import (
    MAX_STATUS_BYTES,
    STATUS_FILE_NAME,
    PeerSyncStatus,
    SyncStatus,
    read_status,
    write_status,
)
from synapse_fleet.wire_compatibility import WireCompatibility


def _snapshot():
    return SyncStatus(
        local_id="fleet-a",
        written_at=12345.0,
        peers=[
            PeerSyncStatus(
                peer_id="hub-b",
                cursor=42,
                last_success_at=12340.0,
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


def test_round_trip_preserves_every_field(tmp_path):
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


def test_rewrite_replaces_previous_snapshot(tmp_path):
    write_status(tmp_path, _snapshot())
    write_status(tmp_path, SyncStatus(local_id="fleet-a", written_at=99.0))
    snapshot = read_status(tmp_path)
    assert snapshot["written_at"] == 99.0
    assert snapshot["peers"] == []


def test_writer_is_owner_only_and_replaces_a_temporary_symlink_without_following_it(tmp_path):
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


def test_writer_refuses_state_directory_swap_before_shared_replace(tmp_path, monkeypatch):
    state = tmp_path / "state"
    original = tmp_path / "original"
    redirect = tmp_path / "redirect"
    redirect.mkdir(mode=0o700)
    real_atomic_replace = sync_status_module.atomic_replace_bytes

    def swap_then_replace(path, data, *, label):
        state.rename(original)
        state.symlink_to(redirect, target_is_directory=True)
        real_atomic_replace(path, data, label=label)

    monkeypatch.setattr(sync_status_module, "atomic_replace_bytes", swap_then_replace)

    with pytest.raises(JournalIntegrityError, match="path component is not a directory"):
        write_status(state, _snapshot())

    assert list(original.iterdir()) == []
    assert list(redirect.iterdir()) == []


def test_reader_stays_bound_to_validated_directory_during_ordinary_swap(
    tmp_path,
    monkeypatch,
):
    state = tmp_path / "state"
    replacement = tmp_path / "replacement"
    original = tmp_path / "original"
    write_status(state, SyncStatus(local_id="validated-original", written_at=1.0))
    write_status(replacement, SyncStatus(local_id="replacement-other", written_at=2.0))
    real_read = sync_status_module.read_owner_only_file_at

    def swap_then_read(directory_descriptor, name, **kwargs):
        state.rename(original)
        replacement.rename(state)
        return real_read(directory_descriptor, name, **kwargs)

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
    ],
)
def test_reader_refuses_malformed_or_ambiguous_status(tmp_path, raw, message):
    path = tmp_path / "status.json"
    path.write_bytes(raw)
    path.chmod(0o600)
    with pytest.raises(JournalIntegrityError, match=message):
        read_status(tmp_path)


def test_reader_refuses_symlink_and_oversized_status(tmp_path):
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


def test_writer_refuses_non_finite_and_oversized_snapshots(tmp_path):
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


def test_reader_maps_status_metadata_failure_to_integrity_error(tmp_path, monkeypatch):
    status = tmp_path / "status.json"
    status.write_text("{}", encoding="utf-8")
    status.chmod(0o600)
    original_stat = os.stat

    def refuse_metadata(path, **kwargs):
        if path == STATUS_FILE_NAME:
            raise PermissionError("metadata denied")
        return original_stat(path, **kwargs)

    monkeypatch.setattr(sync_status_module.os, "stat", refuse_metadata)
    with pytest.raises(JournalIntegrityError, match="unavailable"):
        read_status(tmp_path)


def test_reader_refuses_redirected_empty_state_directory(tmp_path):
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    redirected = tmp_path / "redirected"
    redirected.symlink_to(target, target_is_directory=True)

    with pytest.raises(JournalIntegrityError, match="not a directory"):
        read_status(redirected)


def test_read_without_snapshot_returns_none(tmp_path):
    assert read_status(tmp_path) is None
    assert read_status(tmp_path / "missing") is None


def test_clock_skew_round_trips_through_the_snapshot(tmp_path):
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
    assert peers[0]["clock_skew_seconds"] == -1.25
    assert peers[1]["clock_skew_seconds"] is None
