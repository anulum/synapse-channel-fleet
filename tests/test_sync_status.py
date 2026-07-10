# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the status surface
"""Snapshot write/read round-trip on real files."""

from synapse_fleet.sync_status import (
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


def test_read_without_snapshot_returns_none(tmp_path):
    assert read_status(tmp_path) is None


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
