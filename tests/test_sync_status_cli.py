# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for sync status command presentation
"""Human and JSON rendering over persisted current and legacy status files."""

import json
from pathlib import Path

import pytest

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.sync_status import (
    MAX_STATUS_PEERS,
    PeerSyncStatus,
    SyncStatus,
    _validate_status_document,
    write_status,
)
from synapse_fleet.sync_status_cli import run_sync_status
from synapse_fleet.wire_compatibility import WireCompatibility


def test_missing_snapshot_exits_one(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Render an absence diagnostic and fail when no status snapshot exists."""
    assert run_sync_status(tmp_path, json_output=False) == 1
    assert "no status snapshot" in capsys.readouterr().err


def test_corrupt_snapshot_exits_one_without_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Render exactly the fixed corruption diagnostic without parser details."""
    path = tmp_path / "status.json"
    path.write_text("{", encoding="utf-8")
    path.chmod(0o600)

    assert run_sync_status(tmp_path, json_output=True) == 1

    error = capsys.readouterr().err
    assert error == "error: sync status snapshot is invalid\n"
    assert "Traceback" not in error


def test_invalid_snapshot_schema_exits_one_without_rendering(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refuse an invalid peer schema without printing a partial status view."""
    path = tmp_path / "status.json"
    path.write_text(
        '{"local_id":"fleet-a","written_at":1,"peers":{}}',
        encoding="utf-8",
    )
    path.chmod(0o600)

    assert run_sync_status(tmp_path, json_output=False) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: sync status snapshot has no peer array\n"


@pytest.mark.parametrize(
    "document, error",
    [
        ([], "JSON object"),
        ({"local_id": "", "written_at": 1, "peers": []}, "local_id"),
        ({"local_id": "a", "written_at": True, "peers": []}, "written_at"),
        ({"local_id": "a", "written_at": float("inf"), "peers": []}, "written_at"),
        ({"local_id": "a", "written_at": 1, "peers": [None]}, "must be an object"),
        (
            {
                "local_id": "a",
                "written_at": 1,
                "peers": [
                    {"peer_id": "", "cursor": 0, "consecutive_failures": 0, "last_error": None}
                ],
            },
            "peer_id",
        ),
        (
            {
                "local_id": "a",
                "written_at": 1,
                "peers": [
                    {"peer_id": "b", "cursor": True, "consecutive_failures": 0, "last_error": None}
                ],
            },
            "cursor",
        ),
        (
            {
                "local_id": "a",
                "written_at": 1,
                "peers": [
                    {"peer_id": "b", "cursor": 0, "consecutive_failures": -1, "last_error": None}
                ],
            },
            "failure count",
        ),
        (
            {
                "local_id": "a",
                "written_at": 1,
                "peers": [
                    {"peer_id": "b", "cursor": 0, "consecutive_failures": 0, "last_error": 7}
                ],
            },
            "last_error",
        ),
        (
            {
                "local_id": "a",
                "written_at": 1,
                "peers": [
                    {"peer_id": "b", "cursor": 0, "consecutive_failures": 0, "last_error": None},
                    {"peer_id": "b", "cursor": 1, "consecutive_failures": 0, "last_error": None},
                ],
            },
            "repeats peer",
        ),
    ],
)
def test_schema_validator_refuses_unsafe_render_inputs(document: object, error: str) -> None:
    """Refuse schema-invalid values before they reach the status renderer."""
    with pytest.raises(JournalIntegrityError, match=error):
        _validate_status_document(document)


def test_schema_validator_bounds_peer_rows() -> None:
    """Refuse decoded status objects containing too many peer rows."""
    document = {
        "local_id": "fleet-a",
        "written_at": 1,
        "peers": [None] * (MAX_STATUS_PEERS + 1),
    }
    with pytest.raises(JournalIntegrityError, match="peer safety bound"):
        _validate_status_document(document)


def test_json_output_preserves_the_additive_wire_object(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Preserve the observed wire compatibility object in public JSON output."""
    observation = WireCompatibility(2, 2, 2, None, 1000.0)
    write_status(
        tmp_path,
        SyncStatus(
            local_id="fleet-a",
            written_at=1001.0,
            peers=[PeerSyncStatus(peer_id="hub-b", cursor=3, wire_compatibility=observation)],
        ),
    )

    assert run_sync_status(tmp_path, json_output=True) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["peers"][0]["wire_compatibility"] == observation.to_dict()


def test_human_output_renders_skew_progress_wire_age_and_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Render peer skew, durable progress, wire age and compatibility warnings."""
    warning = "peer wire protocol version 1 is older than local version 2"
    write_status(
        tmp_path,
        SyncStatus(
            local_id="fleet-a",
            written_at=1001.0,
            peers=[
                PeerSyncStatus(
                    peer_id="hub-b",
                    cursor=3,
                    clock_skew_seconds=1.5,
                    wire_compatibility=WireCompatibility(2, 1, 1, warning, 1000.0),
                    caught_up=False,
                    budget_exhausted_reason="pages",
                    last_cycle_pages=4,
                    last_cycle_events=80,
                    last_cycle_elapsed_seconds=1.25,
                ),
                PeerSyncStatus(
                    peer_id="hub-c",
                    cursor=7,
                    wire_compatibility=WireCompatibility(2, 2, 2, None, 1005.0),
                    caught_up=True,
                ),
            ],
        ),
    )

    assert run_sync_status(tmp_path, json_output=False, clock=lambda: 1025.0) == 0

    out = capsys.readouterr().out
    assert "local_id: fleet-a" in out
    assert "skew=+1.5s" in out
    assert "wire=local:2/peer:1/effective:1 age=25s" in out
    assert "wire=local:2/peer:2/effective:2 age=20s" in out
    assert "caught_up=false budget=pages pages=4 events=80" in out
    assert f"! wire compatibility: {warning}" in out


@pytest.mark.parametrize("skew", [True, 10**400], ids=["boolean", "beyond-a-float"])
def test_human_output_accepts_a_legacy_snapshot_without_wire_fields(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], skew: object
) -> None:
    """Render a retained legacy status document without requiring newer wire fields."""
    path = tmp_path / "status.json"
    path.write_text(
        json.dumps(
            {
                "local_id": "fleet-a",
                "written_at": 1000.0,
                "peers": [
                    {
                        "peer_id": "hub-b",
                        "cursor": 0,
                        "consecutive_failures": 0,
                        "last_error": None,
                        "clock_skew_seconds": skew,
                    }
                ],
            }
        )
    )
    path.chmod(0o600)

    assert run_sync_status(tmp_path, json_output=False, clock=lambda: 1025.0) == 0

    out = capsys.readouterr().out
    assert "hub-b: cursor=0 failures=0 last_error=None" in out
    assert "wire=" not in out
    assert "skew=" not in out
