# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — snapshot-bound record-keeping export
"""Drive the shipped export from a real journal through JSON and text."""

from __future__ import annotations

from pathlib import Path

import pytest
from synapse_channel.core.event_row_mac import load_or_create_row_mac_key, row_mac_key_path
from synapse_channel.core.merkle import EMPTY_ROOT, build_root
from synapse_channel.core.persistence import EventStore

from synapse_fleet.record_keeping import (
    build_export,
    export_to_json,
    render_human,
    utc_event_time,
)
from synapse_fleet.record_keeping_source import iter_record_source


def test_export_matches_journal_reader_and_hides_payload(tmp_path: Path) -> None:
    """A real snapshot yields the same facts in JSON and in the human rendering."""
    path = tmp_path / "bundle.db"
    store = EventStore(path)
    try:
        store.append("claim", {"task_id": "T", "secret": "never-in-metadata"}, ts=30)
        store.append("finding", {"task_id": "T"}, ts=-1)
        store.append("chat", {"text": "private"}, ts=10)
        read = list(iter_record_source(path))
        export = build_export(path)
        assert [entry.seq for entry in export.entries] == [row.event.seq for row in read]
        assert export.merkle == build_root(tuple(row.event for row in read))
        assert (export.first_ts, export.last_ts) == (-1, 30)
        assert [entry.purpose for entry in export.entries] == [
            "operation_record",
            "risk_indicator",
            "general_record",
        ]
        assert [entry.iso_time for entry in export.entries] == [
            utc_event_time(row.event.ts).isoformat() for row in read
        ]
        data = export_to_json(export)
        rendered = render_human(export)
        assert data["entry_count"] == 3
        assert data["purpose_counts"] == {
            "operation_record": 1,
            "risk_indicator": 1,
            "general_record": 1,
        }
        assert data["entries"] == [
            {
                "seq": entry.seq,
                "ts": entry.ts,
                "iso_time": entry.iso_time,
                "kind": entry.kind,
                "purpose": entry.purpose,
                "row_mac_verified": entry.row_mac_verified,
            }
            for entry in export.entries
        ]
        assert "never-in-metadata" not in str(data)
        assert "never-in-metadata" not in rendered
        assert "1969-12-31T23:59:59+00:00" in rendered
        prefix = build_export(path, through_seq=2)
        assert len(prefix.entries) == 2
        assert prefix.merkle == build_root(tuple(row.event for row in read), through_seq=2)
        empty = build_export(path, through_seq=0)
        assert empty.merkle.root == EMPTY_ROOT
        assert empty.entries == ()
        assert "Time span: empty" in render_human(empty)
    finally:
        store.close()


def test_existing_row_key_verifies_without_replacing_it(tmp_path: Path) -> None:
    """The export reports row authentication and does not provision a missing key."""
    path = tmp_path / "signed.db"
    store = EventStore(path)
    key_path = row_mac_key_path(path)
    try:
        key = load_or_create_row_mac_key(key_path, current_max_seq=0, log_has_macs=False)
        store.enable_row_mac(key)
        store.append("checkpoint", {"task_id": "T"}, ts=1)
        original = key_path.read_bytes()
        export = build_export(path, row_mac_key_file=key_path)
        assert export.entries[0].row_mac_verified
        assert export_to_json(export)["row_authentication"] == {
            "verified_events": 1,
            "unverified_events": 0,
            "scope": "Row MAC verification is distinct from a Merkle commitment or signed witness.",
        }
        assert key_path.read_bytes() == original
        absent = tmp_path / "absent.key"
        with pytest.raises(ValueError):
            build_export(path, row_mac_key_file=absent)
        assert not absent.exists()
    finally:
        store.close()


@pytest.mark.parametrize("timestamp", [True, float("nan"), float("inf"), -float("inf"), 1e300])
def test_utc_event_time_rejects_unrepresentable_values(timestamp: float) -> None:
    """Unrepresentable clocks fail before they can enter an export."""
    with pytest.raises(ValueError):
        utc_event_time(timestamp)


@pytest.mark.parametrize(
    ("kind", "purpose"),
    [
        ("role_binding", "operation_record"),
        ("mailbox_handover", "operation_record"),
        ("operation_declared", "operation_record"),
        ("connect_token_refused", "risk_indicator"),
        ("finding", "risk_indicator"),
        ("chat", "general_record"),
    ],
)
def test_fleet_categorises_every_kind_exactly_as_core_does(kind: str, purpose: str) -> None:
    """Fleet takes Core's categories, so kinds Core added since are not left as general."""
    from synapse_channel.core import record_keeping as core_record_keeping

    from synapse_fleet import record_keeping as fleet_record_keeping

    assert fleet_record_keeping.purpose_for_kind(kind) == purpose
    assert core_record_keeping.purpose_for_kind(kind) == purpose
