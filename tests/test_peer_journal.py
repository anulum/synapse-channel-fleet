# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the durable peer mirror
"""Round-trips, monotonicity, corruption refusal on real files."""

import pytest
from synapse_channel.core.persistence import StoredEvent

from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal


def _event(seq, kind="task_update", **payload):
    return StoredEvent(seq=seq, ts=1000.0 + seq, kind=kind, payload=payload or {"n": seq})


@pytest.fixture()
def journal(tmp_path):
    return PeerJournal(tmp_path / "state")


def test_fresh_journal_has_zero_cursor_and_no_events(journal):
    assert journal.cursor("hub-b") == 0
    assert journal.read_events("hub-b") == []
    assert journal.peers() == []


def test_append_read_round_trip_preserves_events(journal):
    events = [_event(1), _event(2, kind="claim", owner="alice")]
    assert journal.append_events("hub-b", events) == 2
    assert journal.cursor("hub-b") == 2
    read = journal.read_events("hub-b")
    assert read == events
    assert journal.peers() == ["hub-b"]


def test_appends_accumulate_across_instances(tmp_path):
    first = PeerJournal(tmp_path / "state")
    first.append_events("hub-b", [_event(1)])
    second = PeerJournal(tmp_path / "state")
    second.append_events("hub-b", [_event(2)])
    assert second.cursor("hub-b") == 2
    assert [e.seq for e in second.read_events("hub-b")] == [1, 2]


def test_empty_append_is_a_no_op(journal):
    journal.append_events("hub-b", [_event(1)])
    assert journal.append_events("hub-b", []) == 1


def test_non_monotonic_batch_is_refused_whole(journal):
    journal.append_events("hub-b", [_event(1), _event(2)])
    with pytest.raises(JournalIntegrityError, match="non-monotonic"):
        journal.append_events("hub-b", [_event(3), _event(3)])
    assert journal.cursor("hub-b") == 2
    assert [e.seq for e in journal.read_events("hub-b")] == [1, 2]


def test_stale_event_below_cursor_is_refused(journal):
    journal.append_events("hub-b", [_event(5)])
    with pytest.raises(JournalIntegrityError, match="non-monotonic"):
        journal.append_events("hub-b", [_event(4)])


def test_corrupt_journal_line_refuses_loudly(journal, tmp_path):
    journal.append_events("hub-b", [_event(1)])
    path = tmp_path / "state" / "journal" / "hub-b.jsonl"
    path.write_text(path.read_text() + "this is not json\n")
    with pytest.raises(JournalIntegrityError, match="corrupt at line 2"):
        journal.read_events("hub-b")


def test_corrupt_cursor_file_refuses_loudly(journal, tmp_path):
    journal.append_events("hub-b", [_event(1)])
    (tmp_path / "state" / "cursor" / "hub-b.cursor").write_text("NaN")
    with pytest.raises(JournalIntegrityError, match="cursor file"):
        journal.cursor("hub-b")


def test_blank_lines_are_tolerated(journal, tmp_path):
    journal.append_events("hub-b", [_event(1)])
    path = tmp_path / "state" / "journal" / "hub-b.jsonl"
    path.write_text(path.read_text() + "\n")
    assert [e.seq for e in journal.read_events("hub-b")] == [1]


@pytest.mark.parametrize("peer_id", ["", "../escape", "a/b", ".hidden-start-ok"[:0] or "-lead"])
def test_unsafe_peer_ids_are_rejected(journal, peer_id):
    with pytest.raises(ValueError, match="peer_id must match"):
        journal.cursor(peer_id)


def test_peer_id_max_length_enforced(journal):
    with pytest.raises(ValueError, match="peer_id must match"):
        journal.cursor("a" * 129)
    assert journal.cursor("a" * 128) == 0
