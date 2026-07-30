# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the durable peer mirror
"""Round-trips, monotonicity, corruption refusal on real files."""

import os
import stat

import pytest

from journal_test_support import cursor_path, event, journal_path, segment_dir
from synapse_fleet import journal_segments, journal_storage
from synapse_fleet import peer_journal as peer_journal_module
from synapse_fleet.journal_manifest import SegmentManifest
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_segments import write_manifest
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal


def _event(seq, kind="task_update", **payload):
    return event(seq, kind=kind, payload=payload or {"n": seq})


@pytest.fixture()
def journal(tmp_path):
    return PeerJournal(tmp_path / "state")


def test_fresh_journal_has_zero_cursor_and_no_events(journal):
    assert journal.cursor("hub-b") == 0
    assert journal.read_events("hub-b") == []
    assert journal.peers() == []
    assert journal.verified_checkpoint() is None
    assert journal.state_dir.name == "state"


@pytest.mark.parametrize("aba_restore", [False, True])
def test_read_events_stays_on_one_state_root_generation(tmp_path, monkeypatch, aba_restore):
    state = tmp_path / "state"
    replacement = tmp_path / "replacement"
    original_tree = tmp_path / "validated-original-tree"
    displaced_replacement = tmp_path / "displaced-replacement"
    original = PeerJournal(state)
    other = PeerJournal(replacement)
    original.append_events("hub-b", [event(1, payload={"source": "validated-original"})])
    other.append_events("hub-b", [event(1, payload={"source": "replacement-other"})])
    write_manifest(segment_dir(state), SegmentManifest(peer_id="hub-b"))
    write_manifest(segment_dir(replacement), SegmentManifest(peer_id="hub-b"))
    real_manifest_read = journal_segments._read_manifest_at
    real_journal_read = journal_segments.read_journal_at

    def read_then_swap(directory_descriptor, peer_id):
        result = real_manifest_read(directory_descriptor, peer_id)
        state.rename(original_tree)
        replacement.rename(state)
        return result

    def read_then_restore(parent_descriptor, filename, peer_id):
        result = real_journal_read(parent_descriptor, filename, peer_id)
        state.rename(displaced_replacement)
        original_tree.rename(state)
        return result

    monkeypatch.setattr(journal_segments, "_read_manifest_at", read_then_swap)
    if aba_restore:
        monkeypatch.setattr(journal_segments, "read_journal_at", read_then_restore)

    events = original.read_events("hub-b", recover=False)

    assert events[0].payload["source"] == "validated-original"
    replacement_root = displaced_replacement if aba_restore else state
    assert b"replacement-other" in journal_path(replacement_root).read_bytes()


@pytest.mark.parametrize("aba_restore", [False, True])
@pytest.mark.parametrize("seal", [False, True])
def test_append_stays_on_validated_state_root_through_optional_seal(
    tmp_path,
    monkeypatch,
    aba_restore,
    seal,
):
    state = tmp_path / "state"
    replacement = tmp_path / "replacement"
    original_tree = tmp_path / "validated-original-tree"
    displaced_replacement = tmp_path / "displaced-replacement"
    PeerJournal(state).append_events(
        "hub-b",
        [event(1, payload={"source": "validated-original"})],
    )
    PeerJournal(replacement).append_events(
        "hub-b",
        [event(1, payload={"source": "replacement-other"})],
    )
    policy = JournalPolicy(segment_max_bytes=1) if seal else JournalPolicy()
    writer = PeerJournal(state, policy=policy)
    real_read_cursor_at = peer_journal_module.read_cursor_at
    real_replace_cursor_at = peer_journal_module.replace_cursor_at
    read_calls = 0
    swapped = False

    def swap_after_preflight(parent_descriptor, filename, peer_id):
        nonlocal read_calls, swapped
        read_calls += 1
        if read_calls == 2:
            state.rename(original_tree)
            replacement.rename(state)
            swapped = True
        return real_read_cursor_at(parent_descriptor, filename, peer_id)

    def restore_before_cursor_replace(parent_descriptor, filename, peer_id, cursor):
        if aba_restore and swapped:
            state.rename(displaced_replacement)
            original_tree.rename(state)
        return real_replace_cursor_at(parent_descriptor, filename, peer_id, cursor)

    monkeypatch.setattr(peer_journal_module, "read_cursor_at", swap_after_preflight)
    monkeypatch.setattr(
        peer_journal_module,
        "replace_cursor_at",
        restore_before_cursor_replace,
    )

    assert (
        writer.append_events(
            "hub-b",
            [event(2, payload={"source": "new-event"})],
        )
        == 2
    )
    assert swapped is True

    original_root = state if aba_restore else original_tree
    replacement_root = displaced_replacement if aba_restore else state
    original_events = PeerJournal(original_root).read_events("hub-b", recover=False)
    replacement_events = PeerJournal(replacement_root).read_events("hub-b", recover=False)
    assert [stored.payload["source"] for stored in original_events] == [
        "validated-original",
        "new-event",
    ]
    assert [stored.payload["source"] for stored in replacement_events] == ["replacement-other"]
    assert cursor_path(original_root).read_bytes() == b"2"
    assert cursor_path(replacement_root).read_bytes() == b"1"
    assert bool(list(segment_dir(original_root).glob("*.jsonl"))) is seal
    assert list(segment_dir(replacement_root).glob("*.jsonl")) == []


def test_read_only_facade_does_not_create_layout(tmp_path):
    state = tmp_path / "absent-state"
    journal = PeerJournal(state, create=False)

    assert journal.state_dir == state
    assert journal.peers() == []
    assert not state.exists()


def test_writer_lock_factory_is_bound_to_the_state_directory(journal):
    lock = journal.writer_lock("maintenance")

    assert lock.path == journal.state_dir / ".synapse-fleet.writer.lock"


def test_layout_is_owner_only_even_under_a_permissive_process_umask(tmp_path):
    previous = os.umask(0o022)
    try:
        journal = PeerJournal(tmp_path / "state")
    finally:
        os.umask(previous)

    root = journal.state_dir
    for path in (root, root / "journal", root / "cursor", root / "journal" / "segments"):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700


def test_layout_creation_refuses_a_file_as_the_state_directory(tmp_path):
    state = tmp_path / "not-a-directory"
    state.write_text("occupied", encoding="utf-8")

    with pytest.raises(JournalIntegrityError, match="cannot create peer-journal layout"):
        PeerJournal(state)


def test_storage_refuses_when_secure_directory_traversal_is_unavailable(tmp_path, monkeypatch):
    state = tmp_path / "state"
    PeerJournal(state)
    monkeypatch.setattr(journal_storage.os, "name", "nt")

    with pytest.raises(
        JournalIntegrityError, match="secure state-directory traversal is unavailable"
    ):
        journal_storage.read_cursor(state / "cursor" / "hub-b.cursor", "hub-b")


def test_peer_enumeration_rejects_unexpected_and_unreadable_segment_entries(
    journal, tmp_path, monkeypatch
):
    segment_root = tmp_path / "state" / "journal" / "segments"
    unexpected = segment_root / "not-a-peer-file"
    unexpected.write_text("x", encoding="utf-8")
    with pytest.raises(JournalIntegrityError, match="unexpected entry"):
        journal.peers()
    unexpected.unlink()

    original_iterdir = type(segment_root).iterdir

    def fail_segment_listing(candidate):
        if candidate == segment_root:
            raise PermissionError("injected segment listing refusal")
        return original_iterdir(candidate)

    monkeypatch.setattr(type(segment_root), "iterdir", fail_segment_listing)
    with pytest.raises(JournalIntegrityError, match="segment root is unreadable"):
        journal.peers()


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


def test_empty_append_does_not_advance_an_existing_peer(journal):
    journal.append_events("hub-b", [_event(1)])
    assert journal.append_events("hub-b", []) == 1


def test_first_empty_append_persists_an_observed_peer_marker(journal, tmp_path):
    assert journal.append_events("hub-empty", []) == 0

    marker = cursor_path(tmp_path / "state", "hub-empty")
    first_inode = marker.stat().st_ino
    assert journal.append_events("hub-empty", []) == 0
    assert marker.read_bytes() == b"0"
    assert marker.stat().st_ino == first_inode
    assert stat.S_IMODE(marker.stat().st_mode) == 0o600
    assert journal.peers() == ["hub-empty"]
    assert journal.inspect("hub-empty").healthy is True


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
    path = journal_path(tmp_path / "state")
    path.write_text(path.read_text() + "this is not json\n")
    with pytest.raises(JournalIntegrityError, match="corrupt at line 2"):
        journal.read_events("hub-b")


def test_corrupt_cursor_file_refuses_loudly(journal, tmp_path):
    journal.append_events("hub-b", [_event(1)])
    cursor_path(tmp_path / "state").write_text("NaN")
    with pytest.raises(JournalIntegrityError, match="cursor file"):
        journal.cursor("hub-b")


def test_inspection_preserves_verified_tail_when_cursor_is_corrupt(journal, tmp_path):
    journal.append_events("hub-b", [_event(1), _event(2)])
    cursor_path(tmp_path / "state").write_text("NaN", encoding="ascii")

    report = journal.inspect("hub-b")

    assert report.status == "corrupt"
    assert report.cursor is None
    assert report.tail == 2
    assert report.event_count == 2


def test_unreadable_journal_and_cursor_fail_closed(journal, tmp_path):
    journal.append_events("hub-b", [_event(1)])
    state = tmp_path / "state"
    durable_paths = (journal_path(state), cursor_path(state))

    for path in durable_paths:
        path.chmod(0)
        try:
            report = journal.inspect("hub-b")
            assert report.status == "corrupt"
            assert "unreadable" in report.detail
        finally:
            path.chmod(0o600)


def test_blank_lines_are_tolerated(journal, tmp_path):
    journal.append_events("hub-b", [_event(1)])
    path = journal_path(tmp_path / "state")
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


def test_cursor_ahead_is_reported_and_repaired_back_to_verified_tail(journal, tmp_path):
    events = [_event(1), _event(2)]
    journal.append_events("hub-b", events)
    cursor_path(tmp_path / "state").write_text("9")

    report = journal.inspect("hub-b")
    assert report.status == "cursor_ahead"
    assert report.cursor == 9
    assert report.tail == 2
    assert report.repairable is True
    with pytest.raises(JournalIntegrityError, match="ahead"):
        journal.read_events("hub-b")

    repaired = journal.repair_cursor("hub-b")
    assert repaired.healthy is True
    assert repaired.cursor == repaired.tail == 2
    assert journal.read_events("hub-b") == events


def test_cursor_behind_refuses_reads_and_forward_repair(journal, tmp_path):
    journal.append_events("hub-b", [_event(1), _event(2)])
    cursor_path(tmp_path / "state").write_text("1")

    report = journal.inspect("hub-b")
    assert report.status == "cursor_behind"
    assert report.repairable is False
    with pytest.raises(JournalIntegrityError, match="behind"):
        journal.read_events("hub-b")
    with pytest.raises(JournalIntegrityError, match="forward repair is forbidden"):
        journal.repair_cursor("hub-b")


def test_cursor_only_peer_is_visible_and_can_repair_back_to_empty_tail(journal, tmp_path):
    path = cursor_path(tmp_path / "state", "hub-c")
    path.write_text("4")
    path.chmod(0o600)

    assert journal.peers() == ["hub-c"]
    report = journal.inspect("hub-c")
    assert report.status == "cursor_ahead"
    assert report.tail == 0

    assert journal.repair_cursor("hub-c").healthy is True
    assert journal.cursor("hub-c") == 0


def test_segment_state_can_skip_transaction_recovery(journal, monkeypatch):
    def refuse_recovery(*_args, **_kwargs):
        raise AssertionError("recovery must remain disabled")

    monkeypatch.setattr(peer_journal_module, "recover_prune", refuse_recovery)
    assert journal.segment_state("hub-b", recover=False).manifest.peer_id == "hub-b"


def test_repair_cursor_is_a_no_op_when_the_journal_is_healthy(journal):
    journal.append_events("hub-b", [_event(1)])
    report = journal.repair_cursor("hub-b")

    assert report.healthy is True
    assert report.cursor == report.tail == 1


@pytest.mark.parametrize("raw", ["-1", "+1", " 1", "1\n", "True"])
def test_cursor_requires_exact_nonnegative_decimal(journal, tmp_path, raw):
    path = cursor_path(tmp_path / "state")
    path.write_text(raw)

    with pytest.raises(JournalIntegrityError, match="cursor file"):
        journal.cursor("hub-b")


def test_inspection_reports_corrupt_journal_without_hiding_the_cursor(journal, tmp_path):
    journal.append_events("hub-b", [_event(1)])
    journal_path(tmp_path / "state").write_text("{")

    report = journal.inspect("hub-b")
    assert report.status == "corrupt"
    assert report.cursor == 1
    assert report.tail is None
    assert report.event_count is None
    assert report.repairable is False


def test_inspection_hides_a_corrupt_cursor_when_the_journal_is_also_corrupt(journal, tmp_path):
    journal.append_events("hub-b", [_event(1)])
    state = tmp_path / "state"
    journal_path(state).write_text("{", encoding="utf-8")
    cursor_path(state).write_text("NaN", encoding="ascii")

    report = journal.inspect("hub-b")

    assert report.status == "corrupt"
    assert report.cursor is None
    assert report.tail is None


def test_cursor_repair_verifies_its_own_postcondition(journal, tmp_path, monkeypatch):
    journal.append_events("hub-b", [_event(1)])
    cursor_path(tmp_path / "state").write_text("9", encoding="ascii")
    monkeypatch.setattr(peer_journal_module, "replace_cursor", lambda *_args: None)

    with pytest.raises(JournalIntegrityError, match="did not restore consistency"):
        journal.repair_cursor("hub-b")
