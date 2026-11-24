# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — lease-free read-only state snapshots, on real mirrors
"""The unleased readers create nothing, repair nothing and read through one held root."""

from __future__ import annotations

import asyncio
import os
import stat
from pathlib import Path

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import EventStore, StoredEvent

from journal_test_support import manifest_path, segment_dir
from synapse_fleet.doctor import DoctorReport, diagnose
from synapse_fleet.incident_timeline import IncidentTimeline, build_incident_timeline
from synapse_fleet.journal_atomic import open_owner_directory_nofollow
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_retention import prune_pending_at
from synapse_fleet.journal_retention_plan import (
    PrunePlan,
    prune_plan_path,
    prune_quarantine_path,
    write_prune_plan,
)
from synapse_fleet.journal_snapshot import (
    PRUNE_PENDING_STATUS,
    read_mirror_plan,
    read_mirror_plan_at,
    read_mirror_reports,
    read_mirror_reports_at,
)
from synapse_fleet.observed_view import build_observed_view
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.pool_adverts import mirrored_events
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status

NOW = 2_000_000.0


def _event(seq: int) -> StoredEvent:
    return StoredEvent(
        seq, 1000.0 + seq, EventKind.LEDGER_TASK, {"task_id": "t", "status": f"s{seq}"}
    )


def _mirror(tmp_path: Path, *, checkpoint: bool = True) -> tuple[Path, PeerJournal]:
    """A real segmented mirror of two peers, optionally checkpointed, with a status."""
    state = tmp_path / "state"
    journal = PeerJournal(
        state, policy=JournalPolicy(segment_max_bytes=1_000_000, segment_max_events=1)
    )
    journal.append_events("hub-b", [_event(1)])
    journal.append_events("hub-b", [_event(2)])
    journal.append_events("hub-c", [_event(1)])
    if checkpoint:
        journal.create_checkpoint(clock=lambda: NOW)
    journal.append_events("hub-b", [_event(3)])
    write_status(
        state,
        SyncStatus(
            local_id="fleet-a",
            written_at=NOW,
            peers=[PeerSyncStatus(peer_id="hub-b", cursor=3, last_success_at=NOW)],
        ),
    )
    return state, journal


def _listing(root: Path) -> list[tuple[str, int, int, int]]:
    """Every entry below ``root`` with its mode, size and modification time."""
    entries = []
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        entries.append(
            (path.relative_to(root).as_posix(), info.st_mode, info.st_size, info.st_mtime_ns)
        )
    return entries


async def _no_new_events(after_seq: int) -> list[StoredEvent]:
    """A reachable peer with nothing after the probed cursor."""
    return []


def _diagnosis(state: Path) -> DoctorReport:
    """Run the doctor over both mirrored peers with a reachable, caught-up probe."""
    return asyncio.run(
        diagnose(
            local_id="fleet-a",
            links=[
                PeerLink(peer_id="hub-b", uri="ws://peer:8876"),
                PeerLink(peer_id="hub-c", uri="ws://other:8876"),
            ],
            state_dir=state,
            fetcher_factory=lambda _link: _no_new_events,
            clock=lambda: NOW,
            monotonic=iter([0.0, 0.05, 0.1, 0.15]).__next__,
        )
    )


def _timeline(tmp_path: Path, state: Path) -> IncidentTimeline:
    """Build the incident timeline of one claimed task, reading hub-b's peer cursor."""
    events = tmp_path / "events.db"
    if not events.exists():
        store = EventStore(events)
        try:
            store.append(
                EventKind.CLAIM,
                {"task_id": "t", "owner": "PROJ/alice", "status": "claimed"},
                ts=1_700_000_000.0,
            )
        finally:
            store.close()
    return build_incident_timeline(events, task="t", state_dir=state, peer_id="hub-b")


def _interrupt_prune(state: Path, journal: PeerJournal) -> Path:
    """Write the real intent of a prune that was interrupted before any file moved."""
    checkpoint = journal.verified_checkpoint()
    assert checkpoint is not None
    current = journal.segment_state("hub-b", recover=False)
    target, removed = current.manifest.prune_through(checkpoint.peers["hub-b"].sealed_chain_sha256)
    plan = PrunePlan.create(
        peer_id="hub-b",
        source_manifest=manifest_path(state).read_bytes(),
        target_manifest=target.to_bytes(),
        filenames=tuple(record.filename for record in removed),
    )
    write_prune_plan(segment_dir(state), plan)
    return prune_plan_path(segment_dir(state))


# --- A missing state directory ----------------------------------------------------------------


def test_a_missing_state_directory_is_an_empty_mirror_and_is_not_created(tmp_path: Path) -> None:
    missing = tmp_path / "missing" / "state"
    plan = read_mirror_plan(missing)
    assert plan.plan.checkpoint is None
    assert dict(plan.plan.suffixes) == {}
    assert plan.peers == ()
    assert (plan.status, plan.root_identity) == (None, None)
    reports = read_mirror_reports(missing, ["hub-b", "hub-b"])
    assert reports.reports is not None
    assert list(reports.reports) == ["hub-b"]
    assert reports.reports["hub-b"].detail == "local mirror not initialised"
    assert (reports.status, reports.root_identity) == (None, None)
    assert mirrored_events(missing) == ()
    assert not asyncio.run(build_observed_view(missing, clock=lambda: NOW)).peers
    assert all(peer.journal_ok for peer in _diagnosis(missing).peers)
    _timeline(tmp_path, missing)
    assert not missing.parent.exists()


def test_a_state_directory_that_is_not_owner_only_is_refused_and_left_as_it_is(
    tmp_path: Path,
) -> None:
    state, _journal = _mirror(tmp_path)
    state.chmod(0o755)
    before = _listing(state)
    with pytest.raises(JournalIntegrityError, match="effective-user-owned mode 0700"):
        read_mirror_plan(state)
    with pytest.raises(JournalIntegrityError, match="effective-user-owned mode 0700"):
        read_mirror_reports(state, ["hub-b"])
    assert stat.S_IMODE(state.stat().st_mode) == 0o755
    assert _listing(state) == before


def test_a_request_is_validated_before_any_read(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not one string"):
        read_mirror_reports(tmp_path / "state", "hub-b")
    with pytest.raises(ValueError):
        read_mirror_reports(tmp_path / "state", ["../escape"])
    assert not (tmp_path / "state").exists()


# --- Parity with the leased reads on a healthy tree -------------------------------------------


@pytest.mark.parametrize("checkpoint", [False, True])
def test_the_plan_equals_the_leased_replay_plan_on_a_healthy_mirror(
    tmp_path: Path, checkpoint: bool
) -> None:
    state, journal = _mirror(tmp_path, checkpoint=checkpoint)
    snapshot = read_mirror_plan(state)
    with journal.writer_lock("parity"):
        leased = journal.replay_plan()
        cursors = {peer: journal.cursor(peer) for peer in journal.peers()}
    assert snapshot.plan == leased
    assert dict(snapshot.cursors) == cursors == {"hub-b": 3, "hub-c": 1}
    assert snapshot.peers == ("hub-b", "hub-c")
    assert snapshot.status is not None and snapshot.status["local_id"] == "fleet-a"
    held = os.stat(state)
    assert snapshot.root_identity == (held.st_dev, held.st_ino)


def test_the_reports_equal_the_leased_inspection_on_a_healthy_mirror(tmp_path: Path) -> None:
    state, journal = _mirror(tmp_path)
    snapshot = read_mirror_reports(state, ["hub-b", "hub-c", "hub-unknown"])
    with journal.writer_lock("parity"):
        leased = {peer: journal.inspect(peer) for peer in ("hub-b", "hub-c", "hub-unknown")}
    # The doctor's previous read: the unleased batch inspection of the same peers.
    doctor_before = PeerJournal(state, create=False).inspect_readonly_many(
        ("hub-b", "hub-c", "hub-unknown")
    )
    assert snapshot.reports is not None
    assert dict(snapshot.reports) == leased == doctor_before
    assert snapshot.status is not None and snapshot.status["written_at"] == NOW


def test_the_migrated_readers_return_what_they_returned_before(tmp_path: Path) -> None:
    state, journal = _mirror(tmp_path)
    with journal.writer_lock("parity"):
        plan = journal.replay_plan()
    anchors = plan.checkpoint.anchors if plan.checkpoint is not None else ()
    expected_suffix = [
        (peer_id, event.seq)
        for peer_id, events in sorted(plan.suffixes.items())
        for event in events
    ]
    events = mirrored_events(state)
    assert events[: len(anchors)] == tuple(anchors)
    assert [(event.hub_id, event.seq) for event in events[len(anchors) :]] == expected_suffix
    view = asyncio.run(build_observed_view(state, clock=lambda: NOW))
    rows = {row.peer_id: row for row in view.peers}
    assert {peer: row.cursor for peer, row in rows.items()} == {"hub-b": 3, "hub-c": 1}
    assert rows["hub-b"].last_success_at == NOW
    assert "writer_generation" not in view.to_dict()


# --- Zero mutation ----------------------------------------------------------------------------


def test_every_unleased_reader_leaves_a_real_mirror_byte_for_byte_unchanged(tmp_path: Path) -> None:
    state, _journal = _mirror(tmp_path)
    before = _listing(state)
    read_mirror_plan(state)
    read_mirror_reports(state, ["hub-b", "hub-c"])
    mirrored_events(state)
    asyncio.run(build_observed_view(state, clock=lambda: NOW))
    assert [peer.journal_ok for peer in _diagnosis(state).peers] == [True, True]
    _timeline(tmp_path, state)
    assert _listing(state) == before


def test_a_state_directory_with_only_a_status_gains_no_journal_layout(tmp_path: Path) -> None:
    state = tmp_path / "state"
    write_status(state, SyncStatus(local_id="fleet-a", written_at=NOW))
    before = _listing(state)
    view = asyncio.run(build_observed_view(state, clock=lambda: NOW))
    assert view.to_dict()["peers"] == []
    assert mirrored_events(state) == ()
    reports = read_mirror_reports(state, ["hub-b"])
    assert reports.reports is not None and reports.reports["hub-b"].healthy
    assert _listing(state) == before
    assert not (state / "journal").exists() and not (state / "cursor").exists()


# --- An interrupted prune is reported, never repaired -----------------------------------------


def test_an_interrupted_prune_is_refused_by_the_plan_and_left_for_the_leased_recovery(
    tmp_path: Path,
) -> None:
    state, journal = _mirror(tmp_path)
    plan_file = _interrupt_prune(state, journal)
    before = _listing(state)
    with pytest.raises(JournalIntegrityError, match="interrupted prune awaits recovery for hub-b"):
        read_mirror_plan(state)
    with pytest.raises(JournalIntegrityError, match="synapse-fleet journal verify"):
        mirrored_events(state)
    with pytest.raises(JournalIntegrityError, match="interrupted prune"):
        asyncio.run(build_observed_view(state, clock=lambda: NOW))
    snapshot = read_mirror_reports(state, ["hub-b", "hub-c"])
    assert snapshot.reports is not None
    pending = snapshot.reports["hub-b"]
    assert (pending.status, pending.healthy, pending.repairable) == (
        PRUNE_PENDING_STATUS,
        False,
        False,
    )
    assert "interrupted prune awaits recovery" in pending.detail
    assert snapshot.reports["hub-c"].healthy
    doctor_peers = {peer.peer_id: peer for peer in _diagnosis(state).peers}
    assert doctor_peers["hub-b"].journal_ok is False
    assert "local mirror corrupt" in doctor_peers["hub-b"].warnings
    assert doctor_peers["hub-c"].journal_ok is True
    timeline = _timeline(tmp_path, state)
    assert any("interrupted prune awaits recovery" in v.evidence for v in timeline.verdicts)
    assert _listing(state) == before
    assert plan_file.is_file()
    with journal.writer_lock("recovery"):
        assert [event.seq for event in journal.read_events("hub-b")] == [1, 2, 3]
    assert not plan_file.exists()


def test_prune_pending_reads_each_layout_level_and_changes_nothing(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir(mode=0o700)

    def pending() -> bool:
        root = open_owner_directory_nofollow(state, label="Fleet state directory")
        assert root is not None
        try:
            return prune_pending_at(root, "hub-b")
        finally:
            os.close(root)

    assert pending() is False  # no journal directory
    (state / "journal").mkdir(mode=0o700)
    assert pending() is False  # no segment root
    (state / "journal" / "segments").mkdir(mode=0o700)
    assert pending() is False  # no peer directory
    peer = state / "journal" / "segments" / "hub-b"
    peer.mkdir(mode=0o700)
    assert pending() is False  # neither a plan nor a quarantine
    prune_quarantine_path(peer).mkdir(mode=0o700)
    before = _listing(state)
    assert pending() is True  # an orphaned quarantine needs the leased recovery too
    assert _listing(state) == before


# --- One held root ----------------------------------------------------------------------------


def test_a_root_replaced_at_its_path_after_the_open_is_not_followed(tmp_path: Path) -> None:
    state, _journal = _mirror(tmp_path)
    expected = read_mirror_plan(state)
    root = open_owner_directory_nofollow(state, label="Fleet state directory")
    assert root is not None
    try:
        state.rename(tmp_path / "moved")
        replacement, _other = _mirror(tmp_path / "other", checkpoint=False)
        replacement.rename(state)
        plan = read_mirror_plan_at(root)
        reports = read_mirror_reports_at(root, ["hub-b"])
    finally:
        os.close(root)
    assert plan.plan == expected.plan
    assert plan.root_identity == expected.root_identity
    assert reports.root_identity == expected.root_identity
    assert read_mirror_plan(state).root_identity != expected.root_identity


def test_an_unreadable_inventory_gives_no_reports_but_keeps_the_status(tmp_path: Path) -> None:
    state, _journal = _mirror(tmp_path)
    (state / "journal" / "segments" / "not a peer id").mkdir(mode=0o700)
    snapshot = read_mirror_reports(state, ["hub-b"])
    assert snapshot.reports is None
    assert snapshot.status is not None and snapshot.status["local_id"] == "fleet-a"
    with pytest.raises(JournalIntegrityError, match="invalid identifier"):
        read_mirror_plan(state)
    with pytest.raises(JournalIntegrityError, match="invalid identifier"):
        mirrored_events(state)


@pytest.mark.parametrize("shape", ["torn plan", "quarantine file", "quarantine symlink"])
def test_an_unreadable_prune_intent_fails_only_its_own_peer(tmp_path: Path, shape: str) -> None:
    state, _journal = _mirror(tmp_path)
    peer = segment_dir(state)
    if shape == "torn plan":
        prune_plan_path(peer).write_bytes(b"{torn")
        prune_plan_path(peer).chmod(0o600)
    elif shape == "quarantine file":
        prune_quarantine_path(peer).write_bytes(b"not a directory")
        prune_quarantine_path(peer).chmod(0o600)
    else:
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        prune_quarantine_path(peer).symlink_to(elsewhere, target_is_directory=True)
    before = _listing(state)
    snapshot = read_mirror_reports(state, ["hub-b", "hub-c"])
    assert snapshot.reports is not None
    # The same reports the doctor's previous unleased batch inspection gave.
    assert dict(snapshot.reports) == PeerJournal(state, create=False).inspect_readonly_many(
        ("hub-b", "hub-c")
    )
    assert snapshot.reports["hub-b"].healthy is False
    assert snapshot.reports["hub-b"].status != PRUNE_PENDING_STATUS
    assert snapshot.reports["hub-c"].healthy is True
    doctor_peers = {diagnosis.peer_id: diagnosis for diagnosis in _diagnosis(state).peers}
    assert (doctor_peers["hub-b"].journal_ok, doctor_peers["hub-c"].journal_ok) == (False, True)
    with pytest.raises(JournalIntegrityError):
        read_mirror_plan(state)
    assert _listing(state) == before
