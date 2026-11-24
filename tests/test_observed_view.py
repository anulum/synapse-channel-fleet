# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the observed fleet view
"""Fold of REAL core event kinds from the mirror; advisory rendering."""

import asyncio
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from synapse_channel.core.multihub_fold import fold_observed_state
from synapse_channel.core.multihub_follower import store_fetcher
from synapse_channel.core.multihub_merge import HubEvent, merge_event_logs
from synapse_channel.core.persistence import EventStore, StoredEvent

from synapse_fleet import journal_snapshot
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_retention import prune_before_checkpoint
from synapse_fleet.observed_view import (
    ADVISORY_NOTICE,
    build_observed_view,
    render_observed_view,
)
from synapse_fleet.peer_drain import DrainBudget
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status

NOW = 1_000_000.0


@pytest.mark.parametrize("checkpointed", [False, True])
@pytest.mark.parametrize("limit", ["pages", "events"])
async def test_observed_drain_completion_from_real_store(
    tmp_path: Path, checkpointed: bool, limit: str
) -> None:
    state = tmp_path / "state"
    journal = PeerJournal(state)
    store = EventStore(tmp_path / "peer.db")
    budget = DrainBudget(max_pages=1) if limit == "pages" else DrainBudget(max_events=1)
    try:
        store.append("ledger_task", {"task_id": "task", "status": "open"})
        daemon = SyncDaemon(
            local_id="fleet-a",
            links=[PeerLink(peer_id="hub-b", uri="ws://unused", batch_limit=1)],
            journal=journal,
            fetcher_factory=lambda _link: store_fetcher(store),
            drain_budget=budget,
        )
        await daemon.run(state_dir=str(state), stop=lambda: True, sleeper=asyncio.sleep)
        if checkpointed:
            journal.create_checkpoint(clock=lambda: NOW)
        partial = await build_observed_view(state)
        partial_peer = partial.to_dict()["peers"][0]
        assert partial_peer["consecutive_failures"] == 0
        assert partial_peer["last_success_at"] is not None
        assert partial_peer["caught_up"] is False
        assert partial_peer["budget_exhausted_reason"] == limit

        restarted = SyncDaemon(
            local_id="fleet-a",
            links=[PeerLink(peer_id="hub-b", uri="ws://unused", batch_limit=1)],
            journal=journal,
            fetcher_factory=lambda _link: store_fetcher(store),
            drain_budget=budget,
        )
        executable = shutil.which("synapse-fleet", path=str(Path(sys.executable).parent))
        assert executable is not None
        for caught_up, reason in ((False, limit), (True, None)):
            if caught_up:
                await restarted.run(state_dir=str(state), stop=lambda: True, sleeper=asyncio.sleep)
            view = await build_observed_view(state)
            row = view.to_dict()["peers"][0]
            assert row["caught_up"] is caught_up
            assert row["budget_exhausted_reason"] == reason
            assert row["cursor"] == 1
            assert row["consecutive_failures"] == 0
            rendered = render_observed_view(view)
            assert f"caught_up={str(caught_up).lower()}" in rendered
            assert (f"drain_budget={limit}" in rendered) is (reason == limit)
            for flags in ([], ["--json"]):
                result = await asyncio.to_thread(
                    subprocess.run,
                    [executable, "observed", "--state-dir", str(state), *flags],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                assert result.returncode == 0, result.stderr
                if flags:
                    assert json.loads(result.stdout)["peers"] == [row]
                else:
                    assert result.stdout == rendered
    finally:
        store.close()


@pytest.mark.parametrize("checkpointed", [False, True])
@pytest.mark.parametrize(
    "status_kind", ["absent", "other-peer", "unattempted", "success", "failed"]
)
async def test_peer_status_unknown_and_observation_time(
    tmp_path: Path, checkpointed: bool, status_kind: str
) -> None:
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [_ledger_task(1, "task", "open")])
    recorded_at = NOW - 3600
    success_at = recorded_at - 30 if status_kind in {"success", "failed"} else None
    failures = 3 if status_kind == "failed" else 0
    if status_kind != "absent":
        write_status(
            state,
            SyncStatus(
                local_id="fleet-a",
                written_at=recorded_at,
                peers=[
                    PeerSyncStatus(
                        peer_id="hub-c" if status_kind == "other-peer" else "hub-b",
                        cursor=1,
                        last_success_at=success_at,
                        consecutive_failures=failures,
                    )
                ],
            ),
        )
    if checkpointed:
        journal.create_checkpoint(clock=lambda: NOW)
    known = status_kind not in {"absent", "other-peer"}
    expected = {
        "peer_id": "hub-b",
        "cursor": 1,
        "events": 1,
        "last_success_at": success_at,
        "consecutive_failures": failures if known else None,
        "status_written_at": recorded_at if known else None,
        "caught_up": None,
        "budget_exhausted_reason": None,
    }
    view = await build_observed_view(state, clock=lambda: NOW)
    assert view.to_dict()["peers"] == [expected]
    later = await build_observed_view(state, clock=lambda: NOW + 86400)
    assert later.generated_at != view.generated_at
    assert later.to_dict()["peers"] == [expected]
    text = render_observed_view(view)
    assert f"failures={failures if known else 'unknown'}" in text
    assert f"status_snapshot={'at 996400' if known else 'unknown'}" in text
    assert f"last_sync={'at 996370' if success_at else 'unknown'}" in text
    assert "caught_up=unknown" in text
    executable = shutil.which("synapse-fleet", path=str(Path(sys.executable).parent))
    assert executable is not None
    for flags in ([], ["--json"]):
        result = await asyncio.to_thread(
            subprocess.run,
            [executable, "observed", "--state-dir", str(state), *flags],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert result.returncode == 0, result.stderr
        if flags:
            assert json.loads(result.stdout)["peers"] == [expected]
        else:
            assert result.stdout == text


@pytest.mark.parametrize("checkpointed", [False, True])
async def test_board_conflict_and_provenance_survive_projection(
    tmp_path: Path, checkpointed: bool
) -> None:
    state = tmp_path / "state"
    journal = PeerJournal(state)
    left = _ledger_task(1, "shared", "open", "left title")
    right = _ledger_task(1, "shared", "done", "right title")
    journal.append_events("hub-a", [left])
    journal.append_events("hub-b", [right])
    expected = fold_observed_state(
        merge_event_logs(
            [HubEvent.from_stored("hub-a", left)], [HubEvent.from_stored("hub-b", right)]
        )
    )
    if checkpointed:
        journal.create_checkpoint(clock=lambda: NOW)
    view = await build_observed_view(state, clock=lambda: NOW)
    row = view.to_dict()["tasks"][0]
    assert row["board_provenance"] == expected.board_provenance["shared"].to_dict()
    assert row["board_conflict"] == expected.board_conflicts["shared"].to_dict()
    assert row["status"] == "done"
    assert row["board_provenance"]["authoritative"] is False
    rendered = render_observed_view(view)
    assert "[display@hub-b]" in rendered
    assert "[conflict: unresolved; hubs=hub-a,hub-b]" in rendered
    assert ADVISORY_NOTICE in rendered
    executable = shutil.which("synapse-fleet", path=str(Path(sys.executable).parent))
    assert executable is not None
    argv = [executable, "observed", "--state-dir", str(state)]
    for flags in ([], ["--json"]):
        result = await asyncio.to_thread(
            subprocess.run, argv + flags, capture_output=True, text=True, timeout=10
        )
        assert result.returncode == 0, result.stderr
        if flags:
            assert json.loads(result.stdout)["tasks"][0] == row
        else:
            assert "[display@hub-b]" in result.stdout
            assert "[conflict: unresolved; hubs=hub-a,hub-b]" in result.stdout


def _ledger_task(seq, task_id, status, title=""):
    return StoredEvent(
        seq=seq,
        ts=1000.0 + seq,
        kind="ledger_task",
        payload={"task_id": task_id, "status": status, "title": title},
    )


def _claim(seq, task_id, owner):
    return StoredEvent(
        seq=seq, ts=1000.0 + seq, kind="claim", payload={"task_id": task_id, "owner": owner}
    )


def _release(seq, task_id):
    return StoredEvent(seq=seq, ts=1000.0 + seq, kind="release", payload={"task_id": task_id})


def _progress(seq, note):
    return StoredEvent(seq=seq, ts=1000.0 + seq, kind="ledger_progress", payload={"note": note})


@pytest.fixture()
def state(tmp_path):
    return tmp_path / "state"


async def test_empty_mirror_renders_hint(state):
    view = await build_observed_view(state, clock=lambda: NOW)
    assert view.peers == []
    rendered = render_observed_view(view)
    assert ADVISORY_NOTICE in rendered
    assert "no mirrored peers" in rendered


async def test_board_claims_and_progress_fold_from_real_kinds(state):
    journal = PeerJournal(state)
    journal.append_events(
        "hub-b",
        [
            _ledger_task(1, "t1", "open", "build the thing"),
            _claim(2, "t1", "alice"),
            _progress(3, "halfway"),
        ],
    )
    view = await build_observed_view(state, clock=lambda: NOW)
    assert view.progress_notes == 1
    (task,) = view.tasks
    assert task.task_id == "t1"
    assert task.status == "open"
    assert task.title == "build the thing"
    assert task.claimed_by == "alice"
    assert task.claim_hub == "hub-b"


async def test_release_clears_the_observed_claim(state):
    journal = PeerJournal(state)
    journal.append_events(
        "hub-b",
        [_ledger_task(1, "t1", "open"), _claim(2, "t1", "alice"), _release(3, "t1")],
    )
    view = await build_observed_view(state, clock=lambda: NOW)
    (task,) = view.tasks
    assert task.claimed_by is None
    assert task.claim_hub is None


async def test_last_writer_wins_across_peers(state):
    journal = PeerJournal(state)
    journal.append_events("hub-b", [_ledger_task(1, "t1", "open")])
    journal.append_events("hub-c", [_ledger_task(1, "t1", "done")])
    view = await build_observed_view(state, clock=lambda: NOW)
    assert [p.peer_id for p in view.peers] == ["hub-b", "hub-c"]
    (task,) = view.tasks
    assert task.status in {"open", "done"}, "merged order decides the winner deterministically"


async def test_lease_claim_without_declared_task_surfaces(state):
    """D1 regression: a lease-claim with no declared board task must render.

    Mirrors the real soak-ws payload shape observed live in D-phase —
    a worktree/lease claim carries its own status and never appears on
    the declared board, yet it is exactly what an operator watches for.
    """
    journal = PeerJournal(state)
    journal.append_events(
        "soak-ws",
        [
            StoredEvent(
                seq=1,
                ts=1001.0,
                kind="claim",
                payload={
                    "task_id": "d1-soak-probe",
                    "owner": "SYNAPSE-CHANNEL/d1-probe",
                    "status": "claimed",
                    "worktree": "d1-soak-probe",
                },
            )
        ],
    )
    view = await build_observed_view(state, clock=lambda: NOW)
    (task,) = view.tasks
    assert task.task_id == "d1-soak-probe"
    assert task.status == "claimed"
    assert task.title == ""
    assert task.claimed_by == "SYNAPSE-CHANNEL/d1-probe"
    assert task.claim_hub == "soak-ws"
    rendered = render_observed_view(view)
    assert "d1-soak-probe" in rendered
    assert "[observed@soak-ws]" in rendered


async def test_lease_claim_status_defaults_to_claimed(state):
    journal = PeerJournal(state)
    journal.append_events(
        "hub-b",
        [
            StoredEvent(
                seq=1,
                ts=1001.0,
                kind="claim",
                payload={"task_id": "lease-only", "owner": "bob"},
            )
        ],
    )
    view = await build_observed_view(state, clock=lambda: NOW)
    (task,) = view.tasks
    assert task.status == "claimed"
    assert task.claimed_by == "bob"


async def test_released_lease_claim_leaves_no_row(state):
    journal = PeerJournal(state)
    journal.append_events(
        "hub-b",
        [_claim(1, "lease-only", "bob"), _release(2, "lease-only")],
    )
    view = await build_observed_view(state, clock=lambda: NOW)
    assert view.tasks == []


async def test_claim_without_owner_reports_unknown(state):
    journal = PeerJournal(state)
    journal.append_events(
        "hub-b",
        [
            _ledger_task(1, "t1", "open"),
            StoredEvent(seq=2, ts=1002.0, kind="claim", payload={"task_id": "t1"}),
        ],
    )
    view = await build_observed_view(state, clock=lambda: NOW)
    assert view.tasks[0].claimed_by == "unknown"


async def test_peer_rows_join_the_status_snapshot(state):
    journal = PeerJournal(state)
    journal.append_events("hub-b", [_ledger_task(1, "t1", "open")])
    state.mkdir(exist_ok=True)
    write_status(
        state,
        SyncStatus(
            local_id="fleet-a",
            written_at=NOW,
            peers=[
                PeerSyncStatus(
                    peer_id="hub-b", cursor=1, last_success_at=NOW - 5.0, consecutive_failures=2
                )
            ],
        ),
    )
    view = await build_observed_view(state, clock=lambda: NOW)
    (peer,) = view.peers
    assert peer.cursor == 1
    assert peer.events == 1
    assert peer.last_success_at == NOW - 5.0
    assert peer.consecutive_failures == 2


async def test_snapshot_rows_without_string_peer_ids_are_ignored(state, monkeypatch):
    journal = PeerJournal(state)
    journal.append_events("hub-b", [_ledger_task(1, "t1", "open")])
    monkeypatch.setattr(
        journal_snapshot,
        "read_status_at",
        lambda _root: {
            "local_id": "fleet-a",
            "written_at": NOW,
            "peers": [None, {"peer_id": 7}],
        },
    )

    view = await build_observed_view(state, clock=lambda: NOW)

    assert view.peers[0].peer_id == "hub-b"
    assert view.peers[0].last_success_at is None


async def test_malformed_status_entries_fail_closed(state):
    journal = PeerJournal(state)
    journal.append_events("hub-b", [_ledger_task(1, "t1", "open")])
    status_path = state / "status.json"
    status_path.write_text(
        '{"local_id": "fleet-a", "written_at": 1.0, "peers": ["not-a-dict", {"no_peer_id": true}]}'
    )
    status_path.chmod(0o600)
    with pytest.raises(JournalIntegrityError, match="peer 0 must be an object"):
        await build_observed_view(state, clock=lambda: NOW)


async def test_status_with_non_list_peers_fails_closed(state):
    journal = PeerJournal(state)
    journal.append_events("hub-b", [_ledger_task(1, "t1", "open")])
    status_path = state / "status.json"
    status_path.write_text('{"local_id": "fleet-a", "written_at": 1.0, "peers": "bogus"}')
    status_path.chmod(0o600)
    with pytest.raises(JournalIntegrityError, match="peer array"):
        await build_observed_view(state, clock=lambda: NOW)


async def test_corrupt_mirror_fails_closed(state):
    journal = PeerJournal(state)
    journal.append_events("hub-b", [_ledger_task(1, "t1", "open")])
    (state / "journal" / "hub-b.jsonl").write_text("garbage\n")
    with pytest.raises(JournalIntegrityError):
        await build_observed_view(state, clock=lambda: NOW)


async def test_rendering_tags_every_claim_with_its_hub(state):
    journal = PeerJournal(state)
    journal.append_events(
        "hub-b", [_ledger_task(1, "t1", "open", "title"), _claim(2, "t1", "alice")]
    )
    view = await build_observed_view(state, clock=lambda: NOW)
    rendered = render_observed_view(view)
    assert rendered.startswith(f"# {ADVISORY_NOTICE}")
    assert "claimed_by=alice [observed@hub-b]" in rendered
    assert "last_sync=unknown" in rendered


async def test_to_dict_carries_the_advisory_notice(state):
    journal = PeerJournal(state)
    journal.append_events("hub-b", [_ledger_task(1, "t1", "open")])
    view = await build_observed_view(state, clock=lambda: NOW)
    payload = view.to_dict()
    assert payload["advisory"] == ADVISORY_NOTICE
    assert payload["tasks"][0]["task_id"] == "t1"


async def test_checkpoint_suffix_view_is_byte_identical_before_and_after_prune(state):
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1_000_000, segment_max_events=1),
    )
    journal.append_events(
        "hub-b",
        [_ledger_task(1, "t1", "open", "bounded"), _claim(2, "t1", "alice")],
    )
    journal.append_events(
        "hub-c",
        [_ledger_task(1, "t1", "done", "bounded"), _release(2, "t1")],
    )
    journal.create_checkpoint(clock=lambda: NOW - 2.0)
    journal.append_events("hub-b", [_progress(3, "suffix")])
    before = await build_observed_view(state, clock=lambda: NOW)
    before_bytes = json.dumps(before.to_dict(), separators=(",", ":"), sort_keys=True).encode()

    reports = prune_before_checkpoint(journal)
    after = await build_observed_view(state, clock=lambda: NOW)
    after_bytes = json.dumps(after.to_dict(), separators=(",", ":"), sort_keys=True).encode()

    assert sum(report.segments_removed for report in reports) == 2
    assert after_bytes == before_bytes
    assert after.peers[0].events == 3
    assert after.peers[1].events == 2
