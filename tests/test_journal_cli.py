# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — journal maintenance CLI tests
"""Exercise verify and cursor-back repair through the real Fleet CLI."""

import json

import pytest

from journal_test_support import cursor_path, event, journal_path, segment_paths
from synapse_fleet import cli
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.peer_journal import PeerJournal


def _command(action, state, *extra):
    return cli.main(
        [
            "journal",
            action,
            "--state-dir",
            str(state),
            *extra,
        ]
    )


def test_verify_reports_healthy_text_and_json(tmp_path, capsys):
    state = tmp_path / "state"
    PeerJournal(state).append_events("hub-b", [event(1)])

    assert _command("verify", state) == 0
    assert "hub-b: healthy cursor=1 tail=1" in capsys.readouterr().out

    assert _command("verify", state, "--peer", "hub-b", "--json") == 0
    report = json.loads(capsys.readouterr().out)
    assert len(report) == 1
    assert report[0] == {
        "base_last_seq": 0,
        "checkpoint_cursor": None,
        "cursor": 1,
        "detail": "cursor equals the strictly decoded journal tail",
        "event_count": 1,
        "healthy": True,
        "oldest_segment_at": None,
        "peer_id": "hub-b",
        "prunable_segments": 0,
        "repairable": False,
        "replay_suffix_events": 1,
        "retained_bytes": report[0]["retained_bytes"],
        "sealed_segment_count": 0,
        "status": "healthy",
        "tail": 1,
    }
    assert report[0]["retained_bytes"] > 0


def test_verify_empty_state_is_healthy(tmp_path, capsys):
    state = tmp_path / "state"

    assert _command("verify", state) == 0
    assert capsys.readouterr().out.strip() == "no peer journals found"


def test_ahead_cursor_is_reported_then_repaired_back_to_tail(tmp_path, capsys):
    state = tmp_path / "state"
    PeerJournal(state).append_events("hub-b", [event(1), event(2)])
    cursor_path(state).write_text("9")

    assert _command("verify", state, "--json") == 1
    before = json.loads(capsys.readouterr().out)[0]
    assert before["status"] == "cursor_ahead"
    assert before["repairable"] is True

    assert _command("repair-cursor", state, "--peer", "hub-b", "--json") == 0
    repaired = json.loads(capsys.readouterr().out)[0]
    assert repaired["healthy"] is True
    assert repaired["cursor"] == repaired["tail"] == 2


def test_repair_is_a_no_op_for_an_already_healthy_peer(tmp_path, capsys):
    state = tmp_path / "state"
    PeerJournal(state).append_events("hub-b", [event(1)])

    assert _command("repair-cursor", state, "--peer", "hub-b") == 0
    assert "healthy" in capsys.readouterr().out


def test_behind_cursor_and_corrupt_journal_are_never_repaired(tmp_path, capsys):
    state = tmp_path / "state"
    PeerJournal(state).append_events("hub-b", [event(1), event(2)])
    cursor_path(state).write_text("1")

    assert _command("repair-cursor", state, "--peer", "hub-b") == 1
    assert "forward repair is forbidden" in capsys.readouterr().err

    cursor_path(state).write_text("2")
    journal_path(state).write_text("{")
    assert _command("verify", state) == 1
    assert "corrupt" in capsys.readouterr().out
    assert _command("repair-cursor", state, "--peer", "hub-b") == 1
    assert "repair refused" in capsys.readouterr().err


def test_maintenance_refuses_a_live_daemon_lock(tmp_path, capsys):
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [event(1)])

    with journal.writer_lock("live-daemon"):
        assert _command("verify", state) == 1

    assert "live writer" in capsys.readouterr().err


def test_checkpoint_verify_and_explicit_prune_run_through_real_cli(tmp_path, capsys):
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1_000_000, segment_max_events=1),
    )
    journal.append_events("hub-b", [event(1)])
    journal.append_events("hub-b", [event(2)])

    assert _command("checkpoint", state, "--json") == 0
    checkpoint = json.loads(capsys.readouterr().out)
    assert checkpoint["anchor_count"] == 0
    assert checkpoint["peers"]["hub-b"] == {
        "cursor": 2,
        "event_count": 2,
        "sealed_last_seq": 2,
    }

    assert _command("checkpoint", state) == 0
    checkpoint_text = capsys.readouterr().out
    assert "checkpoint created_at=" in checkpoint_text
    assert "hub-b: cursor=2 events=2 sealed_tail=2" in checkpoint_text

    journal.append_events("hub-b", [event(3)])
    assert _command("verify", state, "--json") == 0
    before = json.loads(capsys.readouterr().out)[0]
    assert before["sealed_segment_count"] == 3
    assert before["checkpoint_cursor"] == 2
    assert before["replay_suffix_events"] == 1
    assert before["prunable_segments"] == 2
    assert before["oldest_segment_at"] == 1001.0

    assert _command("prune", state, "--before-checkpoint", "--json") == 0
    pruned = json.loads(capsys.readouterr().out)[0]
    assert pruned["segments_removed"] == 2
    assert pruned["base_last_seq"] == 2
    assert pruned["remaining_segments"] == 1
    assert len(segment_paths(state)) == 1

    assert _command("prune", state, "--before-checkpoint") == 0
    assert "hub-b: removed_segments=0" in capsys.readouterr().out

    assert _command("verify", state, "--json") == 0
    after = json.loads(capsys.readouterr().out)[0]
    assert after["base_last_seq"] == 2
    assert after["sealed_segment_count"] == 1
    assert after["prunable_segments"] == 0
    assert after["oldest_segment_at"] == 1003.0


def test_prune_cli_refuses_state_without_checkpoint(tmp_path, capsys):
    state = tmp_path / "state"
    PeerJournal(state).append_events("hub-b", [event(1)])

    assert _command("prune", state, "--before-checkpoint") == 1
    assert "requires a verified checkpoint" in capsys.readouterr().err


def test_empty_checkpoint_and_prune_render_bounded_text(tmp_path, capsys):
    state = tmp_path / "state"

    assert _command("checkpoint", state) == 0
    assert "peers=0 anchors=0" in capsys.readouterr().out
    assert _command("prune", state, "--before-checkpoint") == 0
    assert capsys.readouterr().out.strip() == "no checkpoint-covered peer journals found"


def test_verify_rejects_an_unsafe_explicit_peer_id(tmp_path, capsys):
    state = tmp_path / "state"

    assert _command("verify", state, "--peer", "../escape") == 1
    assert "peer_id must match" in capsys.readouterr().err
    assert not state.exists()


@pytest.mark.parametrize(
    ("action", "extra"),
    [
        ("verify", []),
        ("repair-cursor", []),
        ("prune", ["--before-checkpoint"]),
    ],
)
def test_explicit_absent_peer_is_rejected_before_state_creation(tmp_path, capsys, action, extra):
    state = tmp_path / action

    assert _command(action, state, *extra, "--peer", "absent") == 1
    assert capsys.readouterr().err == "error: Fleet state has no retained peer: 'absent'\n"
    assert not state.exists()


@pytest.mark.parametrize("action", ["verify", "prune"])
def test_duplicate_peer_selectors_are_rejected_before_state_creation(tmp_path, capsys, action):
    state = tmp_path / action
    extra = ["--before-checkpoint"] if action == "prune" else []

    assert _command(action, state, *extra, "--peer", "hub-b", "--peer", "hub-b") == 1
    assert capsys.readouterr().err == "error: journal --peer contains duplicate id 'hub-b'\n"
    assert not state.exists()
