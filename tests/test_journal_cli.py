# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — journal maintenance CLI tests
"""Exercise verify and cursor-back repair through the real Fleet CLI."""

import json

from journal_test_support import cursor_path, event, journal_path
from synapse_fleet import cli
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
    assert report == [
        {
            "cursor": 1,
            "detail": "cursor equals the strictly decoded journal tail",
            "event_count": 1,
            "healthy": True,
            "peer_id": "hub-b",
            "repairable": False,
            "status": "healthy",
            "tail": 1,
        }
    ]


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


def test_verify_rejects_an_unsafe_explicit_peer_id(tmp_path, capsys):
    state = tmp_path / "state"

    assert _command("verify", state, "--peer", "../escape") == 1
    assert "peer_id must match" in capsys.readouterr().err
