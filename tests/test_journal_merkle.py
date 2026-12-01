# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — Core-compatible Merkle receipts over verified peer mirrors
"""Exercise mirror-root equality and every fail-closed evidence boundary."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from synapse_channel.core.merkle import build_root, root_to_json
from synapse_channel.core.receipt_signing import (
    check_receipt_merkle_signature,
    generate_receipt_signing_key,
)

from journal_test_support import cursor_path, event
from synapse_fleet import cli
from synapse_fleet.journal_audit_files import MIRROR_RECEIPT_KIND
from synapse_fleet.journal_merkle import _verified_complete_events
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_public_view import MIRROR_VIEW, viewed_events
from synapse_fleet.journal_retention import prune_before_checkpoint
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal


def _command(state: Path, *extra: str) -> int:
    return cli.main(
        [
            "journal",
            "merkle",
            "--state-dir",
            str(state),
            "--peer",
            "hub-b",
            *extra,
        ]
    )


def test_json_receipt_matches_the_core_root_and_through_boundary(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state = tmp_path / "state"
    events = [event(1), event(2), event(3)]
    PeerJournal(state).append_events("hub-b", events)

    assert _command(state, "--json") == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload == {
        "peer_id": "hub-b",
        **root_to_json(build_root(viewed_events(events))),
        "view": MIRROR_VIEW,
    }

    assert _command(state, "--through", "2", "--json") == 0
    through = json.loads(capsys.readouterr().out)
    assert through == {
        "peer_id": "hub-b",
        **root_to_json(build_root(viewed_events(events), through_seq=2)),
        "view": MIRROR_VIEW,
    }


def test_expected_root_match_and_mismatch_are_machine_gates(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state = tmp_path / "state"
    events = [event(1), event(2)]
    PeerJournal(state).append_events("hub-b", events)
    expected = build_root(viewed_events(events)).root

    assert _command(state, "--expect", expected.upper()) == 0
    captured = capsys.readouterr()
    assert "peer mirror: hub-b" in captured.out
    assert f"view: {MIRROR_VIEW}" in captured.out
    assert f"root matches: {expected}" in captured.err

    wrong = "0" * 64
    assert _command(state, "--expect", wrong, "--json") == 1
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["root"] == expected
    assert payload["expected_root"] == wrong
    assert payload["matches_expected"] is False
    assert f"root mismatch: expected {wrong}, got {expected}" in captured.err


def test_signed_json_receipt_uses_the_core_attestation_envelope(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state = tmp_path / "state"
    events = [event(1), event(2)]
    PeerJournal(state).append_events("hub-b", events)
    key_path = tmp_path / "mirror.key"
    public_key = generate_receipt_signing_key(key_path)
    expected = build_root(viewed_events(events)).root

    assert (
        _command(
            state,
            "--expect",
            expected,
            "--signing-key",
            str(key_path),
            "--json",
        )
        == 0
    )
    captured = capsys.readouterr()
    receipt = json.loads(captured.out)
    assert receipt["receipt_kind"] == MIRROR_RECEIPT_KIND
    assert receipt["peer_id"] == "hub-b"
    assert receipt["verification"]["merkle"] == {
        **root_to_json(build_root(viewed_events(events))),
        "view": MIRROR_VIEW,
    }
    assert receipt["comparison"] == {
        "expected_root": expected,
        "matches_expected": True,
    }
    check = check_receipt_merkle_signature(
        receipt,
        trusted_keys={public_key.key_id: public_key.public_key},
    )
    assert check.status == "pass"
    assert f"root matches: {expected}" in captured.err


def test_signing_and_through_options_refuse_unsafe_invocations(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state = tmp_path / "state"
    PeerJournal(state).append_events("hub-b", [event(1)])
    key_path = tmp_path / "mirror.key"
    generate_receipt_signing_key(key_path)

    assert _command(state, "--signing-key", str(key_path)) == 1
    assert "--signing-key requires --json" in capsys.readouterr().err

    assert _command(state, "--signing-key", str(tmp_path / "missing.key"), "--json") == 1
    assert "cannot read receipt-signing key" in capsys.readouterr().err

    assert _command(state, "--through", "-1", "--json") == 1
    assert "--through must be a non-negative sequence" in capsys.readouterr().err

    assert _command(state, "--signing-key", str(key_path), "--json") == 0
    receipt = json.loads(capsys.readouterr().out)
    assert "comparison" not in receipt


def test_missing_unhealthy_and_live_mirrors_never_emit_a_root(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state = tmp_path / "state"

    assert _command(state, "--json") == 1
    assert "has no durable mirror" in capsys.readouterr().err

    journal = PeerJournal(state)
    journal.append_events("hub-b", [event(1), event(2)])
    cursor_path(state).write_text("1", encoding="utf-8")
    assert _command(state, "--json") == 1
    assert "behind segmented journal tail 2" in capsys.readouterr().err

    cursor_path(state).write_text("2", encoding="utf-8")
    with journal.writer_lock("live-daemon"):
        assert _command(state, "--json") == 1
    assert "live writer" in capsys.readouterr().err


def test_existing_state_refuses_an_absent_selected_mirror(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state = tmp_path / "state"
    PeerJournal(state).append_events("other-peer", [event(1)])

    assert _command(state, "--json") == 1
    output = capsys.readouterr()
    assert "has no durable mirror" in output.err
    assert output.out == ""


def test_verified_event_loader_refuses_an_absent_mirror(tmp_path: Path) -> None:
    with pytest.raises(JournalIntegrityError, match="has no durable mirror"):
        _verified_complete_events(PeerJournal(tmp_path / "state"), "hub-b")


def test_pruned_mirror_refuses_to_masquerade_as_a_full_log_root(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1_000_000, segment_max_events=1),
    )
    journal.append_events("hub-b", [event(1)])
    journal.append_events("hub-b", [event(2)])
    with journal.writer_lock("checkpoint"):
        journal.create_checkpoint()
    journal.append_events("hub-b", [event(3)])
    with journal.writer_lock("prune"):
        prune_before_checkpoint(journal, ["hub-b"])

    assert _command(state, "--json") == 1
    error = capsys.readouterr().err
    assert "full-log Merkle root unavailable" in error
    assert "pruned events through seq 2" in error


def test_the_mirror_root_commits_the_view_of_a_row_journalled_raw(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A raw claim an older Fleet journalled is committed as the view its owner now serves."""
    state = tmp_path / "state"
    raw_claim = event(
        1,
        kind="claim",
        payload={
            "task_id": "T1",
            "owner": "agent-a",
            "status": "claimed",
            "quota_principal": "principal-a",
            "via_peer": "hub-z",
        },
    )
    PeerJournal(state).append_events("hub-b", [raw_claim])

    assert _command(state, "--json") == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["root"] == build_root(viewed_events([raw_claim])).root
    assert payload["root"] != build_root([raw_claim]).root
