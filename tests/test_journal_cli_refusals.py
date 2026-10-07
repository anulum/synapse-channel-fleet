# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — caller-safe journal CLI refusal and recovery
"""Keep generated filesystem and parser diagnostics out of public CLI results."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from synapse_fleet import cli
from synapse_fleet.journal_atomic import atomic_replace_bytes
from synapse_fleet.journal_checkpoint import checkpoint_path
from synapse_fleet.journal_retention_plan import prune_plan_path
from synapse_fleet.peer_journal import PeerJournal


def _event() -> StoredEvent:
    """Use an actual supported event in both damaged and recovered journals."""
    return StoredEvent(1, 1.0, EventKind.TASK_UPDATE, {"task_id": "task"})


def test_public_journal_cli_refuses_a_real_bad_parent_without_echoing_its_name(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A real filesystem failure returns one authored sentence and retains its input."""
    parent = tmp_path / "PRIVATE_ANCESTOR_MARKER"
    parent.write_bytes(b"unchanged owned file")
    assert cli.main(["journal", "verify", "--state-dir", str(parent / "state"), "--json"]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err == "error: cannot create peer-journal layout\n"
    assert parent.read_bytes() == b"unchanged owned file"
    assert sorted(path.name for path in tmp_path.iterdir()) == [parent.name]


@pytest.mark.parametrize(
    ("damaged", "detail"),
    [
        (b"{PRIVATE_JSON_MARKER\n", "journal for 'peer' corrupt at line 1"),
        (b"\xffPRIVATE_UTF8_MARKER", "journal for 'peer' is not UTF-8"),
        (
            b"[" * 16_384 + b"0" + b"]" * 16_384,
            "journal for 'peer' corrupt at line 1",
        ),
        (
            b'{"kind":"task_update","payload":{},"seq":1,"ts":NaN}\n',
            "journal for 'peer' corrupt at line 1: non-finite JSON constant",
        ),
    ],
    ids=["invalid-json", "invalid-utf8", "nested-json", "non-finite"],
)
def test_public_journal_cli_reports_authored_corruption_and_recovers_original_bytes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], damaged: bytes, detail: str
) -> None:
    """Parser failures preserve damaged evidence and a restored journal verifies again."""
    state = tmp_path / "damaged-journal"
    journal = PeerJournal(state)
    assert journal.append_events("peer", [_event()]) == 1
    path = state / "journal" / "peer.jsonl"
    original = path.read_bytes()
    path.write_bytes(damaged)
    assert cli.main(["journal", "verify", "--state-dir", str(state), "--json"]) == 1
    output = capsys.readouterr()
    assert output.err == ""
    report = json.loads(output.out)
    assert report[0]["status"] == "corrupt"
    assert report[0]["detail"] == detail
    assert "PRIVATE_" not in output.out
    assert "Expecting" not in output.out and "codec can't decode" not in output.out
    assert path.read_bytes() == damaged
    path.write_bytes(original)
    assert cli.main(["journal", "verify", "--state-dir", str(state), "--json"]) == 0
    recovered = capsys.readouterr()
    assert recovered.err == ""
    assert json.loads(recovered.out)[0]["healthy"] is True
    assert journal.read_events("peer") == [_event()]


@pytest.mark.parametrize(
    "damaged",
    [
        b"{PRIVATE_CHECKPOINT_MARKER",
        b"[" * 16_384 + b"0" + b"]" * 16_384,
    ],
    ids=["invalid", "nested"],
)
def test_public_journal_cli_refuses_invalid_checkpoint_json_and_recovers_its_fold(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], damaged: bytes
) -> None:
    """A real damaged checkpoint refuses without exposing parser phrasing or replacing it."""
    state = tmp_path / "damaged-checkpoint"
    journal = PeerJournal(state)
    assert journal.append_events("peer", [_event()]) == 1
    checkpoint = journal.create_checkpoint(clock=lambda: 2.0)
    path = checkpoint_path(state)
    original = path.read_bytes()
    path.write_bytes(damaged)
    assert cli.main(["journal", "verify", "--state-dir", str(state), "--json"]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err == "error: journal checkpoint is invalid JSON\n"
    assert path.read_bytes() == damaged
    path.write_bytes(original)
    assert cli.main(["journal", "verify", "--state-dir", str(state), "--json"]) == 0
    recovered = capsys.readouterr()
    assert recovered.err == ""
    assert json.loads(recovered.out)[0]["healthy"] is True
    assert journal.verified_checkpoint() == checkpoint


@pytest.mark.parametrize("kind", ["manifest", "prune-plan"])
@pytest.mark.parametrize(
    "raw",
    [
        b"{PRIVATE_SEGMENT_MARKER",
        b"\xffPRIVATE_SEGMENT_MARKER",
        b'{"value":NaN}',
        b"[" * 16_384 + b"0" + b"]" * 16_384,
    ],
    ids=["json", "utf8", "nonfinite", "nested"],
)
def test_public_journal_cli_refuses_protected_segment_metadata_and_recovers(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], kind: str, raw: bytes
) -> None:
    """Refuse real damaged metadata, retain evidence and verify the restored sealed prefix."""
    state = tmp_path / "segment-metadata"
    journal = PeerJournal(state)
    assert journal.append_events("peer", [_event()]) == 1
    journal.seal_active("peer", force=True)
    segment_dir = state / "journal" / "segments" / "peer"
    manifest = segment_dir / "manifest.json"
    before = manifest.read_bytes()
    path = manifest if kind == "manifest" else prune_plan_path(segment_dir)
    atomic_replace_bytes(path, raw, label="owned damaged segment metadata")
    assert cli.main(["journal", "verify", "--state-dir", str(state), "--json"]) == 1
    output = capsys.readouterr()
    detail = (
        "segment manifest is invalid JSON"
        if kind == "manifest"
        else "journal prune plan is invalid JSON"
    )
    if kind == "manifest":
        assert output.err == ""
        assert json.loads(output.out)[0]["detail"] == detail
    else:
        assert output.out == ""
        assert output.err == f"error: {detail}\n"
    assert "PRIVATE_" not in output.out + output.err
    assert path.read_bytes() == raw
    if kind == "manifest":
        atomic_replace_bytes(path, before, label="restore owned segment manifest")
    else:
        path.unlink()
        assert manifest.read_bytes() == before
    assert cli.main(["journal", "verify", "--state-dir", str(state), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["healthy"] is True
    assert journal.read_events("peer") == [_event()]
