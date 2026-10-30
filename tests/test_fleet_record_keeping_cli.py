# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — journal export and retention commands
"""Exercise snapshot observation through the public fleet CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from synapse_channel.core.persistence import EventStore

from synapse_fleet.cli import main

_REFUSAL = "Record observation refused; check the journal, keys, clock and export budgets."


def _journal(path: Path, *stamps: tuple[str, float]) -> Path:
    """Append real events and return the closed database path."""
    store = EventStore(path)
    try:
        for kind, stamp in stamps:
            store.append(kind, {"task_id": "T", "secret": "never-in-metadata"}, ts=stamp)
    finally:
        store.close()
    return path


def test_export_command_prints_the_snapshot_and_hides_the_payload(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """JSON and text from the CLI agree on a real journal and omit its payload."""
    path = _journal(
        tmp_path / "events.db",
        ("claim", 30.0),
        ("finding", -1.0),
        ("chat", 10.0),
    )
    assert main(["journal", "export", str(path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["entry_count"] == 3
    assert payload["purpose_counts"] == {
        "general_record": 1,
        "operation_record": 1,
        "risk_indicator": 1,
    }
    assert "never-in-metadata" not in json.dumps(payload)
    assert main(["journal", "export", str(path)]) == 0
    text = capsys.readouterr().out
    assert "Record-keeping export" in text
    assert "never-in-metadata" not in text
    assert "Time span:" in text


def test_retention_command_observes_without_deleting(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A reached, short, future, and empty window leave the journal bytes in place."""
    path = _journal(tmp_path / "retained.db", ("checkpoint", 1_577_836_800.0))
    before = path.read_bytes()
    assert main(["journal", "retention", str(path), "--as-of", "1600000000", "--json"]) == 0
    reached = json.loads(capsys.readouterr().out)
    assert reached["reaches_floor"] is True
    assert reached["event_count"] == 1
    assert "No data is deleted" in reached["scope_note"]
    assert path.read_bytes() == before

    short = _journal(tmp_path / "short.db", ("claim", 1_700_000_000.0))
    assert main(["journal", "retention", str(short), "--as-of", "1700000100"]) == 0
    assert "window is short" in capsys.readouterr().out

    future = _journal(tmp_path / "future.db", ("claim", 1_800_000_000.0))
    assert main(["journal", "retention", str(future), "--as-of", "1700000000", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["future_events"] is True

    empty = _journal(tmp_path / "empty.db", ("claim", 10.0))
    assert main(["journal", "retention", str(empty), "--through-seq", "0", "--as-of", "20"]) == 0
    assert "selected log is empty" in capsys.readouterr().out


def test_observation_refuses_a_missing_journal_budget_or_clock(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The CLI reports one refusal and does not invent a journal."""
    missing = tmp_path / "absent.db"
    assert main(["journal", "export", str(missing)]) == 2
    error = capsys.readouterr()
    assert error.out == ""
    assert error.err.strip() == _REFUSAL
    assert not missing.exists()

    path = _journal(tmp_path / "bounded.db", ("claim", 1.0), ("claim", 2.0))
    assert main(["journal", "export", str(path), "--max-events", "1"]) == 2
    assert capsys.readouterr().err.strip() == _REFUSAL
    assert main(["journal", "retention", str(path), "--as-of", "nan"]) == 2
    assert capsys.readouterr().err.strip() == _REFUSAL
    assert main(["journal", "export", str(path), "--through-seq", "-1"]) == 2
    assert capsys.readouterr().err.strip() == _REFUSAL
