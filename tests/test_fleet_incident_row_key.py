# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — incident timeline over row-authenticated hub journals
"""Read journals whose rows carry MACs, as a real Core hub writes them."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from synapse_channel.core.event_row_mac import load_or_create_row_mac_key, row_mac_key_path
from synapse_channel.core.persistence import EventStore

from synapse_fleet.cli import main
from synapse_fleet.incident_timeline import resolve_row_mac_key

_REFUSAL = "Incident timeline refused; check the journal and the sequence floor."


def _authenticated(path: Path, task: str = "T") -> Path:
    """Write one hub-style journal whose rows carry MACs; return its key file."""
    key_file = row_mac_key_path(path)
    store = EventStore(path)
    try:
        key = load_or_create_row_mac_key(key_file, current_max_seq=0, log_has_macs=False)
        assert store.enable_row_mac(key) == ()
        store.append("claim", {"task_id": task, "hub": "hub-a"}, ts=1_700_000_000.0)
        store.append("release", {"task_id": task, "hub": "hub-a"}, ts=1_700_000_001.0)
    finally:
        store.close()
    return key_file


def _timeline(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    """Run the shipped command and return its exit code, stdout and stderr."""
    code = main(["incident", "timeline", *argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err.strip()


def test_the_hub_key_beside_the_journal_is_used(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A copied hub journal with its own key reads; neither file is changed."""
    journal = tmp_path / "hub.db"
    key_file = _authenticated(journal)
    before = (journal.read_bytes(), key_file.read_bytes())
    code, out, _err = _timeline([str(journal), "--task", "T", "--json"], capsys)
    assert code == 0
    payload = json.loads(out)
    assert [row["kind"] for row in payload["events"]] == ["claim", "release"]
    assert payload["verdicts"][0]["verdict"] == "UNKNOWN_INQUIRE"
    assert (journal.read_bytes(), key_file.read_bytes()) == before


def test_a_named_key_opens_a_journal_whose_key_was_moved(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without the key the journal is refused; the named key opens it."""
    journal = tmp_path / "hub.db"
    moved = tmp_path / "keys" / "hub.key"
    moved.parent.mkdir()
    _authenticated(journal).rename(moved)
    assert _timeline([str(journal)], capsys) == (2, "", _REFUSAL)
    code, out, _err = _timeline([str(journal), "--row-mac-key", str(moved), "--json"], capsys)
    assert code == 0
    assert len(json.loads(out)["events"]) == 2
    assert not row_mac_key_path(journal).exists()


def test_a_missing_or_wrong_named_key_is_refused_and_never_created(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A named key that is absent stays absent; another hub's key fails closed."""
    journal = tmp_path / "hub.db"
    _authenticated(journal)
    absent = tmp_path / "absent.key"
    assert _timeline([str(journal), "--row-mac-key", str(absent)], capsys) == (2, "", _REFUSAL)
    assert not absent.exists()
    other = tmp_path / "other.db"
    other_key = _authenticated(other)
    assert _timeline([str(journal), "--row-mac-key", str(other_key)], capsys) == (
        2,
        "",
        _REFUSAL,
    )


def test_a_loose_key_file_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A hub key readable by others is not trusted."""
    journal = tmp_path / "hub.db"
    _authenticated(journal).chmod(0o644)
    assert _timeline([str(journal)], capsys) == (2, "", _REFUSAL)


def test_each_journal_of_a_pair_uses_its_own_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The second journal opens with its own key, named or beside it."""
    left = tmp_path / "left.db"
    right = tmp_path / "right.db"
    _authenticated(left)
    moved = tmp_path / "right.key"
    _authenticated(right).rename(moved)
    pair = [str(left), "--second-journal", str(right), "--json"]
    assert _timeline(pair, capsys) == (2, "", _REFUSAL)
    code, out, _err = _timeline([*pair, "--second-row-mac-key", str(moved)], capsys)
    assert code == 0
    assert json.loads(out)["verdicts"][0]["verdict"] == "UNKNOWN_INQUIRE"


def test_a_second_key_without_a_second_journal_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A second key with nothing to open is an operator error, not ignored."""
    journal = tmp_path / "hub.db"
    key_file = _authenticated(journal)
    assert _timeline([str(journal), "--second-row-mac-key", str(key_file)], capsys) == (
        2,
        "",
        _REFUSAL,
    )


def test_a_bad_second_key_is_refused_even_when_no_task_matches(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Keys are checked before the selection, so an empty selection hides no error."""
    left = tmp_path / "left.db"
    right = tmp_path / "right.db"
    _authenticated(left)
    _authenticated(right)
    absent = tmp_path / "absent.key"
    argv = [str(left), "--task", "NONE", "--second-journal", str(right)]
    assert _timeline([*argv, "--second-row-mac-key", str(absent)], capsys) == (2, "", _REFUSAL)


def test_resolve_returns_none_only_when_no_key_is_named_or_present(tmp_path: Path) -> None:
    """No key file means no key; a named absent file is an error and is not created."""
    journal = tmp_path / "plain.db"
    EventStore(journal).close()
    assert resolve_row_mac_key(journal) is None
    absent = tmp_path / "absent.key"
    with pytest.raises(ValueError, match="missing"):
        resolve_row_mac_key(journal, absent)
    assert not absent.exists()
    signed = tmp_path / "signed.db"
    key_file = _authenticated(signed)
    loaded = resolve_row_mac_key(signed)
    assert loaded is not None
    assert loaded == resolve_row_mac_key(journal, key_file)
