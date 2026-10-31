# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — incident timeline command
"""Exercise retry verdicts through the public fleet CLI and a real journal."""

from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path

import pytest
from synapse_channel.core.persistence import EventStore

from journal_test_support import cursor_path, event, journal_path
from synapse_fleet.cli import main
from synapse_fleet.peer_journal import PeerJournal

_SECRET = "never-in-metadata"
_REFUSAL = "Incident timeline refused; check the journal and the sequence floor."


def _store(path: Path, payloads: list[dict[str, object]]) -> bytes:
    """Append real events and return the closed database bytes."""
    store = EventStore(path)
    try:
        for payload in payloads:
            body = {"secret": _SECRET, **payload}
            store.append("claim", body, ts=1_700_000_000.0)
    finally:
        store.close()
    return path.read_bytes()


def _safe(root: Path) -> dict[str, object]:
    """Evidence that permits one retry and names no payload secret."""
    return {
        "task_id": "T",
        "hub": "hub-b",
        "deployment_root": str(root),
        "snapshot_epoch": 2,
        "fence_epoch": 2,
        "operation": "journal_verify",
        "partitioned": False,
        "offline": False,
        "cursor": 1,
        "tail": 1,
        "budget_remaining": 3,
    }


def test_retry_is_safe_only_when_every_record_agrees(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A real journal with an absent marker, a current epoch, and a fresh cursor."""
    root = tmp_path / "deploy"
    root.mkdir()
    state = tmp_path / "state"
    PeerJournal(state).append_events("hub-b", [event(1)])
    path = tmp_path / "events.db"
    before = _store(path, [_safe(root)])
    assert (
        main(
            [
                "incident",
                "timeline",
                str(path),
                "--state-dir",
                str(state),
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdicts"] == [
        {
            "evidence": "recovery was not observed; authority may decide; cursor equals tail",
            "evidence_seq": 1,
            "task_id": "T",
            "verdict": "SAFE_TO_RETRY",
        }
    ]
    assert _SECRET not in json.dumps(payload)
    assert path.read_bytes() == before
    assert main(["incident", "timeline", str(path)]) == 0
    unchecked = capsys.readouterr().out
    assert "SAFE_TO_RETRY" not in unchecked
    assert "peer freshness not checked" in unchecked


def test_observed_mutation_is_not_a_retry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A deployment marker that already exists is ALREADY_HAPPENED."""
    root = tmp_path / "deploy"
    root.mkdir()
    (root / "DEPLOYED").write_text("done", encoding="utf-8")
    path = tmp_path / "events.db"
    _store(path, [{"task_id": "T", "deployment_root": str(root)}])
    assert main(["incident", "timeline", str(path), "--task", "T"]) == 0
    text = capsys.readouterr().out
    assert "ALREADY_HAPPENED" in text
    assert _SECRET not in text


def test_cursor_behind_the_tail_is_stale(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A cursor behind its tail is STALE_NODE even when recovery was not observed."""
    root = tmp_path / "deploy"
    root.mkdir()
    payload = _safe(root)
    payload["cursor"] = 1
    payload["tail"] = 4
    path = tmp_path / "events.db"
    _store(path, [payload])
    assert main(["incident", "timeline", str(path), "--json"]) == 0
    verdict = json.loads(capsys.readouterr().out)["verdicts"][0]
    assert verdict["verdict"] == "STALE_NODE"
    assert "behind tail" in verdict["evidence"]


def test_missing_or_contradictory_evidence_is_not_safe(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Unknown, disagreement, a restored epoch, and an empty budget stay unknown."""
    bare = tmp_path / "bare.db"
    _store(bare, [{"task_id": "T"}])
    assert main(["incident", "timeline", str(bare)]) == 0
    bare_text = capsys.readouterr().out
    assert "UNKNOWN_INQUIRE" in bare_text
    assert "no recovery assessment" in bare_text

    present = tmp_path / "present"
    present.mkdir()
    (present / "DEPLOYED").write_text("done", encoding="utf-8")
    absent = tmp_path / "absent"
    absent.mkdir()
    mixed = tmp_path / "mixed.db"
    _store(
        mixed,
        [
            {"task_id": "T", "deployment_root": str(present)},
            {"task_id": "T", "deployment_root": str(absent)},
        ],
    )
    assert main(["incident", "timeline", str(mixed), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["verdicts"][0]["evidence"] == (
        "recovery assessments disagree"
    )

    restored = tmp_path / "restored.db"
    body = _safe(tmp_path / "later")
    (tmp_path / "later").mkdir()
    body["snapshot_epoch"] = 1
    body["fence_epoch"] = 4
    body["operation"] = "claim"
    _store(restored, [body])
    assert main(["incident", "timeline", str(restored)]) == 0
    assert "authority refused: restored_backup" in capsys.readouterr().out

    budget = tmp_path / "budget.db"
    spent = _safe(tmp_path / "spent")
    (tmp_path / "spent").mkdir()
    spent["budget_remaining"] = 0
    _store(budget, [spent])
    assert main(["incident", "timeline", str(budget)]) == 0
    assert "budget remaining is 0" in capsys.readouterr().out


def test_filters_and_refusals(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Sequence and task filters select rows. A missing journal is refused."""
    path = tmp_path / "events.db"
    _store(path, [{"task_id": "A", "hub": "h"}, {"task_id": "B", "hub": "h"}])
    assert main(["incident", "timeline", str(path), "--since", "2", "--task", "B", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [event["seq"] for event in payload["events"]] == [2]
    assert payload["verdicts"][0]["task_id"] == "B"

    empty = tmp_path / "empty.db"
    _store(empty, [{"task_id": "A"}])
    assert main(["incident", "timeline", str(empty), "--task", "missing"]) == 0
    assert "no events for this selection" in capsys.readouterr().out

    missing = tmp_path / "absent.db"
    assert main(["incident", "timeline", str(missing)]) == 2
    error = capsys.readouterr()
    assert error.out == ""
    assert error.err.strip() == _REFUSAL
    assert main(["incident", "timeline", str(path), "--since", "-1"]) == 2
    assert capsys.readouterr().err.strip() == _REFUSAL


def test_bad_records_and_peer_journal(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Unreadable evidence and a cursor ahead of its tail are not a retry."""
    path = tmp_path / "events.db"
    file_root = tmp_path / "not-a-directory"
    file_root.write_text("x", encoding="utf-8")
    database = tmp_path / "migrations.db"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE schema_migrations (id TEXT)")
    connection.execute("INSERT INTO schema_migrations (id) VALUES ('m1')")
    connection.commit()
    connection.close()
    _store(
        path,
        [
            {
                "task_id": "bad",
                "deployment_root": str(file_root),
                "commit_repository": str(tmp_path),
                "commit_revision": "HEAD",
                "migration_database": str(database),
                "migration_id": "m1",
                "cursor": 5,
                "tail": 1,
                "snapshot_epoch": True,
                "fence_epoch": 1,
                "partitioned": "yes",
                "budget_remaining": True,
            }
        ],
    )
    assert main(["incident", "timeline", str(path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["verdicts"][0]["verdict"] == "UNKNOWN_INQUIRE"

    ahead = tmp_path / "ahead.db"
    root = tmp_path / "ahead-deploy"
    root.mkdir()
    body = _safe(root)
    body["cursor"] = 5
    body["tail"] = 1
    _store(ahead, [body])
    assert main(["incident", "timeline", str(ahead)]) == 0
    assert "ahead of tail" in capsys.readouterr().out

    state = tmp_path / "missing-peer"
    PeerJournal(state).append_events("hub-b", [event(1)])
    peer = tmp_path / "peer.db"
    payload = _safe(root)
    payload.pop("cursor")
    payload.pop("tail")
    payload["hub"] = "missing"
    _store(peer, [payload])
    assert main(["incident", "timeline", str(peer), "--state-dir", str(state)]) == 0
    assert "not initialised" in capsys.readouterr().out


def test_partial_records_stay_unknown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A single missing fact is not filled in, and an empty task name is refused."""
    root = tmp_path / "deploy"
    root.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.test"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "t"], check=True)
    (repo / "readme").write_text("readme", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "readme"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "-c", "commit.gpgsign=false", "commit", "-q", "-m", "readme"],
        check=True,
    )
    path = tmp_path / "events.db"
    _store(
        path,
        [
            {"task_id": "plain", "deployment_root": str(root)},
            {"task_id": "text", "deployment_root": ""},
            {"task_id": "epoch", "snapshot_epoch": 1},
            {
                "task_id": "flag",
                "snapshot_epoch": 1,
                "fence_epoch": 1,
                "partitioned": "yes",
            },
            {
                "task_id": "operation",
                "snapshot_epoch": 1,
                "fence_epoch": 1,
                "operation": "nope",
            },
            {"task_id": "cursor", "cursor": 1},
            {
                "task_id": "commit",
                "commit_repository": str(repo),
                "commit_revision": "HEAD",
            },
            {"task_id": "migration", "migration_database": str(tmp_path), "migration_id": "m"},
            {"task_id": "hub", "hub": 7},
            {"task_id": "peer", "hub": "../escape", "deployment_root": str(root)},
            {"task_id": "negative", "cursor": -1, "tail": 1},
        ],
    )
    assert main(["incident", "timeline", str(path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    verdicts = {item["task_id"]: item["verdict"] for item in payload["verdicts"]}
    assert verdicts["plain"] == "UNKNOWN_INQUIRE"
    assert "evidence does not support a retry" in payload["verdicts"][0]["evidence"] or any(
        item["evidence"] == "evidence does not support a retry" for item in payload["verdicts"]
    )
    assert all(item["verdict"] != "SAFE_TO_RETRY" for item in payload["verdicts"])
    assert main(["incident", "timeline", str(path), "--task", ""]) == 2
    assert capsys.readouterr().err.strip() == _REFUSAL


def test_boolean_flags_and_peer_reports(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A real boolean is read, and a peer report with a hole is not a retry."""
    root = tmp_path / "deploy"
    root.mkdir()
    path = tmp_path / "events.db"
    _store(
        path,
        [
            {
                "task_id": "flag",
                "deployment_root": str(root),
                "snapshot_epoch": 1,
                "fence_epoch": 1,
                "partitioned": True,
                "offline": False,
            },
            {"task_id": "escape", "hub": "../escape", "deployment_root": str(root)},
            {"task_id": "nocursor", "hub": "hub-b", "deployment_root": str(root)},
            {"task_id": "notail", "hub": "hub-c", "deployment_root": str(root)},
        ],
    )
    assert main(["incident", "timeline", str(path), "--task", "flag", "--json"]) == 0
    flagged = json.loads(capsys.readouterr().out)["verdicts"][0]
    assert flagged["verdict"] == "UNKNOWN_INQUIRE"
    assert "not a boolean" not in flagged["evidence"]

    present = tmp_path / "present"
    PeerJournal(present).append_events("hub-b", [event(1)])
    assert (
        main(["incident", "timeline", str(path), "--task", "escape", "--state-dir", str(present)])
        == 0
    )
    assert "cannot be read" in capsys.readouterr().out

    bare = tmp_path / "bare"
    PeerJournal(bare).append_events("hub-b", [event(1)])
    cursor_path(bare).write_text("NaN", encoding="ascii")
    assert (
        main(["incident", "timeline", str(path), "--task", "nocursor", "--state-dir", str(bare)])
        == 0
    )
    assert "has no cursor and tail" in capsys.readouterr().out

    torn = tmp_path / "torn"
    PeerJournal(torn).append_events("hub-c", [event(1)])
    journal = journal_path(torn, "hub-c")
    journal.write_text(journal.read_text(encoding="utf-8") + "not-json\n", encoding="utf-8")
    assert (
        main(["incident", "timeline", str(path), "--task", "notail", "--state-dir", str(torn)]) == 0
    )
    assert "has no cursor and tail" in capsys.readouterr().out


def _verdict(path: Path, capsys: pytest.CaptureFixture[str], *extra: str) -> dict[str, object]:
    """Run one JSON timeline and return its single verdict."""
    assert main(["incident", "timeline", str(path), "--json", *extra]) == 0
    body = json.loads(capsys.readouterr().out)
    verdict = body["verdicts"][0]
    assert isinstance(verdict, dict)
    return verdict


def test_since_keeps_the_blocking_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A sequence floor hides rows and still refuses a retry the full record refuses."""
    root = tmp_path / "deploy"
    root.mkdir()
    state = tmp_path / "state"
    PeerJournal(state).append_events("hub-b", [event(1)])
    later = _safe(root)
    blockers: list[tuple[str, dict[str, object], str]] = [
        ("budget", {**_safe(root), "budget_remaining": 0}, "budget remaining is 0"),
        (
            "authority",
            {**_safe(root), "snapshot_epoch": 1, "fence_epoch": 4, "operation": "claim"},
            "authority refused: restored_backup",
        ),
        ("stale", {**_safe(root), "cursor": 0, "tail": 5}, "behind tail"),
        ("malformed", {**_safe(root), "cursor": -1}, "not a nonnegative integer"),
    ]
    for name, earlier, evidence in blockers:
        path = tmp_path / f"{name}.db"
        _store(path, [earlier, later])
        whole = _verdict(path, capsys, "--state-dir", str(state))
        assert (
            main(
                [
                    "incident",
                    "timeline",
                    str(path),
                    "--json",
                    "--state-dir",
                    str(state),
                    "--since",
                    "2",
                ]
            )
            == 0
        )
        shown = json.loads(capsys.readouterr().out)
        assert [item["seq"] for item in shown["events"]] == [2]
        narrowed = shown["verdicts"][0]
        assert narrowed["verdict"] == whole["verdict"]
        assert narrowed["verdict"] != "SAFE_TO_RETRY"
        assert evidence in str(narrowed["evidence"])

    omitted = tmp_path / "omitted.db"
    body = _safe(root)
    body.pop("partitioned")
    body.pop("offline")
    _store(omitted, [body])
    missing_flag = _verdict(omitted, capsys, "--state-dir", str(state))
    assert missing_flag["verdict"] == "UNKNOWN_INQUIRE"
    assert missing_flag["evidence"] == "partitioned is absent"

    unknown = tmp_path / "unknown-op.db"
    operation = _safe(root)
    operation["operation"] = "nope"
    _store(unknown, [operation])
    bad_operation = _verdict(unknown, capsys)
    assert bad_operation["evidence"] == "authority evidence cannot be read"
