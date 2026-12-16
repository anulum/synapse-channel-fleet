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
from synapse_channel.core.journal import EventKind, record_release
from synapse_channel.core.persistence import EventStore

from journal_test_support import cursor_path, event, journal_path, manifest_path, segment_dir
from snapshot_support import assert_matches_snapshot
from synapse_fleet.cli import main
from synapse_fleet.incident_timeline import build_incident_timeline
from synapse_fleet.journal_checkpoint import JournalCheckpoint, decode_checkpoint
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_retention_plan import PrunePlan, prune_plan_path, write_prune_plan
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
    assert_matches_snapshot("incident-timeline-unchecked-peers", unchecked)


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


def test_sidecar_release_shows_via_beside_owner_and_keeps_owner_release_unchanged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Real Core release rows show via beside owner for sidecars and keep today's format."""
    path = tmp_path / "releases.db"
    store = EventStore(path)
    try:
        record_release(store, "T-owner")
        record_release(store, "T-sidecar", owner="PROJ/alice", via="PROJ/alice-release")
    finally:
        store.close()
    before = path.read_bytes()

    assert main(["incident", "timeline", str(path)]) == 0
    lines = capsys.readouterr().out.splitlines()
    owner_line = next(line for line in lines if "task=T-owner" in line)
    sidecar_line = next(line for line in lines if "task=T-sidecar" in line)
    assert owner_line.endswith(" release hub=- task=T-owner")
    assert "owner=" not in owner_line
    assert "via=" not in owner_line
    assert sidecar_line.endswith(
        " release hub=- task=T-sidecar owner=PROJ/alice via=PROJ/alice-release"
    )

    assert main(["incident", "timeline", str(path), "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    owner_event, sidecar_event = document["events"]
    assert set(owner_event) == {"seq", "iso_time", "kind", "hub", "task_id"}
    assert owner_event["kind"] == EventKind.RELEASE
    assert owner_event["task_id"] == "T-owner"
    assert set(sidecar_event) == {"seq", "iso_time", "kind", "hub", "task_id", "owner", "via"}
    assert sidecar_event["kind"] == EventKind.RELEASE
    assert sidecar_event["task_id"] == "T-sidecar"
    assert sidecar_event["owner"] == "PROJ/alice"
    assert sidecar_event["via"] == "PROJ/alice-release"
    assert [v["verdict"] for v in document["verdicts"]] == ["UNKNOWN_INQUIRE", "UNKNOWN_INQUIRE"]
    assert path.read_bytes() == before


def test_release_via_ignores_malformed_values_owner_without_via_and_non_release_rows(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Non-release rows, owner-only rows, and malformed tokens never leak into rendered output."""
    path = tmp_path / "edge-releases.db"
    store = EventStore(path)
    try:
        store.append(
            EventKind.CLAIM,
            {
                "task_id": "T-claim",
                "owner": "PROJ/alice",
                "via": "PROJ/alice-release",
                "secret": _SECRET,
            },
            ts=1_700_000_000.0,
        )
        store.append(
            EventKind.RELEASE,
            {"task_id": "T-owner-only", "owner": "PROJ/alice", "secret": _SECRET},
            ts=1_700_000_001.0,
        )
        store.append(
            EventKind.RELEASE,
            {"task_id": "T-non-string-via", "owner": "PROJ/alice", "via": 7},
            ts=1_700_000_002.0,
        )
        store.append(
            EventKind.RELEASE,
            {
                "task_id": "T-injected-via",
                "owner": "PROJ/alice",
                "via": "PROJ/alice-release\n999 forged",
            },
            ts=1_700_000_003.0,
        )
        store.append(
            EventKind.RELEASE,
            {"task_id": "T-space-via", "owner": "PROJ/alice", "via": "PROJ/alice release"},
            ts=1_700_000_004.0,
        )
        store.append(
            EventKind.RELEASE,
            {"task_id": "T-c1-csi-via", "owner": "PROJ/alice", "via": "a\u009b31mX"},
            ts=1_700_000_004.1,
        )
        store.append(
            EventKind.RELEASE,
            {"task_id": "T-rtl-via", "owner": "PROJ/alice", "via": "own\u202eer"},
            ts=1_700_000_004.2,
        )
        store.append(
            EventKind.RELEASE,
            {"task_id": "T-zwsp-via", "owner": "PROJ/alice", "via": "a\u200bb"},
            ts=1_700_000_004.3,
        )
        store.append(
            EventKind.RELEASE,
            {"task_id": "T-rtl-owner", "owner": "own\u202eer", "via": "PROJ/bob-release"},
            ts=1_700_000_004.4,
        )
        store.append(
            EventKind.RELEASE,
            {"task_id": "T-via-only", "owner": "bad\nowner", "via": "PROJ/bob-release"},
            ts=1_700_000_005.0,
        )
        store.append(
            EventKind.RELEASE,
            {
                "task_id": "T-valid",
                "owner": "PROJ/carol",
                "via": "PROJ/carol-release",
                "secret": _SECRET,
            },
            ts=1_700_000_006.0,
        )
    finally:
        store.close()

    assert main(["incident", "timeline", str(path)]) == 0
    text = capsys.readouterr().out
    assert _SECRET not in text
    assert "999 forged" not in text
    by_task = {
        line.split("task=", 1)[1].split(" ", 1)[0]: line
        for line in text.splitlines()
        if "task=" in line
    }
    for unchanged in (
        "T-claim",
        "T-owner-only",
        "T-non-string-via",
        "T-injected-via",
        "T-space-via",
        "T-c1-csi-via",
        "T-rtl-via",
        "T-zwsp-via",
    ):
        assert "owner=" not in by_task[unchanged]
        assert "via=" not in by_task[unchanged]
    assert "\u009b" not in text
    assert "\u202e" not in text
    assert "\u200b" not in text
    assert by_task["T-rtl-owner"].endswith(" release hub=- task=T-rtl-owner via=PROJ/bob-release")
    assert "owner=" not in by_task["T-rtl-owner"]
    assert by_task["T-via-only"].endswith(" release hub=- task=T-via-only via=PROJ/bob-release")
    assert "owner=" not in by_task["T-via-only"]
    assert by_task["T-valid"].endswith(
        " release hub=- task=T-valid owner=PROJ/carol via=PROJ/carol-release"
    )

    assert main(["incident", "timeline", str(path), "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    dumped = json.dumps(document)
    assert _SECRET not in dumped
    assert "\\u009b" not in dumped
    assert "\\u202e" not in dumped
    assert "\\u200b" not in dumped
    events_by_task = {row["task_id"]: row for row in document["events"]}
    for unchanged in (
        "T-claim",
        "T-owner-only",
        "T-non-string-via",
        "T-injected-via",
        "T-space-via",
        "T-c1-csi-via",
        "T-rtl-via",
        "T-zwsp-via",
    ):
        assert set(events_by_task[unchanged]) == {"seq", "iso_time", "kind", "hub", "task_id"}
    assert set(events_by_task["T-rtl-owner"]) == {
        "seq",
        "iso_time",
        "kind",
        "hub",
        "task_id",
        "via",
    }
    assert events_by_task["T-rtl-owner"]["via"] == "PROJ/bob-release"
    assert set(events_by_task["T-via-only"]) == {
        "seq",
        "iso_time",
        "kind",
        "hub",
        "task_id",
        "via",
    }
    assert events_by_task["T-via-only"]["via"] == "PROJ/bob-release"
    assert events_by_task["T-valid"]["owner"] == "PROJ/carol"
    assert events_by_task["T-valid"]["via"] == "PROJ/carol-release"

    rows_by_task = {row.task_id: row for row in build_incident_timeline(path).events}
    assert (rows_by_task["T-owner-only"].owner, rows_by_task["T-owner-only"].via) == ("", "")
    assert (rows_by_task["T-claim"].owner, rows_by_task["T-claim"].via) == ("", "")
    assert (rows_by_task["T-via-only"].owner, rows_by_task["T-via-only"].via) == (
        "",
        "PROJ/bob-release",
    )
    assert (rows_by_task["T-valid"].owner, rows_by_task["T-valid"].via) == (
        "PROJ/carol",
        "PROJ/carol-release",
    )


def test_sidecar_release_owner_and_via_survive_peer_journal_and_checkpoint(
    tmp_path: Path,
) -> None:
    """Real Core claim and sidecar release rows round-trip through PeerJournal and checkpoints."""
    db_path = tmp_path / "hub.db"
    store = EventStore(db_path)
    try:
        store.append(
            EventKind.CLAIM,
            {"task_id": "T-sidecar", "owner": "PROJ/alice", "status": "claimed"},
            ts=1_700_000_000.0,
        )
        record_release(store, "T-sidecar", owner="PROJ/alice", via="PROJ/alice-release")
        recorded = list(store.iter_events())
    finally:
        store.close()

    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-a", recorded)
    checkpoint = journal.create_checkpoint(clock=lambda: 1_700_000_010.0)
    assert isinstance(checkpoint, JournalCheckpoint)
    decoded = decode_checkpoint(checkpoint.to_bytes())
    assert decoded.observed_state["observed_claims"] == {}
    release_anchors = [row for row in decoded.anchors if row.kind == EventKind.RELEASE]
    assert len(release_anchors) == 1
    assert release_anchors[0].payload == {
        "task_id": "T-sidecar",
        "owner": "PROJ/alice",
        "via": "PROJ/alice-release",
    }


def test_an_interrupted_prune_is_reported_and_left_for_the_leased_recovery(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The timeline names an interrupted prune instead of repairing it while it reads."""
    root = tmp_path / "deploy"
    root.mkdir()
    path = tmp_path / "events.db"
    _store(path, [{"task_id": "pending", "hub": "hub-b", "deployment_root": str(root)}])
    state = tmp_path / "state"
    journal = PeerJournal(state, policy=JournalPolicy(segment_max_events=1))
    journal.append_events("hub-b", [event(1)])
    journal.append_events("hub-b", [event(2)])
    checkpoint = journal.create_checkpoint(clock=lambda: 2000.0)
    current = journal.segment_state("hub-b", recover=False)
    target, removed = current.manifest.prune_through(checkpoint.peers["hub-b"].sealed_chain_sha256)
    write_prune_plan(
        segment_dir(state),
        PrunePlan.create(
            peer_id="hub-b",
            source_manifest=manifest_path(state).read_bytes(),
            target_manifest=target.to_bytes(),
            filenames=tuple(record.filename for record in removed),
        ),
    )
    assert (
        main(["incident", "timeline", str(path), "--task", "pending", "--state-dir", str(state)])
        == 0
    )
    assert "an interrupted prune awaits recovery" in capsys.readouterr().out
    assert prune_plan_path(segment_dir(state)).is_file()
