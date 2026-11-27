# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — two synthetic journals, one read-only receipt
"""Join two fixture journals without treating the pair as a live host pair."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from synapse_channel.core.persistence import EventStore

from journal_test_support import event
from synapse_fleet.cli import main
from synapse_fleet.peer_journal import PeerJournal

_SECRET = "never-in-metadata"


def _record(root: Path, *, tail: int | None = 1, connected: bool = True) -> dict[str, object]:
    """Return one synthetic task record. A missing tail or flag stays absent."""
    body: dict[str, object] = {
        "task_id": "T",
        "hub": "hub-b",
        "deployment_root": str(root),
        "snapshot_epoch": 2,
        "fence_epoch": 2,
        "operation": "journal_verify",
        "budget_remaining": 3,
        "secret": _SECRET,
    }
    if tail is not None:
        body["cursor"] = tail
        body["tail"] = tail
    if connected:
        body["partitioned"] = False
        body["offline"] = False
    return body


def _store(path: Path, payload: dict[str, object]) -> bytes:
    """Append one real event and return the closed database bytes."""
    store = EventStore(path)
    try:
        store.append("claim", payload, ts=1_700_000_000.0)
    finally:
        store.close()
    return path.read_bytes()


def _ready(tmp_path: Path) -> Path:
    """Create the deployment root and the peer cursor the one-journal rule needs."""
    root = tmp_path / "deploy"
    root.mkdir()
    PeerJournal(tmp_path / "state").append_events("hub-b", [event(1)])
    return root


def _verdict(
    tmp_path: Path,
    left: dict[str, object],
    right: dict[str, object] | None,
    capsys: pytest.CaptureFixture[str],
) -> tuple[dict[str, object], bytes, bytes | None]:
    """Run the shipped command and return the JSON verdict plus both file images."""
    primary = tmp_path / "left.db"
    before = _store(primary, left)
    argv = [
        "incident",
        "timeline",
        str(primary),
        "--state-dir",
        str(tmp_path / "state"),
        "--json",
    ]
    second_before: bytes | None = None
    if right is not None:
        second = tmp_path / "right.db"
        second_before = _store(second, right)
        argv.extend(["--second-journal", str(second)])
    assert main(argv) == 0
    payload = json.loads(capsys.readouterr().out)
    assert _SECRET not in json.dumps(payload)
    assert primary.read_bytes() == before
    if right is not None:
        assert (tmp_path / "right.db").read_bytes() == second_before
    return payload["verdicts"][0], before, second_before


def test_matching_tails_keep_the_one_journal_verdict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The same connected tail leaves the existing safe verdict in place."""
    root = _ready(tmp_path)
    record = _record(root)
    joined, _before, _second = _verdict(tmp_path, record, record, capsys)
    assert joined["verdict"] == "SAFE_TO_RETRY"
    assert joined["evidence"] == (
        "recovery was not observed; authority may decide; cursor equals tail"
    )


def test_one_journal_without_the_flag_is_unchanged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Omitting the second journal keeps today's one-journal verdict."""
    root = _ready(tmp_path)
    alone, _before, second = _verdict(tmp_path, _record(root), None, capsys)
    assert second is None
    assert alone["verdict"] == "SAFE_TO_RETRY"


def test_a_missing_tail_is_not_a_joined_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A side that omits its tail cannot confirm the other journal."""
    root = _ready(tmp_path)
    verdict, _before, _second = _verdict(
        tmp_path,
        _record(root),
        _record(root, tail=None),
        capsys,
    )
    assert verdict["verdict"] == "UNKNOWN_INQUIRE"
    assert verdict["evidence"] == "the two journals do not show the same connected tail"


def test_a_missing_connected_flag_is_not_connected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A tail without partitioned and offline false is not a connected tail."""
    root = _ready(tmp_path)
    verdict, _before, _second = _verdict(
        tmp_path,
        _record(root),
        _record(root, connected=False),
        capsys,
    )
    assert verdict["verdict"] == "UNKNOWN_INQUIRE"
    assert verdict["evidence"] == "the two journals do not show the same connected tail"


def test_different_tails_are_not_the_same_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Two connected journals with different tails stay unknown."""
    root = _ready(tmp_path)
    verdict, _before, _second = _verdict(
        tmp_path,
        _record(root, tail=1),
        _record(root, tail=2),
        capsys,
    )
    assert verdict["verdict"] == "UNKNOWN_INQUIRE"


def test_unrelated_rows_do_not_replace_the_matching_tail(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Rows for another task, a non-text task, or a bad tail do not confirm a gap."""
    root = _ready(tmp_path)
    primary = tmp_path / "left.db"
    second = tmp_path / "right.db"
    before = _store(primary, _record(root))
    store = EventStore(second)
    try:
        store.append("claim", {"task_id": 4, "tail": 1}, ts=1_700_000_000.0)
        store.append(
            "claim",
            {"task_id": "OTHER", "tail": 9, "partitioned": False, "offline": False},
            ts=1_700_000_000.0,
        )
        store.append(
            "claim",
            {"task_id": "T", "tail": True, "partitioned": False, "offline": False},
            ts=1_700_000_000.0,
        )
        store.append("claim", _record(root), ts=1_700_000_001.0)
    finally:
        store.close()
    second_before = second.read_bytes()
    assert (
        main(
            [
                "incident",
                "timeline",
                str(primary),
                "--state-dir",
                str(tmp_path / "state"),
                "--second-journal",
                str(second),
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdicts"][0]["verdict"] == "SAFE_TO_RETRY"
    assert primary.read_bytes() == before
    assert second.read_bytes() == second_before


def test_the_same_file_symlink_and_hard_link_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The same path, a symlink, and a hard link are not a second journal."""
    root = _ready(tmp_path)
    primary = tmp_path / "left.db"
    before = _store(primary, _record(root))
    link = tmp_path / "link.db"
    hard = tmp_path / "hard.db"
    link.symlink_to(primary)
    hard.hardlink_to(primary)
    for second in (primary, link, hard):
        assert (
            main(
                [
                    "incident",
                    "timeline",
                    str(primary),
                    "--state-dir",
                    str(tmp_path / "state"),
                    "--second-journal",
                    str(second),
                    "--json",
                ]
            )
            == 2
        )
        captured = capsys.readouterr()
        assert "Incident timeline refused" in captured.err
        assert "SAFE_TO_RETRY" not in captured.out
        assert primary.read_bytes() == before


def test_a_byte_copy_is_a_different_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A copied database is not refused as the same file and can still agree."""
    root = _ready(tmp_path)
    record = _record(root)
    joined, _before, _second = _verdict(tmp_path, record, record, capsys)
    assert joined["verdict"] == "SAFE_TO_RETRY"


def test_a_missing_second_journal_refuses_without_writing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A named second journal that is not a file is refused and not created."""
    root = _ready(tmp_path)
    primary = tmp_path / "left.db"
    before = _store(primary, _record(root))
    missing = tmp_path / "absent.db"
    assert (
        main(
            [
                "incident",
                "timeline",
                str(primary),
                "--second-journal",
                str(missing),
                "--json",
            ]
        )
        == 2
    )
    assert "Incident timeline refused" in capsys.readouterr().err
    assert primary.read_bytes() == before
    assert not missing.exists()


def test_lifecycle_rows_without_tail_preserve_confirmed_connected_tail(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Subsequent Core lifecycle rows omitting tail do not wipe a confirmed tail."""
    root = _ready(tmp_path)
    primary = tmp_path / "left.db"
    second = tmp_path / "right.db"
    for path in (primary, second):
        store = EventStore(path)
        try:
            store.append("claim", _record(root, tail=1, connected=True), ts=1_700_000_000.0)
            store.append(
                "task_update",
                {"task_id": "T", "status": "working", "owner": "agent-a"},
                ts=1_700_000_001.0,
            )
            store.append(
                "release",
                {"task_id": "T", "owner": "agent-a"},
                ts=1_700_000_002.0,
            )
        finally:
            store.close()
    before_primary = primary.read_bytes()
    before_second = second.read_bytes()
    assert (
        main(
            [
                "incident",
                "timeline",
                str(primary),
                "--state-dir",
                str(tmp_path / "state"),
                "--second-journal",
                str(second),
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdicts"][0]["verdict"] == "SAFE_TO_RETRY"
    assert primary.read_bytes() == before_primary
    assert second.read_bytes() == before_second


@pytest.mark.parametrize(
    "later_payload",
    [
        {"task_id": "T", "tail": None, "partitioned": False, "offline": False},
        {"task_id": "T", "tail": -1, "partitioned": False, "offline": False},
        {"task_id": "T", "tail": True, "partitioned": False, "offline": False},
        {"task_id": "T", "partitioned": True},
        {"task_id": "T", "offline": True},
        {"task_id": "T", "partitioned": False},
    ],
)
def test_later_malformed_tail_or_disconnect_still_fails_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    later_payload: dict[str, object],
) -> None:
    """An explicit bad tail or later partition/offline signal still forces UNKNOWN_INQUIRE."""
    root = _ready(tmp_path)
    primary = tmp_path / "left.db"
    second = tmp_path / "right.db"
    _store(primary, _record(root, tail=1, connected=True))
    store = EventStore(second)
    try:
        store.append("claim", _record(root, tail=1, connected=True), ts=1_700_000_000.0)
        store.append("task_update", later_payload, ts=1_700_000_001.0)
    finally:
        store.close()
    assert (
        main(
            [
                "incident",
                "timeline",
                str(primary),
                "--state-dir",
                str(tmp_path / "state"),
                "--second-journal",
                str(second),
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdicts"][0]["verdict"] == "UNKNOWN_INQUIRE"
    assert (
        payload["verdicts"][0]["evidence"] == "the two journals do not show the same connected tail"
    )
