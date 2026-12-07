# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — PeerJournal split characterisation tests
"""Characterisation tests pinning PeerJournal status, inventory, peer-id, and lease rules."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from synapse_channel.federation_api.models import (
    StoredEvent,
)

from synapse_fleet import journal_inspection, journal_inventory
from synapse_fleet.fleet_config import (
    FLEET_CONFIG_VERSION,
    FleetConfigError,
    parse_fleet_config,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_lock import JournalLockError, StateDirectoryLock
from synapse_fleet.journal_retention_plan import PrunePlan
from synapse_fleet.journal_storage import replace_cursor
from synapse_fleet.peer_journal import PeerJournal


def _event(seq: int) -> StoredEvent:
    return StoredEvent(seq=seq, ts=1000.0 + seq, kind="chat", payload={"i": seq})


PINNED_HEALTHY: dict[str, object] = {
    "base_last_seq": 0,
    "checkpoint_cursor": None,
    "cursor": 2,
    "detail": "cursor equals the strictly decoded journal tail",
    "event_count": 2,
    "healthy": True,
    "oldest_segment_at": None,
    "peer_id": "hub-a",
    "prunable_segments": 0,
    "repairable": False,
    "replay_suffix_events": 2,
    "retained_bytes": 108,
    "sealed_segment_count": 0,
    "status": "healthy",
    "tail": 2,
}

PINNED_CURSOR_AHEAD: dict[str, object] = {
    "base_last_seq": 0,
    "checkpoint_cursor": None,
    "cursor": 5,
    "detail": (
        "cursor 5 is ahead of verified journal tail 2; "
        "stop the daemon and run journal repair-cursor"
    ),
    "event_count": 2,
    "healthy": False,
    "oldest_segment_at": None,
    "peer_id": "hub-a",
    "prunable_segments": 0,
    "repairable": True,
    "replay_suffix_events": 2,
    "retained_bytes": 108,
    "sealed_segment_count": 0,
    "status": "cursor_ahead",
    "tail": 2,
}

PINNED_CURSOR_BEHIND: dict[str, object] = {
    "base_last_seq": 0,
    "checkpoint_cursor": None,
    "cursor": 1,
    "detail": ("cursor 1 is behind verified journal tail 2; automatic forward repair is forbidden"),
    "event_count": 2,
    "healthy": False,
    "oldest_segment_at": None,
    "peer_id": "hub-a",
    "prunable_segments": 0,
    "repairable": False,
    "replay_suffix_events": 2,
    "retained_bytes": 108,
    "sealed_segment_count": 0,
    "status": "cursor_behind",
    "tail": 2,
}

PINNED_CORRUPT_SEGMENT: dict[str, object] = {
    "base_last_seq": None,
    "checkpoint_cursor": None,
    "cursor": 2,
    "detail": "journal for 'hub-a' corrupt at line 1",
    "event_count": None,
    "healthy": False,
    "oldest_segment_at": None,
    "peer_id": "hub-a",
    "prunable_segments": None,
    "repairable": False,
    "replay_suffix_events": None,
    "retained_bytes": None,
    "sealed_segment_count": None,
    "status": "corrupt",
    "tail": None,
}

PINNED_CORRUPT_CURSOR: dict[str, object] = {
    "base_last_seq": 0,
    "checkpoint_cursor": None,
    "cursor": None,
    "detail": "cursor file for 'hub-a' is corrupt: 'not-int\\n'",
    "event_count": 2,
    "healthy": False,
    "oldest_segment_at": None,
    "peer_id": "hub-a",
    "prunable_segments": 0,
    "repairable": False,
    "replay_suffix_events": 2,
    "retained_bytes": 108,
    "sealed_segment_count": 0,
    "status": "corrupt",
    "tail": 2,
}

PINNED_EMPTY_MIRROR: dict[str, object] = {
    "base_last_seq": None,
    "checkpoint_cursor": None,
    "cursor": 0,
    "detail": "local mirror not initialised",
    "event_count": 0,
    "healthy": True,
    "oldest_segment_at": None,
    "peer_id": "hub-a",
    "prunable_segments": None,
    "repairable": False,
    "replay_suffix_events": None,
    "retained_bytes": None,
    "sealed_segment_count": None,
    "status": "healthy",
    "tail": 0,
}


def test_status_matrix_and_detail_truncation_pinned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    healthy_j = PeerJournal(tmp_path / "healthy")
    healthy_j.append_events("hub-a", [_event(1), _event(2)])
    assert healthy_j.inspect("hub-a").to_dict() == PINNED_HEALTHY

    ahead_j = PeerJournal(tmp_path / "ahead")
    ahead_j.append_events("hub-a", [_event(1), _event(2)])
    replace_cursor(tmp_path / "ahead" / "cursor" / "hub-a.cursor", "hub-a", 5)
    ahead_report = ahead_j.inspect("hub-a")
    assert ahead_report.to_dict() == PINNED_CURSOR_AHEAD
    with pytest.raises(
        JournalIntegrityError, match=r"^cursor 5 is ahead of verified journal tail 2"
    ):
        ahead_j.append_events("hub-a", [_event(3)])

    behind_j = PeerJournal(tmp_path / "behind")
    behind_j.append_events("hub-a", [_event(1), _event(2)])
    replace_cursor(tmp_path / "behind" / "cursor" / "hub-a.cursor", "hub-a", 1)
    behind_report = behind_j.inspect("hub-a")
    assert behind_report.to_dict() == PINNED_CURSOR_BEHIND
    with pytest.raises(JournalIntegrityError) as exc_info:
        behind_j.append_events("hub-a", [_event(3)])
    assert str(exc_info.value) == behind_report.detail

    corrupt_seg_j = PeerJournal(tmp_path / "corrupt_seg")
    corrupt_seg_j.append_events("hub-a", [_event(1), _event(2)])
    (tmp_path / "corrupt_seg" / "journal" / "hub-a.jsonl").write_text(
        "not-json\n", encoding="utf-8"
    )
    assert corrupt_seg_j.inspect("hub-a").to_dict() == PINNED_CORRUPT_SEGMENT

    corrupt_cur_j = PeerJournal(tmp_path / "corrupt_cur")
    corrupt_cur_j.append_events("hub-a", [_event(1), _event(2)])
    (tmp_path / "corrupt_cur" / "cursor" / "hub-a.cursor").write_text("not-int\n", encoding="utf-8")
    assert corrupt_cur_j.inspect("hub-a").to_dict() == PINNED_CORRUPT_CURSOR

    long_corrupt_j = PeerJournal(tmp_path / "long_corrupt")
    long_corrupt_j.append_events("hub-a", [_event(1)])

    def _long_error(_fd: int, _peer: str) -> object:
        raise JournalIntegrityError("E" * 400)

    monkeypatch.setattr(journal_inspection, "read_segment_state_at", _long_error)
    long_report = long_corrupt_j.inspect("hub-a")
    assert long_report.status == "corrupt"
    assert long_report.detail == "E" * 300


def test_empty_mirror_and_inspect_readonly_many_rules(tmp_path: Path) -> None:
    missing = PeerJournal(tmp_path / "missing", create=False)
    assert missing.inspect_readonly_many(()) == {}
    assert (
        missing.inspect_readonly_many(["hub-a", "hub-a"])["hub-a"].to_dict() == PINNED_EMPTY_MIRROR
    )
    with pytest.raises(ValueError, match="not one string"):
        missing.inspect_readonly_many("hub-a")

    empty_layout = PeerJournal(tmp_path / "empty_layout")
    assert empty_layout.inspect_readonly("hub-a").to_dict() == PINNED_EMPTY_MIRROR

    invalid_retained = PeerJournal(tmp_path / "invalid_retained")
    (invalid_retained.state_dir / "journal" / ".hidden.jsonl").write_text("", encoding="utf-8")
    with pytest.raises(
        JournalIntegrityError, match="^retained peer inventory has an invalid identifier$"
    ):
        invalid_retained.inspect_readonly_many(["hub-a"])


def test_inventory_union_and_refusals(tmp_path: Path) -> None:
    root = tmp_path / "union"
    journal = PeerJournal(root)
    (root / "journal" / "p-journal.jsonl").write_text("", encoding="utf-8")
    (root / "cursor" / "p-cursor.cursor").write_text("0", encoding="utf-8")
    seg_dir = root / "journal" / "segments" / "p-segment"
    seg_dir.mkdir(mode=0o700)
    assert journal.peers() == ["p-cursor", "p-journal", "p-segment"]

    # Invalid peer name
    bad_name_root = tmp_path / "bad_name"
    bad_name_j = PeerJournal(bad_name_root)
    (bad_name_root / "journal" / ".hidden.jsonl").write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="peer_id must match"):
        bad_name_j.peers()

    # Non-regular leaf
    non_reg_root = tmp_path / "non_reg"
    non_reg_j = PeerJournal(non_reg_root)
    (non_reg_root / "journal" / "hub-a.jsonl").mkdir(mode=0o700)
    with pytest.raises(JournalIntegrityError, match="contains unexpected entry"):
        non_reg_j.peers()

    # Segment entry not a directory
    seg_file_root = tmp_path / "seg_file"
    seg_file_j = PeerJournal(seg_file_root)
    (seg_file_root / "journal" / "segments" / "hub-a").write_text("file", encoding="utf-8")
    with pytest.raises(
        JournalIntegrityError, match="journal segment root contains unexpected entry"
    ):
        seg_file_j.peers()


def test_inventory_exact_safety_bound_4097(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert journal_inventory.MAX_JOURNAL_DIRECTORY_ENTRIES == 4_097
    journal = PeerJournal(tmp_path / "bound")
    fd = os.open(journal.state_dir / "journal", os.O_RDONLY)
    try:
        monkeypatch.setattr(
            journal_inventory,
            "names_at",
            lambda _fd: [f"entry-{i}" for i in range(4_097)],
        )
        assert len(journal_inventory.bounded_directory_names(fd, label="dir")) == 4_097

        monkeypatch.setattr(
            journal_inventory,
            "names_at",
            lambda _fd: [f"entry-{i}" for i in range(4_098)],
        )
        with pytest.raises(JournalIntegrityError, match="exceeds the 4097-entry safety bound"):
            journal_inventory.bounded_directory_names(fd, label="dir")
    finally:
        os.close(fd)


def test_writer_lease_refuses_second_before_acquisition_and_clears_on_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    journal = PeerJournal(tmp_path / "lease")
    entered_super: list[str] = []
    real_enter = StateDirectoryLock.__enter__

    def _spy_enter(self: StateDirectoryLock) -> StateDirectoryLock:
        entered_super.append("enter")
        return real_enter(self)

    monkeypatch.setattr(StateDirectoryLock, "__enter__", _spy_enter)
    with journal.writer_lock("owner-1"):
        assert journal.has_writer_lease is True
        generation_before = journal.writer_generation
        assert generation_before is not None
        assert len(entered_super) == 1

        second = journal.writer_lock("owner-2")
        with pytest.raises(JournalLockError, match="^journal already has an active writer lease$"):
            second.__enter__()
        assert len(entered_super) == 1
        assert journal.has_writer_lease is True
        assert journal.writer_generation == generation_before

        # Exiting a different (unbound) lock instance must not unbind the active lease.
        second.__exit__(None, None, None)
        assert journal.has_writer_lease is True
        assert journal.writer_generation == generation_before

    assert journal.has_writer_lease is False
    assert journal.writer_generation is None


@pytest.mark.parametrize(
    ("peer_id", "valid", "config_strips_to"),
    [
        ("a", True, None),
        ("A.b-c_d", True, None),
        ("a" * 128, True, None),
        ("a" * 129, False, None),
        (".a", False, None),
        ("", False, None),
        ("a/b", False, None),
        ("a\n", False, "a"),
        ("a\nb", False, None),
    ],
)
def test_peer_id_table_matches_across_all_three_users(
    tmp_path: Path, peer_id: str, valid: bool, config_strips_to: str | None
) -> None:
    journal = PeerJournal(tmp_path / "ids")
    cfg_path = tmp_path / "fleet.json"
    cfg_raw = json.dumps(
        {
            "version": FLEET_CONFIG_VERSION,
            "local_id": "fleet-local",
            "state_dir": str(tmp_path / "state"),
            "licence_file": str(tmp_path / "licence.json"),
            "licence_trust_store": str(tmp_path / "trust.json"),
            "scheduler": {
                "max_concurrency": 2,
                "max_pages": 4,
                "max_events": 100,
                "max_peer_seconds": 1.0,
            },
            "peers": [
                {
                    "id": peer_id,
                    "uri": "ws://127.0.0.1:8876",
                    "interval": 5.0,
                    "limit": 100,
                }
            ],
        }
    ).encode("utf-8")
    digest_a = "a" * 64
    digest_b = "b" * 64
    seg_name = f"{'0' * 20}-{'0' * 20}-{'0' * 20}-{'a' * 16}.jsonl"

    if valid:
        assert journal.inspect(peer_id).peer_id == peer_id
        parsed = parse_fleet_config(cfg_raw, path=cfg_path)
        assert parsed.peers[0].peer_id == peer_id
        plan = PrunePlan(
            peer_id=peer_id,
            source_manifest_sha256=digest_a,
            target_manifest_sha256=digest_b,
            filenames=(seg_name,),
        )
        assert plan.peer_id == peer_id
    else:
        with pytest.raises(ValueError, match="peer_id must match"):
            journal.inspect(peer_id)
        if config_strips_to is not None:
            # fleet_config._nonempty_string strips leading/trailing whitespace before pattern check.
            parsed = parse_fleet_config(cfg_raw, path=cfg_path)
            assert parsed.peers[0].peer_id == config_strips_to
        else:
            with pytest.raises(FleetConfigError, match="peer entry 0 id"):
                parse_fleet_config(cfg_raw, path=cfg_path)
        with pytest.raises(JournalIntegrityError, match="^journal prune plan peer_id is invalid$"):
            PrunePlan(
                peer_id=peer_id,
                source_manifest_sha256=digest_a,
                target_manifest_sha256=digest_b,
                filenames=(seg_name,),
            )
