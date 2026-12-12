# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator rebind of one replaced peer journal
"""Archive, checkpoint cases A to C, the confirmation rules, safe targets and crash reruns."""

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import NoReturn

import pytest
from synapse_channel.core.persistence import StoredEvent
from synapse_channel.federation_api.models import (
    JournalInstance,
)

from journal_test_support import cursor_path, journal_path, manifest_path, segment_dir
from synapse_fleet import cli, journal_rebind
from synapse_fleet.journal_atomic import atomic_replace_bytes, durable_unlink_at
from synapse_fleet.journal_checkpoint import load_checkpoint
from synapse_fleet.journal_checkpoint_ops import checkpoint_without_peer, verify_checkpoint
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_rebind import (
    REBIND_RECORD_NAME,
    RebindReport,
    archive_target,
    rebind_peer,
)
from synapse_fleet.journal_retention import prune_before_checkpoint
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.safe_input_files import UnsafeInputFileError

OLD_B = JournalInstance(instance="b" * 32, floor=0)
NEW_B = JournalInstance(instance="d" * 32, floor=0)
HUB_C = JournalInstance(instance="c" * 32, floor=0)


def _event(seq: int, kind: str = "task_update", **payload: object) -> StoredEvent:
    return StoredEvent(seq=seq, ts=1000.0 + seq, kind=kind, payload=payload or {"n": seq})


def _journal(state: Path) -> PeerJournal:
    return PeerJournal(state, policy=JournalPolicy(segment_max_bytes=1, segment_max_events=1))


def _mirror(
    state: Path,
    *,
    peers: tuple[tuple[str, JournalInstance | None], ...] = (("hub-b", OLD_B), ("hub-c", HUB_C)),
    events: int = 3,
) -> PeerJournal:
    journal = _journal(state)
    for peer_id, instance in peers:
        journal.append_events(
            peer_id,
            [_event(seq) for seq in range(1, events + 1)],
            journal_instance=instance,
            verify_journal_instance=True,
        )
    return journal


def _rebind(
    journal: PeerJournal,
    archive: Path,
    peer: str = "hub-b",
    expected: str | None = OLD_B.instance,
    reason: str = "restored",
) -> RebindReport:
    with journal.writer_lock("journal-rebind-peer"):
        return rebind_peer(
            journal,
            peer,
            archive_dir=archive,
            expected_instance=expected,
            reason=reason,
            clock=lambda: 5000.0,
        )


def _tree(path: Path) -> dict[str, bytes]:
    return {
        str(item.relative_to(path)): item.read_bytes()
        for item in sorted(path.rglob("*"))
        if item.is_file()
    }


def test_case_a_archives_every_file_and_clears_only_that_peer(tmp_path: Path) -> None:
    """Without a checkpoint the peer is archived and removed; its sibling is untouched."""
    state = tmp_path / "state"
    journal = _mirror(state)
    before_b = journal.read_events("hub-b")
    sibling = _tree(segment_dir(state, "hub-c"))
    archive = tmp_path / "archive"

    report = _rebind(journal, archive)

    assert report.to_dict() == {
        "peer_id": "hub-b",
        "archive_dir": str(archive),
        "previous_journal_instance": {"instance": OLD_B.instance, "floor": 0},
        "previous_cursor": 3,
        "previous_segment_count": 1,
        "checkpoint_action": "none",
    }
    assert "rebound; previous instance " + OLD_B.instance in report.render()
    assert journal.peers() == ["hub-c"]
    assert _tree(segment_dir(state, "hub-c")) == sibling
    assert not cursor_path(state, "hub-b").exists()
    assert not segment_dir(state, "hub-b").exists()
    assert verify_checkpoint(journal) is None

    assert stat.S_IMODE(archive.stat().st_mode) == 0o700
    record = json.loads((archive / REBIND_RECORD_NAME).read_text())
    assert stat.S_IMODE((archive / REBIND_RECORD_NAME).stat().st_mode) == 0o600
    assert record["schema_version"] == 1
    assert record["peer_id"] == "hub-b"
    assert record["reason"] == "restored"
    assert record["rebind_at"] == 5000.0
    archived = {entry["path"]: entry for entry in record["archived_files"]}
    assert "cursor/hub-b.cursor" in archived
    assert "journal/segments/hub-b/manifest.json" in archived
    for path, entry in archived.items():
        data = (archive / path).read_bytes()
        assert entry == {
            "path": path,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
    assert len(before_b) == 3


def test_a_rebound_peer_binds_its_new_journal_from_the_first_event(tmp_path: Path) -> None:
    """After the rebind the replaced peer is read from sequence one and bound afresh."""
    state = tmp_path / "state"
    journal = _mirror(state)
    _rebind(journal, tmp_path / "archive")

    journal.append_events(
        "hub-b", [_event(1), _event(2)], journal_instance=NEW_B, verify_journal_instance=True
    )

    assert journal.segment_state("hub-b").manifest.journal_instance == NEW_B
    assert [event.seq for event in journal.read_events("hub-b")] == [1, 2]


def test_case_b_removes_a_checkpoint_the_peer_alone_covered(tmp_path: Path) -> None:
    """The only checkpointed peer takes the checkpoint with it."""
    state = tmp_path / "state"
    journal = _mirror(state, peers=(("hub-b", OLD_B),))
    with journal.writer_lock("checkpoint"):
        journal.create_checkpoint()

    report = _rebind(journal, tmp_path / "archive")

    assert report.checkpoint_action == "removed"
    assert load_checkpoint(state) is None
    assert (tmp_path / "archive" / "checkpoint" / "observed.json").is_file()
    assert journal.peers() == []


def test_case_b_rebuilds_the_checkpoint_over_unpruned_siblings(tmp_path: Path) -> None:
    """Remaining peers keep a fresh checkpoint with their bindings and full history."""
    state = tmp_path / "state"
    journal = _mirror(state)
    with journal.writer_lock("checkpoint"):
        journal.create_checkpoint()

    report = _rebind(journal, tmp_path / "archive")

    assert report.checkpoint_action == "rebuilt"
    rebuilt = verify_checkpoint(journal)
    assert rebuilt is not None
    assert set(rebuilt.peers) == {"hub-c"}
    assert rebuilt.peers["hub-c"].journal_instance == HUB_C
    assert rebuilt.peers["hub-c"].cursor == 3
    assert rebuilt.peers["hub-c"].event_count == 3
    assert rebuilt.created_at == 5000.0
    assert all(anchor.hub_id == "hub-c" for anchor in rebuilt.anchors)


def test_a_pruned_target_with_unpruned_siblings_is_rebuilt(tmp_path: Path) -> None:
    """Pruning the replaced peer itself does not block its rebind."""
    state = tmp_path / "state"
    journal = _mirror(state)
    with journal.writer_lock("checkpoint"):
        journal.create_checkpoint()
        prune_before_checkpoint(journal, ["hub-b"])

    report = _rebind(journal, tmp_path / "archive")

    assert report.checkpoint_action == "rebuilt"
    checkpoint = verify_checkpoint(journal)
    assert checkpoint is not None and set(checkpoint.peers) == {"hub-c"}


def test_case_c_a_pruned_sibling_refuses_before_any_change(tmp_path: Path) -> None:
    """A sibling pruned against the combined checkpoint stops the rebind with the remedy."""
    state = tmp_path / "state"
    journal = _mirror(state)
    with journal.writer_lock("checkpoint"):
        journal.create_checkpoint()
        prune_before_checkpoint(journal, ["hub-c"])
    before = _tree(state)
    archive = tmp_path / "archive"

    with pytest.raises(JournalIntegrityError, match="also covers 'hub-c', pruned against it"):
        _rebind(journal, archive)

    assert not archive.exists()
    assert {name: data for name, data in _tree(state).items() if "lock" not in name} == {
        name: data for name, data in before.items() if "lock" not in name
    }


@pytest.mark.parametrize(
    ("expected", "match"),
    [
        (None, "confirm it with --expected-instance"),
        ("e" * 32, f"bound to journal instance {OLD_B.instance}, not {'e' * 32}"),
    ],
)
def test_a_bound_peer_needs_its_exact_instance_confirmed(
    tmp_path: Path, expected: str | None, match: str
) -> None:
    """The operator must name the instance the refusal named; nothing changes otherwise."""
    state = tmp_path / "state"
    journal = _mirror(state)
    archive = tmp_path / "archive"
    with pytest.raises(ValueError, match=match):
        _rebind(journal, archive, expected=expected)
    assert not archive.exists()
    assert "hub-b" in journal.peers()


def test_an_unbound_peer_refuses_a_confirmation(tmp_path: Path) -> None:
    """Naming an instance for an unbound peer is refused, and an unconfirmed rebind works."""
    state = tmp_path / "state"
    journal = _mirror(state, peers=(("hub-b", None),))
    with pytest.raises(ValueError, match="not bound to a journal instance; rerun without"):
        _rebind(journal, tmp_path / "first", expected="b" * 32)
    report = _rebind(journal, tmp_path / "second", expected=None)
    assert report.previous_journal_instance is None
    assert journal.peers() == []


def test_an_unknown_peer_is_refused(tmp_path: Path) -> None:
    """Only a retained peer can be rebound."""
    journal = _mirror(tmp_path / "state")
    with pytest.raises(ValueError, match="no retained peer: 'hub-z'"):
        _rebind(journal, tmp_path / "archive", peer="hub-z")


def test_a_pending_prune_or_seal_is_recovered_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An interrupted prune or seal is refused with the recovery command named."""
    journal = _mirror(tmp_path / "state")
    for name in ("prune_pending_at", "seal_pending_at"):
        with monkeypatch.context() as patch:
            patch.setattr(journal_rebind, name, lambda _root, peer: peer == "hub-b")
            with pytest.raises(JournalIntegrityError, match="run 'synapse-fleet journal verify'"):
                _rebind(journal, tmp_path / f"archive-{name}")
    assert "hub-b" in journal.peers()


def test_a_pending_sibling_blocks_a_checkpoint_rebuild(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When the checkpoint must be rebuilt, every sibling it covers must be settled."""
    journal = _mirror(tmp_path / "state")
    with journal.writer_lock("checkpoint"):
        journal.create_checkpoint()
    monkeypatch.setattr(journal_rebind, "prune_pending_at", lambda _root, peer: peer == "hub-c")
    with pytest.raises(JournalIntegrityError, match="peer 'hub-c' has an interrupted prune"):
        _rebind(journal, tmp_path / "archive")


def test_archive_target_refuses_existing_inner_and_linked_paths(tmp_path: Path) -> None:
    """The archive is new, outside the state directory, and never reached through a link."""
    state = tmp_path / "state"
    state.mkdir()
    existing = tmp_path / "existing"
    existing.mkdir()
    with pytest.raises(ValueError, match="already exists"):
        archive_target(existing, state)
    with pytest.raises(ValueError, match="outside the Fleet state directory"):
        archive_target(state / "inside", state)
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "real", target_is_directory=True)
    (tmp_path / "real").mkdir()
    with pytest.raises(ValueError, match="symbolic link"):
        archive_target(link / "archive", state)
    with pytest.raises(ValueError, match="existing directory"):
        archive_target(tmp_path / "missing" / "archive", state)
    assert archive_target(tmp_path / "fresh", state) == tmp_path / "fresh"


def test_a_crash_after_the_checkpoint_step_completes_on_rerun(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Checkpoint already rebuilt, files still present: the rerun finishes the rebind."""
    state = tmp_path / "state"
    journal = _mirror(state)
    with journal.writer_lock("checkpoint"):
        journal.create_checkpoint()

    def crash(*_args: object, **_kwargs: object) -> NoReturn:
        raise JournalIntegrityError("injected crash before the files are removed")

    with monkeypatch.context() as patch:
        patch.setattr(journal_rebind, "_remove_peer_files", crash)
        with pytest.raises(JournalIntegrityError, match="injected crash"):
            _rebind(journal, tmp_path / "first")
    assert "hub-b" in journal.peers()
    checkpoint = load_checkpoint(state)
    assert checkpoint is not None and set(checkpoint.peers) == {"hub-c"}

    report = _rebind(journal, tmp_path / "second")

    assert report.checkpoint_action == "none"
    assert journal.peers() == ["hub-c"]
    checkpoint = verify_checkpoint(journal)
    assert checkpoint is not None and set(checkpoint.peers) == {"hub-c"}


def test_a_crash_while_removing_files_completes_on_rerun(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cursor and journal gone, segments partly removed: the rerun finishes the rebind."""
    state = tmp_path / "state"
    journal = _mirror(state)
    calls: list[str] = []

    def unlink_then_crash(
        directory_descriptor: int, filename: str, *, label: str, missing_ok: bool = False
    ) -> None:
        calls.append(filename)
        if len(calls) == 4:
            raise JournalIntegrityError("injected crash inside the segment directory")
        durable_unlink_at(directory_descriptor, filename, label=label, missing_ok=missing_ok)

    with monkeypatch.context() as patch:
        patch.setattr(journal_rebind, "durable_unlink_at", unlink_then_crash)
        with pytest.raises(JournalIntegrityError, match="injected crash"):
            _rebind(journal, tmp_path / "first")
    assert not cursor_path(state, "hub-b").exists()
    assert not journal_path(state, "hub-b").exists()
    assert manifest_path(state, "hub-b").exists()

    report = _rebind(journal, tmp_path / "second")

    assert report.previous_journal_instance == OLD_B
    assert journal.peers() == ["hub-c"]
    assert not segment_dir(state, "hub-b").exists()


def test_a_crash_after_the_manifest_went_needs_no_confirmation_on_rerun(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the binding already removed, the rerun names why a confirmation is refused."""
    state = tmp_path / "state"
    journal = _mirror(state)

    def crash(*_args: object, **_kwargs: object) -> NoReturn:
        raise JournalIntegrityError("injected crash before the segment directory is removed")

    with monkeypatch.context() as patch:
        patch.setattr(journal_rebind, "durable_rmdir_at", crash)
        with pytest.raises(JournalIntegrityError, match="injected crash"):
            _rebind(journal, tmp_path / "first")
    assert segment_dir(state, "hub-b").is_dir()
    assert not manifest_path(state, "hub-b").exists()

    with pytest.raises(ValueError, match="rerun without --expected-instance"):
        _rebind(journal, tmp_path / "second")
    report = _rebind(journal, tmp_path / "third", expected=None)
    assert report.previous_segment_count == 0
    assert journal.peers() == ["hub-c"]


def test_cli_rebind_renders_json_and_refuses_with_exit_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The journal command group exposes the rebind with a JSON summary and exit codes."""
    state = tmp_path / "state"
    _mirror(state)
    refused = cli.main(
        [
            "journal",
            "rebind-peer",
            "--state-dir",
            str(state),
            "--peer",
            "hub-b",
            "--archive-dir",
            str(tmp_path / "refused"),
        ]
    )
    assert refused == 1
    assert "confirm it with --expected-instance" in capsys.readouterr().err

    accepted = cli.main(
        [
            "journal",
            "rebind-peer",
            "--state-dir",
            str(state),
            "--peer",
            "hub-b",
            "--archive-dir",
            str(tmp_path / "archive"),
            "--expected-instance",
            OLD_B.instance,
            "--reason",
            "hub restored from backup",
            "--json",
        ]
    )
    assert accepted == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["peer_id"] == "hub-b"
    assert summary["checkpoint_action"] == "none"
    assert json.loads((tmp_path / "archive" / REBIND_RECORD_NAME).read_text())["reason"] == (
        "hub restored from backup"
    )

    text = cli.main(
        [
            "journal",
            "rebind-peer",
            "--state-dir",
            str(state),
            "--peer",
            "hub-c",
            "--archive-dir",
            str(tmp_path / "archive-c"),
            "--expected-instance",
            HUB_C.instance,
        ]
    )
    assert text == 0
    assert "hub-c: rebound; previous instance" in capsys.readouterr().out
    assert os.listdir(state / "cursor") == []


def test_an_unsealed_unbound_peer_archives_its_active_journal(tmp_path: Path) -> None:
    """A peer with only an active journal and a cursor has no segment directory to remove."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [_event(1), _event(2)])
    assert not segment_dir(state, "hub-b").exists()
    archive = tmp_path / "archive"

    report = _rebind(journal, archive, expected=None)

    assert report.previous_segment_count == 0
    assert report.previous_cursor == 2
    assert (archive / "journal" / "hub-b.jsonl").read_bytes().count(b"\n") == 2
    assert not journal_path(state, "hub-b").exists()
    assert journal.peers() == []


@pytest.mark.parametrize(
    ("error", "match"),
    [
        (FileNotFoundError(), "vanished during the rebind"),
        (UnsafeInputFileError("mode 0644"), "is unreadable: mode 0644"),
        (PermissionError(), "peer cursor is unreadable$"),
    ],
)
def test_an_unreadable_file_stops_the_rebind_before_any_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception, match: str
) -> None:
    """Every read failure is a named refusal; the state is untouched and no record is written."""
    state = tmp_path / "state"
    journal = _mirror(state)
    before = _tree(state)

    def refuse(*_args: object, **_kwargs: object) -> NoReturn:
        raise error

    monkeypatch.setattr(journal_rebind, "read_owner_only_file_at", refuse)
    archive = tmp_path / "archive"
    with pytest.raises(JournalIntegrityError, match=match):
        _rebind(journal, archive)
    assert not (archive / REBIND_RECORD_NAME).exists()
    assert {name: data for name, data in _tree(state).items() if "lock" not in name} == {
        name: data for name, data in before.items() if "lock" not in name
    }


def test_a_peer_left_behind_fails_the_postcondition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rebind proves the peer is gone; a removal that left it fails loudly."""
    journal = _mirror(tmp_path / "state")
    monkeypatch.setattr(journal_rebind, "_remove_peer_files", lambda *_args: None)
    with pytest.raises(JournalIntegrityError, match="still has mirror state after the rebind"):
        _rebind(journal, tmp_path / "archive")


def test_checkpoint_rebuild_refuses_a_pruned_or_drifted_sibling(tmp_path: Path) -> None:
    """The rebuild itself refuses what it cannot rebuild from sequence one."""
    state = tmp_path / "state"
    journal = _mirror(state)
    with journal.writer_lock("checkpoint"):
        checkpoint = journal.create_checkpoint()
        sibling_cursor = cursor_path(state, "hub-c")
        original = sibling_cursor.read_bytes()
        sibling_cursor.write_text("4")
        with journal.writer_root() as root:
            with pytest.raises(JournalIntegrityError, match="cursor 4 differs from tail 3"):
                checkpoint_without_peer(journal, root, checkpoint, "hub-b")
        sibling_cursor.write_bytes(original)
        prune_before_checkpoint(journal, ["hub-c"])
        with journal.writer_root() as root:
            with pytest.raises(JournalIntegrityError, match="'hub-c' was pruned against"):
                checkpoint_without_peer(journal, root, checkpoint, "hub-b")


def test_a_failed_archive_write_changes_no_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The archive is complete and durable before the checkpoint or any peer file changes."""
    state = tmp_path / "state"
    journal = _mirror(state)
    with journal.writer_lock("checkpoint"):
        journal.create_checkpoint()
    before = load_checkpoint(state)

    def refuse(*_args: object, **_kwargs: object) -> NoReturn:
        raise JournalIntegrityError("cannot persist rebind archive file")

    monkeypatch.setattr(journal_rebind, "atomic_replace_bytes", refuse)
    with pytest.raises(JournalIntegrityError, match="cannot persist rebind archive file"):
        _rebind(journal, tmp_path / "archive")
    assert load_checkpoint(state) == before
    assert "hub-b" in journal.peers()
    assert cursor_path(state, "hub-b").exists()


def test_a_checkpoint_that_still_names_the_peer_fails_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The final verification catches a rebuilt checkpoint that kept the removed peer."""
    journal = _mirror(tmp_path / "state")
    with journal.writer_lock("checkpoint"):
        journal.create_checkpoint()
    monkeypatch.setattr(
        journal_rebind,
        "checkpoint_without_peer",
        lambda _j, _root, checkpoint, *_a, **_k: checkpoint,
    )
    with pytest.raises(JournalIntegrityError, match="checkpoint peers are missing durable state"):
        _rebind(journal, tmp_path / "archive")


def test_the_archive_holds_one_file_in_memory_at_a_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each leaf is written before the next is read, and the record comes last."""
    journal = _mirror(tmp_path / "state")
    with journal.writer_lock("checkpoint"):
        journal.create_checkpoint()
    events: list[tuple[str, str]] = []
    real_read = journal_rebind._read

    def read(directory: int, name: str, *, label: str, max_bytes: int, sealed: bool) -> bytes:
        events.append(("read", name))
        return real_read(directory, name, label=label, max_bytes=max_bytes, sealed=sealed)

    def write(path: Path, data: bytes, *, label: str, allow_open_readers: bool = False) -> None:
        events.append(("write", path.name))
        atomic_replace_bytes(path, data, label=label, allow_open_readers=allow_open_readers)

    monkeypatch.setattr(journal_rebind, "_read", read)
    monkeypatch.setattr(journal_rebind, "atomic_replace_bytes", write)
    _rebind(journal, tmp_path / "archive")

    assert events[-1] == ("write", REBIND_RECORD_NAME)
    leaves = events[:-1]
    names = [name for _step, name in leaves[::2]]
    assert len(names) >= 4
    assert leaves == [step for name in names for step in (("read", name), ("write", name))]
