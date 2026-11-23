# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the durable peer mirror
"""Round-trips, monotonicity, corruption refusal on real files."""

import os
from collections.abc import Iterator
from contextlib import AbstractContextManager
from pathlib import Path
from typing import NoReturn

import pytest
from synapse_channel.core.persistence import StoredEvent

from checkpoint_permission_support import deny_checkpoint_metadata
from journal_test_support import cursor_path, event, journal_path, segment_dir
from synapse_fleet import (
    journal_inspection,
    journal_inventory,
    journal_segments,
    journal_storage,
)
from synapse_fleet import peer_journal as peer_journal_module
from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    ensure_owner_directory,
    open_owner_directory_nofollow,
)
from synapse_fleet.journal_lock import JournalLockError, StateRootDetached
from synapse_fleet.journal_manifest import SegmentManifest
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_segments import write_manifest
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from synapse_fleet.safe_input_files import read_owner_only_file_nofollow


def _event(seq: int, kind: str = "task_update", **payload: object) -> StoredEvent:
    """Build one production event with a caller-supplied payload."""
    return event(seq, kind=kind, payload=payload or {"n": seq})


@pytest.fixture()
def journal(tmp_path: Path) -> PeerJournal:
    """Prepare an owned journal for public read and write journeys."""
    return PeerJournal(tmp_path / "state")


def test_fresh_journal_has_zero_cursor_and_no_events(journal: PeerJournal) -> None:
    """Fresh journal has zero cursor and no events."""
    assert journal.cursor("hub-b") == 0
    assert journal.read_events("hub-b") == []
    assert journal.peers() == []
    assert journal.verified_checkpoint() is None
    assert journal.state_dir.name == "state"


def test_writer_owned_operations_require_the_active_lease(journal: PeerJournal) -> None:
    """Writer owned operations require the active lease."""
    with pytest.raises(JournalLockError, match="no active writer lease"):
        journal.check_writer_attached()
    with pytest.raises(JournalLockError, match="no active writer lease"):
        with journal.writer_root():
            pytest.fail("unleased journal exposed its writer root")


def test_public_writer_generation_repairs_an_ahead_cursor_on_its_held_root(
    tmp_path: Path,
) -> None:
    """A real writer lease repairs only the cursor and preserves the verified events."""
    state = tmp_path / "leased-cursor-recovery"
    journal = PeerJournal(state)
    assert journal.writer_generation is None
    events = [_event(1), _event(2)]
    with journal.writer_lock("cursor-repair-owner"):
        assert journal.has_writer_lease
        generation = journal.writer_generation
        assert generation is not None and generation[2]
        journal.check_writer_attached()
        with journal.writer_root() as descriptor:
            metadata = os.fstat(descriptor)
            assert generation[:2] == (metadata.st_dev, metadata.st_ino)
        with pytest.raises(JournalLockError, match="already has an active writer lease"):
            with journal.writer_lock("duplicate-owner"):
                pytest.fail("one journal admitted two writer generations")
        assert journal.writer_generation == generation
        assert journal.append_events("hub-b", events) == 2
        before = journal_path(state).read_bytes()
        cursor_path(state).write_text("99", encoding="ascii")
        ahead = journal.inspect("hub-b")
        assert ahead.status == "cursor_ahead" and ahead.repairable
        with pytest.raises(JournalIntegrityError):
            journal.read_events("hub-b")
        repaired = journal.repair_cursor("hub-b")
        assert repaired.healthy and repaired.cursor == repaired.tail == 2
        assert journal.writer_generation == generation
        assert journal_path(state).read_bytes() == before
        assert journal.read_events("hub-b") == events
    assert not journal.has_writer_lease
    assert journal.writer_generation is None
    with pytest.raises(JournalLockError, match="no active writer lease"):
        journal.check_writer_attached()
    with pytest.raises(JournalLockError, match="no active writer lease"):
        with journal.writer_root():
            pytest.fail("released journal exposed its writer root")
    reopened = PeerJournal(state, create=False)
    with reopened.writer_lock("after-cursor-repair"):
        assert reopened.writer_generation is not None
        assert reopened.writer_generation != generation
        assert reopened.append_events("hub-b", [_event(3)]) == 3
    assert reopened.read_events("hub-b") == [*events, _event(3)]
    assert reopened.inspect("hub-b").healthy


@pytest.mark.parametrize("leased", [False, True])
def test_seal_active_works_through_both_public_writer_modes(tmp_path: Path, leased: bool) -> None:
    """Seal active works through both public writer modes."""
    journal = PeerJournal(tmp_path / "state")
    if leased:
        with journal.writer_lock("sealer"):
            journal.append_events("hub-b", [_event(1)])
            state = journal.seal_active("hub-b", force=True)
    else:
        journal.append_events("hub-b", [_event(1)])
        state = journal.seal_active("hub-b", force=True)
    assert len(state.manifest.segments) == 1
    assert journal.cursor("hub-b") == 1


def test_leased_append_refuses_a_corrupt_real_journal(journal: PeerJournal) -> None:
    """Leased append refuses a corrupt real journal."""
    journal.append_events("hub-b", [_event(1)])
    with journal.writer_lock("writer"):
        with journal_path(journal.state_dir).open("ab") as stream:
            stream.write(b"not-json\n")
        with pytest.raises(JournalIntegrityError, match="corrupt"):
            journal.append_events("hub-b", [_event(2)])
    assert journal.cursor("hub-b") == 1


def test_leased_journal_refuses_replacement_root_reads(tmp_path: Path) -> None:
    """Leased journal refuses replacement root reads."""
    state = tmp_path / "state"
    replacement = tmp_path / "replacement"
    journal = PeerJournal(state)
    PeerJournal(replacement).append_events("replacement-other", [_event(1)])

    with journal.writer_lock("original"):
        if os.name == "nt":
            with pytest.raises(PermissionError) as denied:
                state.rename(tmp_path / "retired")
            assert getattr(denied.value, "winerror", None) == 32
            assert journal.cursor("replacement-other") == 0
            assert journal.peers() == []
            assert PeerJournal(replacement).peers() == ["replacement-other"]
        else:
            state.rename(tmp_path / "retired")
            replacement.rename(state)
            with pytest.raises(StateRootDetached, match="detached"):
                journal.cursor("replacement-other")
            with pytest.raises(StateRootDetached, match="detached"):
                journal.peers()
            with pytest.raises(StateRootDetached, match="detached"):
                journal.seal_active("replacement-other")

    if os.name == "nt":
        state.rename(tmp_path / "retired")
        replacement.rename(state)
    assert PeerJournal(state).peers() == ["replacement-other"]


@pytest.mark.parametrize("aba_restore", [False, True])
def test_read_events_stays_on_one_state_root_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aba_restore: bool
) -> None:
    """Read events stays on one state root generation."""
    state = tmp_path / "state"
    replacement = tmp_path / "replacement"
    original_tree = tmp_path / "validated-original-tree"
    displaced_replacement = tmp_path / "displaced-replacement"
    original = PeerJournal(state)
    other = PeerJournal(replacement)
    original.append_events("hub-b", [event(1, payload={"source": "validated-original"})])
    other.append_events("hub-b", [event(1, payload={"source": "replacement-other"})])
    write_manifest(segment_dir(state), SegmentManifest(peer_id="hub-b"))
    write_manifest(segment_dir(replacement), SegmentManifest(peer_id="hub-b"))
    real_manifest_read = journal_segments._read_manifest_at
    real_journal_read = journal_storage.read_journal_at

    def read_then_swap(directory_descriptor: int, peer_id: str) -> tuple[SegmentManifest, bytes]:
        """Replace the path after reading its held original manifest."""
        result = real_manifest_read(directory_descriptor, peer_id)
        state.rename(original_tree)
        replacement.rename(state)
        return result

    def read_then_restore(parent_descriptor: int, filename: str, peer_id: str) -> bytes:
        """Restore the original path after reading its pinned journal."""
        result = real_journal_read(parent_descriptor, filename, peer_id)
        state.rename(displaced_replacement)
        original_tree.rename(state)
        return result

    monkeypatch.setattr(journal_segments, "_read_manifest_at", read_then_swap)
    if aba_restore:
        monkeypatch.setattr(journal_segments, "read_journal_at", read_then_restore)

    events = original.read_events("hub-b", recover=False)

    assert events[0].payload["source"] == "validated-original"
    replacement_root = displaced_replacement if aba_restore else state
    assert b"replacement-other" in journal_path(replacement_root).read_bytes()


@pytest.mark.parametrize("aba_restore", [False, True])
def test_peer_enumeration_stays_on_one_state_root_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aba_restore: bool
) -> None:
    """Peer enumeration stays on one state root generation."""
    state = tmp_path / "state"
    replacement = tmp_path / "replacement"
    original_tree = tmp_path / "validated-original-tree"
    displaced_replacement = tmp_path / "displaced-replacement"
    original = PeerJournal(state)
    other = PeerJournal(replacement)
    original.append_events("validated-original", [event(1)])
    other.append_events("replacement-other", [event(9)])
    real_names = journal_inventory.bounded_directory_names
    calls = 0

    def names_then_swap(directory_descriptor: int, *, label: str) -> list[str]:
        """Replace or restore the state path between held-directory listings."""
        nonlocal calls
        result = real_names(directory_descriptor, label=label)
        calls += 1
        if calls == 1:
            state.rename(original_tree)
            replacement.rename(state)
        elif calls == 2 and aba_restore:
            state.rename(displaced_replacement)
            original_tree.rename(state)
        return result

    monkeypatch.setattr(journal_inventory, "bounded_directory_names", names_then_swap)

    assert original.peers() == ["validated-original"]

    replacement_root = displaced_replacement if aba_restore else state
    with monkeypatch.context() as patch:
        patch.setattr(journal_inventory, "bounded_directory_names", real_names)
        assert PeerJournal(replacement_root).peers() == ["replacement-other"]


@pytest.mark.parametrize("aba_restore", [False, True])
@pytest.mark.parametrize("seal", [False, True])
def test_append_stays_on_validated_state_root_through_optional_seal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, aba_restore: bool, seal: bool
) -> None:
    """Append stays on validated state root through optional seal."""
    state = tmp_path / "state"
    replacement = tmp_path / "replacement"
    original_tree = tmp_path / "validated-original-tree"
    displaced_replacement = tmp_path / "displaced-replacement"
    PeerJournal(state).append_events(
        "hub-b",
        [event(1, payload={"source": "validated-original"})],
    )
    PeerJournal(replacement).append_events(
        "hub-b",
        [event(1, payload={"source": "replacement-other"})],
    )
    policy = JournalPolicy(segment_max_bytes=1) if seal else JournalPolicy()
    writer = PeerJournal(state, policy=policy)
    real_read_cursor_at = journal_storage.read_cursor_at
    real_replace_cursor_at = journal_storage.replace_cursor_at
    read_calls = 0
    swapped = False

    def swap_after_preflight(parent_descriptor: int, filename: str, peer_id: str) -> int:
        """Replace the root during the second cursor preflight read."""
        nonlocal read_calls, swapped
        read_calls += 1
        if read_calls == 2:
            state.rename(original_tree)
            replacement.rename(state)
            swapped = True
        return real_read_cursor_at(parent_descriptor, filename, peer_id)

    def restore_before_cursor_replace(
        parent_descriptor: int, filename: str, peer_id: str, cursor: int
    ) -> None:
        """Restore the original root before committing its cursor."""
        if aba_restore and swapped:
            state.rename(displaced_replacement)
            original_tree.rename(state)
        return real_replace_cursor_at(parent_descriptor, filename, peer_id, cursor)

    monkeypatch.setattr(journal_inspection, "read_cursor_at", swap_after_preflight)
    monkeypatch.setattr(peer_journal_module, "read_cursor_at", swap_after_preflight)
    monkeypatch.setattr(
        peer_journal_module,
        "replace_cursor_at",
        restore_before_cursor_replace,
    )

    assert (
        writer.append_events(
            "hub-b",
            [event(2, payload={"source": "new-event"})],
        )
        == 2
    )
    assert swapped is True

    original_root = state if aba_restore else original_tree
    replacement_root = displaced_replacement if aba_restore else state
    original_events = PeerJournal(original_root).read_events("hub-b", recover=False)
    replacement_events = PeerJournal(replacement_root).read_events("hub-b", recover=False)
    assert [stored.payload["source"] for stored in original_events] == [
        "validated-original",
        "new-event",
    ]
    assert [stored.payload["source"] for stored in replacement_events] == ["replacement-other"]
    assert cursor_path(original_root).read_bytes() == b"2"
    assert cursor_path(replacement_root).read_bytes() == b"1"
    assert bool(list(segment_dir(original_root).glob("*.jsonl"))) is seal
    assert list(segment_dir(replacement_root).glob("*.jsonl")) == []


def test_read_only_facade_does_not_create_layout(tmp_path: Path) -> None:
    """Read only facade does not create layout."""
    state = tmp_path / "absent-state"
    journal = PeerJournal(state, create=False)

    assert journal.state_dir == state
    assert journal.peers() == []
    assert not state.exists()


def test_writer_lock_factory_is_bound_to_the_state_directory(journal: PeerJournal) -> None:
    """Writer lock factory is bound to the state directory."""
    lock = journal.writer_lock("maintenance")

    assert lock.path == journal.state_dir / ".synapse-fleet.writer.lock"


def test_layout_is_owner_only_even_under_a_permissive_process_umask(tmp_path: Path) -> None:
    """Public directory validation proves POSIX ownership or native ACL custody."""
    previous = os.umask(0o022)
    try:
        journal = PeerJournal(tmp_path / "state")
    finally:
        os.umask(previous)

    root = journal.state_dir
    for path in (root, root / "journal", root / "cursor", root / "journal" / "segments"):
        descriptor = open_owner_directory_nofollow(path, label="owned journal layout")
        assert descriptor is not None
        os.close(descriptor)


def test_layout_creation_refuses_a_file_as_the_state_directory(tmp_path: Path) -> None:
    """Layout creation refuses a file as the state directory."""
    state = tmp_path / "not-a-directory"
    state.write_text("occupied", encoding="utf-8")

    with pytest.raises(JournalIntegrityError, match="cannot create peer-journal layout"):
        PeerJournal(state)


def test_storage_refuses_when_secure_directory_traversal_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Storage refuses when secure directory traversal is unavailable."""
    state = tmp_path / "state"
    PeerJournal(state)
    monkeypatch.setattr(os, "O_DIRECTORY", 0)

    with pytest.raises(JournalIntegrityError, match="cursor file for 'hub-b' is unreadable"):
        journal_storage.read_cursor(state / "cursor" / "hub-b.cursor", "hub-b")


def test_peer_enumeration_rejects_unexpected_and_unreadable_segment_entries(
    journal: PeerJournal, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Peer enumeration rejects unexpected and unreadable segment entries."""
    segment_root = tmp_path / "state" / "journal" / "segments"
    unexpected = segment_root / "not-a-peer-file"
    unexpected.write_text("x", encoding="utf-8")
    with pytest.raises(JournalIntegrityError, match="unexpected entry"):
        journal.peers()
    unexpected.unlink()

    real_names = journal_inventory.bounded_directory_names

    def fail_segment_listing(directory_descriptor: int, *, label: str) -> list[str]:
        """Refuse only the selected segment-root listing."""
        if label == "journal segment root":
            raise JournalIntegrityError("journal segment root is unreadable: injected refusal")
        return real_names(directory_descriptor, label=label)

    monkeypatch.setattr(journal_inventory, "bounded_directory_names", fail_segment_listing)
    with pytest.raises(JournalIntegrityError, match="segment root is unreadable"):
        journal.peers()


def test_peer_enumeration_bounds_entries_and_rejects_matching_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Peer enumeration bounds entries and rejects matching symlink."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    cursor_dir = state / "cursor"
    (cursor_dir / "one.tmp").write_bytes(b"")
    (cursor_dir / "two.tmp").write_bytes(b"")
    cursor_descriptor = os.open(cursor_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        monkeypatch.setattr(journal_inventory, "MAX_JOURNAL_DIRECTORY_ENTRIES", 1)
        with pytest.raises(JournalIntegrityError, match="entry safety bound"):
            journal_inventory.bounded_directory_names(
                cursor_descriptor,
                label="peer-cursor directory",
            )
    finally:
        os.close(cursor_descriptor)

    monkeypatch.setattr(journal_inventory, "MAX_JOURNAL_DIRECTORY_ENTRIES", 4_097)
    victim = tmp_path / "victim.cursor"
    victim.write_text("0", encoding="ascii")
    (cursor_dir / "linked.cursor").symlink_to(victim)
    with pytest.raises(JournalIntegrityError, match="unexpected entry"):
        journal.peers()


def test_peer_enumeration_maps_listing_and_matching_leaf_stat_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Peer enumeration maps listing and matching leaf stat failures."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    cursor = state / "cursor" / "hub-b.cursor"
    cursor.write_text("0", encoding="ascii")
    cursor.chmod(0o600)
    real_scandir = os.scandir

    def fail_scandir(
        candidate: int | str | os.PathLike[str],
    ) -> AbstractContextManager[Iterator[os.DirEntry[str]]]:
        """Raise a listing error on a held directory descriptor."""
        if isinstance(candidate, int):
            raise OSError("injected listing refusal")
        return real_scandir(candidate)

    with monkeypatch.context() as patch:
        patch.setattr(os, "scandir", fail_scandir)
        with pytest.raises(JournalIntegrityError, match="peer-journal directory is unreadable"):
            journal.peers()

    real_stat = os.stat

    def fail_cursor_stat(
        candidate: int | str | os.PathLike[str],
        *,
        dir_fd: int | None = None,
        follow_symlinks: bool = True,
    ) -> os.stat_result:
        """Refuse metadata for the selected cursor leaf."""
        if candidate == "hub-b.cursor":
            raise OSError("injected leaf stat refusal")
        return real_stat(candidate, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    with monkeypatch.context() as patch:
        patch.setattr(os, "stat", fail_cursor_stat)
        with pytest.raises(
            JournalIntegrityError, match="peer-cursor directory entry 'hub-b.cursor' is unreadable"
        ):
            journal.peers()


@pytest.mark.parametrize("surface", ["journal", "cursor"])
def test_peer_enumeration_supports_bounded_partial_read_only_layouts(
    tmp_path: Path, surface: str
) -> None:
    """Peer enumeration supports bounded partial read only layouts."""
    state = tmp_path / "state"
    ensure_owner_directory(state, label="partial journal fixture")
    child = state / surface
    ensure_owner_directory(child, label="partial journal child fixture")
    suffix = ".jsonl" if surface == "journal" else ".cursor"
    leaf = child / f"hub-b{suffix}"
    atomic_replace_bytes(leaf, b"", label="partial journal leaf fixture")

    assert PeerJournal(state, create=False).peers() == ["hub-b"]


def test_peer_enumeration_maps_segment_entry_stat_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Peer enumeration maps segment entry stat failure."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    segment = state / "journal" / "segments" / "hub-b"
    segment.mkdir(mode=0o700)
    real_stat = os.stat

    def fail_segment_stat(
        candidate: int | str | os.PathLike[str],
        *,
        dir_fd: int | None = None,
        follow_symlinks: bool = True,
    ) -> os.stat_result:
        """Refuse metadata for the selected segment beneath its held parent."""
        if candidate == "hub-b" and dir_fd is not None:
            raise OSError("injected segment stat refusal")
        return real_stat(candidate, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(os, "stat", fail_segment_stat)
    with pytest.raises(
        JournalIntegrityError, match="journal segment root entry 'hub-b' is unreadable"
    ):
        journal.peers()


def test_append_read_round_trip_preserves_events(journal: PeerJournal) -> None:
    """Append read round trip preserves events."""
    events = [_event(1), _event(2, kind="claim", owner="alice")]
    assert journal.append_events("hub-b", events) == 2
    assert journal.cursor("hub-b") == 2
    read = journal.read_events("hub-b")
    assert read == events
    assert journal.peers() == ["hub-b"]


def test_appends_accumulate_across_instances(tmp_path: Path) -> None:
    """Appends accumulate across instances."""
    first = PeerJournal(tmp_path / "state")
    first.append_events("hub-b", [_event(1)])
    second = PeerJournal(tmp_path / "state")
    second.append_events("hub-b", [_event(2)])
    assert second.cursor("hub-b") == 2
    assert [e.seq for e in second.read_events("hub-b")] == [1, 2]


def test_empty_append_does_not_advance_an_existing_peer(journal: PeerJournal) -> None:
    """Empty append does not advance an existing peer."""
    journal.append_events("hub-b", [_event(1)])
    assert journal.append_events("hub-b", []) == 1


def test_first_empty_append_persists_an_observed_peer_marker(
    journal: PeerJournal, tmp_path: Path
) -> None:
    """First empty append persists an observed peer marker."""
    assert journal.append_events("hub-empty", []) == 0

    marker = cursor_path(tmp_path / "state", "hub-empty")
    first_inode = marker.stat().st_ino
    assert journal.append_events("hub-empty", []) == 0
    assert marker.read_bytes() == b"0"
    assert marker.stat().st_ino == first_inode
    assert (
        read_owner_only_file_nofollow(
            marker,
            label="empty peer marker",
            max_bytes=32,
            expected_posix_mode=0o600,
            require_single_link=True,
        )
        == b"0"
    )
    assert journal.peers() == ["hub-empty"]
    assert journal.inspect("hub-empty").healthy is True


def test_non_monotonic_batch_is_refused_whole(journal: PeerJournal) -> None:
    """Non-monotonic batch is refused whole."""
    journal.append_events("hub-b", [_event(1), _event(2)])
    with pytest.raises(JournalIntegrityError, match="non-monotonic"):
        journal.append_events("hub-b", [_event(3), _event(3)])
    assert journal.cursor("hub-b") == 2
    assert [e.seq for e in journal.read_events("hub-b")] == [1, 2]


def test_stale_event_below_cursor_is_refused(journal: PeerJournal) -> None:
    """Stale event below cursor is refused."""
    journal.append_events("hub-b", [_event(5)])
    with pytest.raises(JournalIntegrityError, match="non-monotonic"):
        journal.append_events("hub-b", [_event(4)])


def test_corrupt_journal_line_refuses_loudly(journal: PeerJournal, tmp_path: Path) -> None:
    """Corrupt journal line refuses loudly."""
    journal.append_events("hub-b", [_event(1)])
    path = journal_path(tmp_path / "state")
    path.write_text(path.read_text() + "this is not json\n")
    with pytest.raises(JournalIntegrityError, match="corrupt at line 2"):
        journal.read_events("hub-b")


def test_corrupt_cursor_file_refuses_loudly(journal: PeerJournal, tmp_path: Path) -> None:
    """Corrupt cursor file refuses loudly."""
    journal.append_events("hub-b", [_event(1)])
    cursor_path(tmp_path / "state").write_text("NaN")
    with pytest.raises(JournalIntegrityError, match="cursor file"):
        journal.cursor("hub-b")


def test_inspection_preserves_verified_tail_when_cursor_is_corrupt(
    journal: PeerJournal, tmp_path: Path
) -> None:
    """Inspection preserves verified tail when cursor is corrupt."""
    journal.append_events("hub-b", [_event(1), _event(2)])
    cursor_path(tmp_path / "state").write_text("NaN", encoding="ascii")

    report = journal.inspect("hub-b")

    assert report.status == "corrupt"
    assert report.cursor is None
    assert report.tail == 2
    assert report.event_count == 2


def test_unreadable_journal_and_cursor_fail_closed(journal: PeerJournal, tmp_path: Path) -> None:
    """Real metadata access denial refuses inspection and restores durable files."""
    journal.append_events("hub-b", [_event(1)])
    state = tmp_path / "state"
    durable_paths = (journal_path(state), cursor_path(state))

    for path in durable_paths:
        before = path.read_bytes()
        with deny_checkpoint_metadata(path) as observations:
            report = journal.inspect("hub-b")
            assert report.status == "corrupt"
            assert "unreadable" in report.detail
        assert observations
        assert path.read_bytes() == before
        assert journal.inspect("hub-b").healthy


def test_blank_lines_are_tolerated(journal: PeerJournal, tmp_path: Path) -> None:
    """Blank lines are tolerated."""
    journal.append_events("hub-b", [_event(1)])
    path = journal_path(tmp_path / "state")
    path.write_text(path.read_text() + "\n")
    assert [e.seq for e in journal.read_events("hub-b")] == [1]


@pytest.mark.parametrize("peer_id", ["", "../escape", "a/b", ".hidden-start-ok"[:0] or "-lead"])
def test_unsafe_peer_ids_are_rejected(journal: PeerJournal, peer_id: str) -> None:
    """Unsafe peer ids are rejected."""
    with pytest.raises(ValueError, match="peer_id must match"):
        journal.cursor(peer_id)


def test_peer_id_max_length_enforced(journal: PeerJournal) -> None:
    """Peer id max length enforced."""
    with pytest.raises(ValueError, match="peer_id must match"):
        journal.cursor("a" * 129)
    assert journal.cursor("a" * 128) == 0


def test_cursor_ahead_is_reported_and_repaired_back_to_verified_tail(
    journal: PeerJournal, tmp_path: Path
) -> None:
    """Cursor ahead is reported and repaired back to verified tail."""
    events = [_event(1), _event(2)]
    journal.append_events("hub-b", events)
    cursor_path(tmp_path / "state").write_text("9")

    report = journal.inspect("hub-b")
    assert report.status == "cursor_ahead"
    assert report.cursor == 9
    assert report.tail == 2
    assert report.repairable is True
    with pytest.raises(JournalIntegrityError, match="ahead"):
        journal.read_events("hub-b")

    repaired = journal.repair_cursor("hub-b")
    assert repaired.healthy is True
    assert repaired.cursor == repaired.tail == 2
    assert journal.read_events("hub-b") == events


def test_cursor_behind_refuses_reads_and_forward_repair(
    journal: PeerJournal, tmp_path: Path
) -> None:
    """Cursor behind refuses reads and forward repair."""
    journal.append_events("hub-b", [_event(1), _event(2)])
    cursor_path(tmp_path / "state").write_text("1")

    report = journal.inspect("hub-b")
    assert report.status == "cursor_behind"
    assert report.repairable is False
    with pytest.raises(JournalIntegrityError, match="behind"):
        journal.read_events("hub-b")
    with pytest.raises(JournalIntegrityError, match="forward repair is forbidden"):
        journal.repair_cursor("hub-b")


def test_cursor_only_peer_is_visible_and_can_repair_back_to_empty_tail(
    journal: PeerJournal, tmp_path: Path
) -> None:
    """Cursor only peer is visible and can repair back to empty tail."""
    path = cursor_path(tmp_path / "state", "hub-c")
    atomic_replace_bytes(path, b"4", label="ahead cursor")

    assert journal.peers() == ["hub-c"]
    report = journal.inspect("hub-c")
    assert report.status == "cursor_ahead"
    assert report.tail == 0

    assert journal.repair_cursor("hub-c").healthy is True
    assert journal.cursor("hub-c") == 0


def test_segment_state_can_skip_transaction_recovery(
    journal: PeerJournal, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Segment state can skip transaction recovery."""

    def refuse_recovery(*_args: object, **_kwargs: object) -> NoReturn:
        """Prove a recovery-disabled read never enters prune recovery."""
        raise AssertionError("recovery must remain disabled")

    monkeypatch.setattr(peer_journal_module, "recover_prune", refuse_recovery)
    assert journal.segment_state("hub-b", recover=False).manifest.peer_id == "hub-b"


def test_repair_cursor_is_a_no_op_when_the_journal_is_healthy(journal: PeerJournal) -> None:
    """Repair cursor is a no op when the journal is healthy."""
    journal.append_events("hub-b", [_event(1)])
    report = journal.repair_cursor("hub-b")

    assert report.healthy is True
    assert report.cursor == report.tail == 1


@pytest.mark.parametrize("raw", ["-1", "+1", " 1", "1\n", "True"])
def test_cursor_requires_exact_nonnegative_decimal(
    journal: PeerJournal, tmp_path: Path, raw: str
) -> None:
    """Cursor requires exact nonnegative decimal."""
    path = cursor_path(tmp_path / "state")
    path.write_text(raw)

    with pytest.raises(JournalIntegrityError, match="cursor file"):
        journal.cursor("hub-b")


def test_inspection_reports_corrupt_journal_without_hiding_the_cursor(
    journal: PeerJournal, tmp_path: Path
) -> None:
    """Inspection reports corrupt journal without hiding the cursor."""
    journal.append_events("hub-b", [_event(1)])
    journal_path(tmp_path / "state").write_text("{")

    report = journal.inspect("hub-b")
    assert report.status == "corrupt"
    assert report.cursor == 1
    assert report.tail is None
    assert report.event_count is None
    assert report.repairable is False


def test_inspection_hides_a_corrupt_cursor_when_the_journal_is_also_corrupt(
    journal: PeerJournal, tmp_path: Path
) -> None:
    """Inspection hides a corrupt cursor when the journal is also corrupt."""
    journal.append_events("hub-b", [_event(1)])
    state = tmp_path / "state"
    journal_path(state).write_text("{", encoding="utf-8")
    cursor_path(state).write_text("NaN", encoding="ascii")

    report = journal.inspect("hub-b")

    assert report.status == "corrupt"
    assert report.cursor is None
    assert report.tail is None


def test_cursor_repair_verifies_its_own_postcondition(
    journal: PeerJournal, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cursor repair verifies its own postcondition."""
    journal.append_events("hub-b", [_event(1)])
    cursor_path(tmp_path / "state").write_text("9", encoding="ascii")
    monkeypatch.setattr(peer_journal_module, "replace_cursor", lambda *_args: None)

    with pytest.raises(JournalIntegrityError, match="did not restore consistency"):
        journal.repair_cursor("hub-b")
