# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real public journal inventory limits and races
"""Prove bounded inventories refuse unsafe leaves without losing durable events."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import FrameType

import pytest

from journal_test_support import event
from peer_inventory_refusal_support import run_inventory_scan_refusal
from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory
from synapse_fleet.journal_inventory import MAX_JOURNAL_DIRECTORY_ENTRIES
from synapse_fleet.peer_journal import (
    JournalIntegrityError,
    PeerJournal,
)


def _record(state: Path, case: str, proof: dict[str, object]) -> None:
    """Retain actual fixture observations when a qualification collector is configured."""
    directory = os.environ.get("FLEET_INVENTORY_RECEIPT_DIR")
    if directory is not None:
        identity = hashlib.sha256(os.fsencode(state)).hexdigest()[:16]
        with (Path(directory) / f"{case}-{identity}.json").open("x") as stream:
            json.dump({"pid": os.getpid(), "platform": os.name, **proof}, stream)


def test_readonly_inventory_refuses_incomplete_layout_with_retained_cursor(tmp_path: Path) -> None:
    """An empty layout is distinct from a retained cursor whose journal is missing."""
    state = tmp_path / "state"
    ensure_owner_directory(state, label="owned partial state directory")
    ensure_owner_directory(state / "cursor", label="owned partial cursor directory")
    cursor = state / "cursor/hub-b.cursor"
    atomic_replace_bytes(cursor, b"1", label="owned retained cursor")
    before = cursor.read_bytes()
    report = PeerJournal(state, create=False).inspect_readonly("hub-b")
    assert not report.healthy and report.cursor == 1
    assert "peer-journal directory" in report.detail
    assert cursor.read_bytes() == before and not (state / "journal").exists()


def test_readonly_inventory_reports_cursor_and_tail_without_repair(tmp_path: Path) -> None:
    """A genuine cursor mismatch remains visible and byte-identical after observation."""
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [event(1)])
    healthy = journal.inspect_readonly("hub-b")
    assert healthy.healthy and healthy.cursor == healthy.tail == 1
    cursor = journal.state_dir / "cursor/hub-b.cursor"
    atomic_replace_bytes(cursor, b"0", label="owned lagging cursor")
    before = {p: p.read_bytes() for p in journal.state_dir.rglob("*") if p.is_file()}
    report = journal.inspect_readonly("hub-b")
    assert not report.healthy and report.cursor == 0 and report.tail == 1
    assert {p: p.read_bytes() for p in journal.state_dir.rglob("*") if p.is_file()} == before


def test_batch_readonly_inventory_preserves_distinct_peer_verdicts(tmp_path: Path) -> None:
    """One observation preserves healthy and lagging peers without performing repair."""
    journal = PeerJournal(tmp_path / "state")
    for peer in ("alpha", "beta"):
        journal.append_events(peer, [event(1)])
    atomic_replace_bytes(journal.state_dir / "cursor/beta.cursor", b"0", label="owned lagging peer")
    before = {p: p.read_bytes() for p in journal.state_dir.rglob("*") if p.is_file()}
    reports = journal.inspect_readonly_many(("alpha", "beta", "alpha"))
    assert set(reports) == {"alpha", "beta"}
    assert reports["alpha"].healthy and reports["alpha"].cursor == reports["alpha"].tail == 1
    assert not reports["beta"].healthy and reports["beta"].cursor == 0 and reports["beta"].tail == 1
    assert {p: p.read_bytes() for p in journal.state_dir.rglob("*") if p.is_file()} == before


def test_batch_readonly_empty_request_observes_nothing(tmp_path: Path) -> None:
    """No requested peers require no state root or layout creation."""
    state = tmp_path / "absent"
    assert PeerJournal(state, create=False).inspect_readonly_many(()) == {}
    assert not state.exists()


@pytest.mark.parametrize("existing_root", [False, True])
def test_batch_readonly_reports_uninitialised_requested_peer(
    tmp_path: Path, existing_root: bool
) -> None:
    """Report an absent peer without creating either missing or empty journal state."""
    state = tmp_path / "uninitialised"
    if existing_root:
        ensure_owner_directory(state, label="empty state fixture")
    before = set(state.iterdir()) if existing_root else set()
    reports = PeerJournal(state, create=False).inspect_readonly_many(("hub-b", "hub-b"))
    assert set(reports) == {"hub-b"}
    assert reports["hub-b"].healthy
    assert reports["hub-b"].cursor == reports["hub-b"].tail == reports["hub-b"].event_count == 0
    assert state.exists() == existing_root
    assert (set(state.iterdir()) if existing_root else set()) == before


@pytest.mark.parametrize("peers", ["hub-b", ("-invalid",)])
def test_batch_readonly_invalid_request_creates_nothing(
    tmp_path: Path, peers: str | tuple[str, ...]
) -> None:
    """A mistaken string or unsafe requested identifier refuses before filesystem access."""
    state = tmp_path / "absent"
    with pytest.raises(ValueError):
        PeerJournal(state, create=False).inspect_readonly_many(peers)
    assert not state.exists()


@contextmanager
def _disappear_before_stat(leaf: Path) -> Iterator[list[int]]:
    """Unlink one actual enumerated entry immediately before its public metadata lookup."""
    previous = sys.getprofile()
    assert previous is None
    observations: list[int] = []

    def profile(frame: FrameType, kind: str, argument: object) -> None:
        """Remove only the matching fixture at the actual production metadata boundary."""
        if (
            kind == "call"
            and frame.f_code.co_name == "stat_at"
            and frame.f_globals.get("__name__") == "synapse_fleet.journal_filesystem"
            and frame.f_locals.get("name") == leaf.name
        ):
            sys.setprofile(None)
            if leaf.is_dir():
                leaf.rmdir()
            else:
                leaf.unlink()
            try:
                leaf.stat()
            except FileNotFoundError as exc:
                assert exc.errno == errno.ENOENT
                observations.append(exc.errno)
            else:
                raise AssertionError("enumerated fixture entry did not disappear")

    sys.setprofile(profile)
    try:
        yield observations
    finally:
        sys.setprofile(previous)


@pytest.mark.parametrize("surface", ["journal", "cursor"])
def test_peer_inventory_accepts_the_real_bound_and_refuses_one_more_entry(
    tmp_path: Path, surface: str
) -> None:
    """The real directory threshold is inclusive and refusal preserves further appends."""
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [event(1)])
    directory = journal.state_dir / surface
    original = {
        path: path.read_bytes()
        for path in [
            journal.state_dir / "journal/hub-b.jsonl",
            journal.state_dir / "cursor/hub-b.cursor",
        ]
    }
    initial_count = len(list(directory.iterdir()))
    for number in range(MAX_JOURNAL_DIRECTORY_ENTRIES - initial_count):
        (directory / f"inventory-{number:04d}.noise").touch(exist_ok=False)
    accepted_count = len(list(directory.iterdir()))
    assert accepted_count == MAX_JOURNAL_DIRECTORY_ENTRIES
    assert journal.peers() == ["hub-b"]
    extra = directory / "one-extra.noise"
    extra.touch(exist_ok=False)
    refused_count = len(list(directory.iterdir()))
    assert refused_count == MAX_JOURNAL_DIRECTORY_ENTRIES + 1
    with pytest.raises(JournalIntegrityError, match="entry safety bound"):
        journal.peers()
    assert all(path.read_bytes() == contents for path, contents in original.items())
    assert journal.read_events("hub-b") == [event(1)]
    extra.unlink()
    assert journal.peers() == ["hub-b"]
    assert journal.append_events("hub-b", [event(2)]) == 2
    assert journal.read_events("hub-b") == [event(1), event(2)]
    _record(
        journal.state_dir,
        f"bound-{surface}",
        {"accepted_count": accepted_count, "refused_count": refused_count, "recovered_cursor": 2},
    )


@pytest.mark.parametrize("surface", ["journal", "cursor", "segments"])
def test_peer_inventory_refuses_a_real_entry_with_the_wrong_object_type(
    tmp_path: Path, surface: str
) -> None:
    """Matching directories and non-directory segment entries are rejected without mutation."""
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [event(1)])
    if surface == "segments":
        leaf = journal.state_dir / "journal/segments/wrong-peer"
        leaf.write_bytes(b"not-a-segment-directory")
    else:
        suffix = ".jsonl" if surface == "journal" else ".cursor"
        leaf = journal.state_dir / surface / ("wrong-peer" + suffix)
        leaf.mkdir()
    with pytest.raises(JournalIntegrityError, match="unexpected entry"):
        journal.peers()
    assert leaf.is_file() if surface == "segments" else leaf.is_dir()
    assert journal.read_events("hub-b") == [event(1)]
    if surface == "segments":
        assert leaf.read_bytes() == b"not-a-segment-directory"
        leaf.unlink()
    else:
        leaf.rmdir()
    assert journal.peers() == ["hub-b"]
    assert journal.append_events("hub-b", [event(2)]) == 2
    _record(journal.state_dir, f"type-{surface}", {"refused": True, "recovered_cursor": 2})


@pytest.mark.parametrize("surface", ["journal", "cursor", "segments"])
def test_peer_inventory_refuses_a_real_entry_that_disappears_after_enumeration(
    tmp_path: Path, surface: str
) -> None:
    """A genuine unlink between enumeration and metadata produces a safe public refusal."""
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [event(1)])
    if surface == "segments":
        leaf = journal.state_dir / "journal/segments/vanished-peer"
        leaf.mkdir()
    else:
        suffix = ".jsonl" if surface == "journal" else ".cursor"
        leaf = journal.state_dir / surface / ("vanished-peer" + suffix)
        leaf.touch(exist_ok=False)
    with _disappear_before_stat(leaf) as observations:
        with pytest.raises(JournalIntegrityError, match="entry .* is unreadable"):
            journal.peers()
    assert observations == [errno.ENOENT]
    assert not leaf.exists()
    assert journal.read_events("hub-b") == [event(1)]
    assert journal.peers() == ["hub-b"]
    assert journal.append_events("hub-b", [event(2)]) == 2
    assert journal.read_events("hub-b") == [event(1), event(2)]
    _record(
        journal.state_dir,
        f"disappeared-{surface}",
        {"kernel_errno": observations[0], "refused": True, "recovered_cursor": 2},
    )


@pytest.mark.parametrize("surface", ["journal", "cursor", "segments"])
def test_peer_inventory_maps_a_real_os_scan_refusal_and_recovers_after_worker_exit(
    tmp_path: Path, surface: str
) -> None:
    """A genuine denied scan releases every held directory and preserves subsequent writes."""
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [event(1)])
    active = journal.state_dir / "journal/hub-b.jsonl"
    cursor = journal.state_dir / "cursor/hub-b.cursor"
    before = (active.read_bytes(), cursor.read_bytes())
    proof = run_inventory_scan_refusal(journal.state_dir, surface)
    assert proof["kernel_errno"] == (errno.EBADF if os.name == "nt" else errno.EIO)
    assert proof["released_descriptors"] == 4
    assert (active.read_bytes(), cursor.read_bytes()) == before
    assert journal.peers() == ["hub-b"]
    assert journal.read_events("hub-b") == [event(1)]
    assert journal.append_events("hub-b", [event(2)]) == 2
    assert journal.read_events("hub-b") == [event(1), event(2)]
    _record(
        journal.state_dir,
        f"scan-recovery-{surface}",
        {"refused": True, "original_bytes_preserved": True, "recovered_cursor": 2},
    )
