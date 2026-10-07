# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — native and POSIX writer lock lifecycle tests
"""Prove public reentry refusal and exception cleanup with real writer locks."""

import os
from pathlib import Path

import pytest

from journal_test_support import event
from lock_lifecycle_support import qualify_writer_shutdown
from synapse_fleet.journal_lock import JournalLockError, StateDirectoryLock
from synapse_fleet.peer_journal import PeerJournal


def test_lock_rejects_blank_owner_and_reentry_without_releasing_the_writer(tmp_path: Path) -> None:
    """A refused second entry preserves the original lease and existing journal.

    Parameters
    ----------
    tmp_path : Path
        Disposable root for real platform locks and durable peer events.
    """
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [event(1)])
    with pytest.raises(ValueError, match="owner"):
        StateDirectoryLock(journal.state_dir, " ")
    lock = StateDirectoryLock(journal.state_dir, "daemon")
    with pytest.raises(JournalLockError, match="not active"):
        lock.check_attached()
    with lock:
        with pytest.raises(JournalLockError, match="already held"):
            lock.__enter__()
        lock.check_attached()
        with pytest.raises(JournalLockError):
            with StateDirectoryLock(journal.state_dir, "competing-owner"):
                pytest.fail("reentry refusal released the original writer")
    assert journal.read_events("hub-b") == [event(1)]
    with journal.writer_lock("next-owner"):
        assert journal.append_events("hub-b", [event(2)]) == 2
    assert journal.read_events("hub-b") == [event(1), event(2)]


@pytest.mark.parametrize("profile", ["borrow-drain", "closed-borrow"])
def test_public_writer_shutdown_drains_borrows_and_recovers_after_close_error(
    tmp_path: Path, profile: str
) -> None:
    """Preserve real writer exclusion during shutdown and recover after kernel close errors.

    Parameters
    ----------
    tmp_path : Path
        Disposable journal containing the preserved original event.
    profile : str
        Actual concurrent drain or closed-borrow public workflow.
    """
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [event(1)])
    proof = qualify_writer_shutdown(journal.state_dir, profile)
    assert proof["writer_exit_completed"] is True
    assert proof["public_recovery"] is True and proof["existing_event_preserved"] is True
    assert journal.read_events("hub-b") == [event(1), event(2)]


def test_lock_propagates_body_error_and_releases_its_actual_kernel_lease(tmp_path: Path) -> None:
    """A caller exception survives cleanup and a replacement writer can append.

    Parameters
    ----------
    tmp_path : Path
        Disposable journal whose kernel writer lease must be released.
    """
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [event(1)])
    with pytest.raises(RuntimeError, match="^body$"):
        with StateDirectoryLock(journal.state_dir, "daemon") as lock:
            lock.check_attached()
            raise RuntimeError("body")
    assert journal.read_events("hub-b") == [event(1)]
    with journal.writer_lock("recovered-owner"):
        assert journal.append_events("hub-b", [event(2)]) == 2
    assert journal.read_events("hub-b") == [event(1), event(2)]


@pytest.mark.parametrize("kind", ["directory", "hardlink", "symlink"])
def test_public_writer_refuses_unsafe_lock_leaf_and_recovers_without_target_mutation(
    tmp_path: Path, kind: str
) -> None:
    """Preserve existing events and outside bytes when diagnostic lock admission refuses.

    Parameters
    ----------
    tmp_path : Path
        Owned journal and independent sentinel target for genuine filesystem objects.
    kind : str
        Directory, multiply linked file, or redirected diagnostic lock leaf.
    """
    journal = PeerJournal(tmp_path / "state")
    journal.append_events("hub-b", [event(1)])
    target = tmp_path / "outside-lock-metadata"
    original = b"outside metadata must remain unchanged"
    target.write_bytes(original)
    lock = StateDirectoryLock(journal.state_dir, "refused-owner").path
    if kind == "directory":
        lock.mkdir()
        marker = lock / "sentinel"
        marker.write_bytes(original)
    elif kind == "hardlink":
        os.link(target, lock)
        assert target.stat().st_nlink == 2 and lock.samefile(target)
    else:
        lock.symlink_to(target)
        assert lock.is_symlink()
    try:
        with pytest.raises(JournalLockError, match="cannot acquire"):
            with journal.writer_lock("refused-owner"):
                pytest.fail("unsafe diagnostic leaf admitted a writer")
        assert target.read_bytes() == original
        if kind == "directory":
            assert (lock / "sentinel").read_bytes() == original
        elif kind == "hardlink":
            assert target.stat().st_nlink == 2 and lock.samefile(target)
        else:
            assert lock.is_symlink()
    finally:
        if kind == "directory":
            (lock / "sentinel").unlink()
            lock.rmdir()
        else:
            lock.unlink()
    assert target.read_bytes() == original and target.stat().st_nlink == 1
    assert journal.read_events("hub-b") == [event(1)]
    with journal.writer_lock("recovered-owner"):
        assert journal.append_events("hub-b", [event(2)]) == 2
    assert journal.read_events("hub-b") == [event(1), event(2)]
    assert target.read_bytes() == original
