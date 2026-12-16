# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — native Windows refusals the custody suites do not reach
"""Run the Windows-only refusal branches on a real Windows kernel.

Most cases are real behaviour: a missing drive, an existing target directory,
intermediate directories created with owner custody, a missing held-directory
argument, a journal past its bound. Where a branch defends against a change
during a read, or against a kernel call that cannot fail on demand, that one
call is replaced, and the test proves the handles and leaves the code releases.
"""

from __future__ import annotations

import ctypes
import errno
import os
import stat
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from synapse_fleet import (
    claim_forward_status,
    claim_forward_status_windows,
    journal_lock_windows,
    journal_storage,
    journal_windows,
    nt_file_ops,
    otel_receipt_windows,
    safe_input_files,
)
from synapse_fleet.journal_atomic import atomic_replace_bytes_at, ensure_owner_directory
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_lock import StateDirectoryLock
from synapse_fleet.maintenance_process_windows import process_alive

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native Windows branches")


class _Os:
    """The real ``os`` module with chosen functions replaced, for one module only."""

    def __init__(self, **replaced: Callable[..., Any]) -> None:
        self._replaced = replaced

    def __getattr__(self, name: str) -> Any:
        return self._replaced.get(name) or getattr(os, name)


@pytest.fixture
def state(tmp_path: Path) -> Path:
    path = tmp_path / "state"
    ensure_owner_directory(path, label="test state")
    return path


@pytest.fixture
def held(state: Path) -> Iterator[int]:
    descriptor = journal_storage._open_owner_directory_descriptor(state)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def _raise(error: BaseException) -> Callable[..., Any]:
    def call(*_: Any, **__: Any) -> Any:
        raise error

    return call


def test_native_status_read_failure_is_a_status_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        claim_forward_status_windows, "read_status_bytes", _raise(OSError(errno.EIO, "read"))
    )
    with pytest.raises(claim_forward_status.ForwardStatusError, match="status is unreadable"):
        claim_forward_status._read_from_directory(0)


def test_native_snapshot_failure_is_a_status_error(
    monkeypatch: pytest.MonkeyPatch, state: Path
) -> None:
    monkeypatch.setattr(
        claim_forward_status_windows,
        "read_status_snapshot_bytes",
        _raise(OSError(errno.EIO, "snapshot")),
    )
    with pytest.raises(claim_forward_status.ForwardStatusError, match="snapshot is unavailable"):
        claim_forward_status._read_snapshot(state / "forward-status.json")


def test_native_unflushed_replacement_is_ambiguous(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(claim_forward_status, "_encode_status", lambda document: b"{}")
    monkeypatch.setattr(
        claim_forward_status_windows,
        "replace_status_bytes",
        _raise(claim_forward_status_windows.NativeStatusCommitAmbiguousError(errno.EIO, "flush")),
    )
    with pytest.raises(claim_forward_status.ForwardStatusCommitAmbiguousError, match="retry"):
        claim_forward_status._write_unlocked(0, {})


def test_native_replacement_requires_held_directories() -> None:
    with pytest.raises(OSError) as caught:
        journal_storage._replace("journal.tmp", "journal.jsonl")
    assert caught.value.errno == errno.EINVAL


def test_native_owner_directory_is_held_through_native_traversal(held: int) -> None:
    assert stat.S_ISDIR(os.fstat(held).st_mode)


def test_native_append_past_the_active_bound_is_refused(
    monkeypatch: pytest.MonkeyPatch, held: int, state: Path
) -> None:
    monkeypatch.setattr(journal_storage, "MAX_ACTIVE_JOURNAL_BYTES", 8)
    with pytest.raises(JournalIntegrityError):
        journal_storage.append_journal_at(held, "peer.jsonl", "peer", b'{"seq":1}\n')
    journal = state / "peer.jsonl"
    assert not journal.exists() or journal.read_bytes() == b""


def test_native_failed_replacement_removes_its_temporary(held: int, state: Path) -> None:
    target = state / "metadata.json"
    target.mkdir()
    (target / "occupied").write_bytes(b"x")
    with pytest.raises(JournalIntegrityError):
        atomic_replace_bytes_at(held, "metadata.json", b"{}", label="metadata")
    assert sorted(path.name for path in state.iterdir()) == ["metadata.json"]
    assert (target / "occupied").read_bytes() == b"x"


def test_native_lock_releases_its_handles_when_identity_fails(
    monkeypatch: pytest.MonkeyPatch, state: Path
) -> None:
    monkeypatch.setattr(
        StateDirectoryLock, "_identity", staticmethod(_raise(OSError(errno.EIO, "identity")))
    )
    with pytest.raises(OSError, match="identity"):
        StateDirectoryLock(state, "first").__enter__()
    monkeypatch.undo()
    with StateDirectoryLock(state, "second"):
        pass


def test_native_lock_metadata_without_write_progress_is_refused(
    monkeypatch: pytest.MonkeyPatch, state: Path
) -> None:
    monkeypatch.setattr(journal_lock_windows, "os", _Os(write=lambda descriptor, data: 0))
    with pytest.raises(OSError, match="made no progress"):
        journal_lock_windows.acquire_native_writer(state, "first")
    monkeypatch.undo()
    with StateDirectoryLock(state, "second"):
        pass


def test_a_missing_drive_is_refused() -> None:
    letter = next(name for name in "ZYXWVUTSRQPONMLKJ" if not os.path.exists(f"{name}:\\"))
    with pytest.raises(OSError):
        journal_windows.open_directory(Path(f"{letter}:\\fleet-state"))


def test_intermediate_directories_are_created_with_owner_custody(tmp_path: Path) -> None:
    target = tmp_path / "created" / "state"
    descriptor = journal_windows.open_directory(target, create=True)
    os.close(descriptor)
    assert target.is_dir()
    os.close(journal_windows.open_directory(target))


def test_an_unowned_existing_directory_is_refused_and_released(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(OSError):
        journal_windows.open_directory(plain)
    plain.rmdir()


def test_a_refused_final_directory_is_released(
    monkeypatch: pytest.MonkeyPatch, state: Path
) -> None:
    """A refusal after the final component opened closes it; a later open succeeds."""
    monkeypatch.setattr(
        journal_windows,
        "require_case_sensitive_directory",
        _raise(OSError(errno.EPERM, "case")),
    )
    with pytest.raises(OSError, match="case"):
        journal_windows.open_directory(state)
    monkeypatch.undo()
    os.close(journal_windows.open_directory(state))


def test_a_refused_subdirectory_is_released(
    monkeypatch: pytest.MonkeyPatch, held: int, state: Path
) -> None:
    # Created with owner custody at birth; os.mkdir under an elevated token would
    # make the Administrators group its owner, which open_leaf_at refuses first.
    os.close(journal_windows.open_subdirectory(held, "peers", create=True))
    monkeypatch.setattr(
        journal_windows,
        "require_case_sensitive_directory",
        _raise(OSError(errno.EPERM, "case")),
    )
    with pytest.raises(OSError, match="case"):
        journal_windows.open_subdirectory(held, "peers")
    (state / "peers").rmdir()


def test_a_receipt_write_without_progress_leaves_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(otel_receipt_windows, "os", _Os(write=lambda descriptor, data: 0))
    receipt = tmp_path / "receipt.json"
    with pytest.raises(OSError, match="no progress"):
        otel_receipt_windows.write_receipt(receipt, b"{}")
    assert not receipt.exists()


class _Call:
    def __init__(self, result: int) -> None:
        self.result = result

    def __call__(self, *_: Any) -> int:
        return self.result


class _Kernel32:
    def __init__(self, wait: int) -> None:
        self.OpenProcess = _Call(0x1234)
        self.WaitForSingleObject = _Call(wait)
        self.CloseHandle = _Call(0)


@pytest.mark.parametrize("wait", [0xFFFFFFFF, 258], ids=["wait-failed", "running"])
def test_an_unclosable_process_handle_gives_no_answer(
    monkeypatch: pytest.MonkeyPatch, wait: int
) -> None:
    monkeypatch.setattr(ctypes, "WinDLL", lambda *_, **__: _Kernel32(wait))
    assert process_alive(os.getpid()) is None


def _calls_until_read_ends(monkeypatch: pytest.MonkeyPatch, path: Path) -> int:
    """Count the attribute reads of one clean read of a read-only file."""
    real = nt_file_ops.attributes_at_descriptor
    count = 0

    def counting(descriptor: int) -> int:
        nonlocal count
        count += 1
        return real(descriptor)

    monkeypatch.setattr(nt_file_ops, "attributes_at_descriptor", counting)
    _read(path, owner_only=False)
    monkeypatch.undo()
    return count


def _read(path: Path, *, owner_only: bool) -> bytes:
    return safe_input_files._read_regular_file(
        path,
        label="licence",
        max_bytes=64,
        owner_only=owner_only,
        require_nonempty=False,
        expected_posix_mode=None,
        require_single_link=True,
        require_read_only=not owner_only,
    )


def test_a_read_only_flag_cleared_during_the_read_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "licence.json"
    path.write_bytes(b"{}")
    path.chmod(stat.S_IREAD)
    try:
        last = _calls_until_read_ends(monkeypatch, path)
        real = nt_file_ops.attributes_at_descriptor
        seen = 0

        def cleared_at_the_end(descriptor: int) -> int:
            nonlocal seen
            seen += 1
            return real(descriptor) & ~0x1 if seen == last else real(descriptor)

        monkeypatch.setattr(nt_file_ops, "attributes_at_descriptor", cleared_at_the_end)
        with pytest.raises(safe_input_files.UnsafeInputFileError, match="changed while"):
            _read(path, owner_only=False)
    finally:
        path.chmod(stat.S_IREAD | stat.S_IWRITE)


def test_owner_custody_lost_during_the_read_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "token"
    path.write_bytes(b"secret")
    checks = 0

    def lost_on_recheck(checked: Path, *, label: str) -> None:
        nonlocal checks
        checks += 1
        if checks > 1:
            raise safe_input_files.UnsafeInputFileError(f"{label} owner changed")

    monkeypatch.setattr(safe_input_files, "_assert_windows_owner_only_file_path", lost_on_recheck)
    with pytest.raises(safe_input_files.UnsafeInputFileError, match="changed while"):
        _read(path, owner_only=True)
    assert checks == 2
