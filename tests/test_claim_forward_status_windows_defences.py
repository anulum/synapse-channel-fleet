# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — native claim-forward status custody on every refusal path
"""Run the native status protocol's lock, read and commit refusals on real files.

The NT leaf operations become their POSIX ``dir_fd`` equivalents and the byte
lock a scripted kernel call, so the protocol in ``claim_forward_status_windows``
runs as shipped against real directories, descriptors and owner-only reads.
These paths need a lock that vanishes between two opens, a status file whose
custody is wrong, or a directory flush that fails after the rename, which the
native custody tests on Windows do not produce.
"""

from __future__ import annotations

import errno
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from synapse_fleet import claim_forward_status_windows as status
from synapse_fleet.safe_input_files import UnsafeInputFileError

# The NT leaf operations are replaced by their POSIX dir_fd forms.
pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX dir_fd stand-ins")

NAME = "forward-status.json"
LOCK = ".forward-status.lock"


class _Kernel:
    def __init__(self, *, lock_result: int = 1) -> None:
        self.lock_result = lock_result
        self.calls: list[str] = []

    def handle(self, descriptor: int) -> int:
        return descriptor

    def check_boolean(self, result: int) -> None:
        if not result:
            raise OSError(errno.EAGAIN, "scripted lock refusal")

    def function(self, library: str, name: str) -> Any:
        def call(*_: Any) -> int:
            self.calls.append(name)
            return self.lock_result

        return call


def _open_leaf(directory: int, name: str, **options: Any) -> int:
    flags = {
        "create": os.O_CREAT | os.O_EXCL | os.O_WRONLY,
        "open_or_create": os.O_CREAT | os.O_RDWR,
        "open": os.O_RDONLY,
    }[options.get("disposition", "open")]
    return os.open(name, flags | os.O_NOFOLLOW, 0o600, dir_fd=directory)


@pytest.fixture
def directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[int]:
    descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    monkeypatch.setattr(status, "open_leaf_at", _open_leaf)
    monkeypatch.setattr(
        status,
        "stat_leaf_at",
        lambda parent, name: os.stat(name, dir_fd=parent, follow_symlinks=False),
    )
    monkeypatch.setattr(
        status,
        "replace_leaf_at",
        lambda source, old, target, new: os.replace(old, new, src_dir_fd=source, dst_dir_fd=target),
    )
    monkeypatch.setattr(
        status, "remove_leaf_at", lambda parent, name: os.unlink(name, dir_fd=parent)
    )
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def _kernel(monkeypatch: pytest.MonkeyPatch, kernel: _Kernel) -> _Kernel:
    monkeypatch.setattr(status, "native_file_api", lambda: kernel)
    return kernel


def _write(tmp_path: Path, name: str, data: bytes, mode: int = 0o600) -> None:
    path = tmp_path / name
    path.write_bytes(data)
    path.chmod(mode)


def test_status_whose_custody_is_wrong_is_refused(tmp_path: Path, directory: int) -> None:
    _write(tmp_path, NAME, b"{}", mode=0o644)
    with pytest.raises(OSError, match="custody or data is invalid") as caught:
        status.read_status_bytes(directory, NAME, max_bytes=64)
    assert caught.value.errno == errno.EPERM
    assert not isinstance(caught.value, UnsafeInputFileError)


def test_no_lock_and_no_status_is_initial_absence(
    monkeypatch: pytest.MonkeyPatch, directory: int
) -> None:
    kernel = _kernel(monkeypatch, _Kernel())
    assert status.read_status_snapshot_bytes(directory, NAME, lock_name=LOCK, max_bytes=64) is None
    assert kernel.calls == []


def test_status_without_its_lock_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, directory: int
) -> None:
    _kernel(monkeypatch, _Kernel())
    _write(tmp_path, NAME, b"{}")
    with pytest.raises(OSError, match="exists without its required lock") as caught:
        status.read_status_snapshot_bytes(directory, NAME, lock_name=LOCK, max_bytes=64)
    assert caught.value.errno == errno.EPERM


def test_a_lock_created_by_a_concurrent_first_commit_is_used(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, directory: int
) -> None:
    kernel = _kernel(monkeypatch, _Kernel())
    _write(tmp_path, NAME, b'{"forwarded": 1}')
    opens: list[str] = []

    def writer_wins_between_opens(parent: int, name: str, **options: Any) -> int:
        opens.append(name)
        if len(opens) == 1:
            raise FileNotFoundError(errno.ENOENT, "lock not yet created", name)
        _write(tmp_path, LOCK, b"")
        return _open_leaf(parent, name, **options)

    monkeypatch.setattr(status, "open_leaf_at", writer_wins_between_opens)
    snapshot = status.read_status_snapshot_bytes(directory, NAME, lock_name=LOCK, max_bytes=64)
    assert snapshot == b'{"forwarded": 1}'
    assert opens == [LOCK, LOCK]
    assert kernel.calls == ["LockFileEx", "UnlockFileEx"]


def test_a_refused_shared_lock_releases_nothing_and_closes_the_lock(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, directory: int
) -> None:
    kernel = _kernel(monkeypatch, _Kernel(lock_result=0))
    _write(tmp_path, LOCK, b"")
    before = len(os.listdir("/proc/self/fd"))
    with pytest.raises(OSError, match="scripted lock refusal"):
        status.read_status_snapshot_bytes(directory, NAME, lock_name=LOCK, max_bytes=64)
    assert kernel.calls == ["LockFileEx"]
    assert len(os.listdir("/proc/self/fd")) == before


def test_an_unflushed_directory_after_the_rename_is_ambiguous(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, directory: int
) -> None:
    real_fsync = os.fsync

    def fail_on_directory(descriptor: int) -> None:
        if descriptor == directory:
            raise OSError(errno.EIO, "directory flush failed")
        real_fsync(descriptor)

    monkeypatch.setattr(os, "fsync", fail_on_directory)
    with pytest.raises(status.NativeStatusCommitAmbiguousError, match="durability is unconfirmed"):
        status.replace_status_bytes(directory, NAME, b'{"forwarded": 2}')
    assert (tmp_path / NAME).read_bytes() == b'{"forwarded": 2}'
    assert sorted(path.name for path in tmp_path.iterdir()) == [NAME]


def test_a_failed_write_closes_and_removes_only_its_temporary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, directory: int
) -> None:
    _write(tmp_path, NAME, b'{"forwarded": 1}')

    def full(descriptor: int, data: bytes) -> None:
        raise OSError(errno.ENOSPC, "device full")

    monkeypatch.setattr(status, "_write_all", full)
    before = len(os.listdir("/proc/self/fd"))
    with pytest.raises(OSError, match="device full"):
        status.replace_status_bytes(directory, NAME, b'{"forwarded": 2}')
    assert len(os.listdir("/proc/self/fd")) == before
    assert sorted(path.name for path in tmp_path.iterdir()) == [NAME]
    assert (tmp_path / NAME).read_bytes() == b'{"forwarded": 1}'
