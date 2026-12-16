# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — NT boundary defences against anomalous kernel answers
"""Drive the native file boundary's defensive checks with a scripted kernel.

A real Windows kernel does not return a null handle for a successful open, a
truncated directory record or a directory that changes identity under a held
handle, so the native custody tests cannot reach these refusals. Here the NT
syscall boundary is a scripted stand-in, while every byte layout, descriptor and
``os.fstat`` identity is real: the tests run the parser and the custody checks
exactly as shipped, on every platform.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import os
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Literal, cast

import pytest

from synapse_fleet import nt_file_ops

# Held directory descriptors come from os.open, which Windows does not allow on a directory.
pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX directory descriptors")

DIRECTORY_ATTRIBUTE = 0x10
NO_MORE_FILES = 0x80000006


def _record(name: bytes, *, next_offset: int = 0, size: int | None = None) -> bytes:
    """Return one FILE_NAMES_INFORMATION record: next offset, index, length, name."""
    length = len(name) if size is None else size
    return struct.pack("<III", next_offset, 0, length) + name


class _Kernel:
    """Answer the NT calls the boundary makes, from a script, through real descriptors."""

    def __init__(
        self,
        *,
        pages: list[tuple[bytes, int]] | None = None,
        reopen: int | None = None,
        case_flags: list[int] | None = None,
    ) -> None:
        self.pages = list(pages or [])
        self.reopen = reopen
        self.case_flags = list(case_flags or [])

    def handle(self, descriptor: int) -> int:
        return descriptor

    def check_status(self, status: int) -> None:
        if status:
            raise OSError(errno.EIO, f"scripted status {status:#x}")

    def check_boolean(self, result: int) -> None:
        if not result:
            raise OSError(errno.EIO, "scripted failure")

    def reopen_directory(self, descriptor: int, *, writable: bool = False) -> int:
        return os.dup(descriptor if self.reopen is None else self.reopen)

    def function(self, library: str, name: str) -> Any:
        return getattr(self, name)

    def GetFileInformationByHandleEx(self, handle: int, kind: int, tag: Any, size: int) -> int:
        tag._obj.FileAttributes = DIRECTORY_ATTRIBUTE
        return 1

    def NtQueryDirectoryFile(self, handle: int, *arguments: Any) -> int:
        status, buffer = arguments[3], arguments[4]
        if not self.pages:
            return NO_MORE_FILES
        payload, information = self.pages.pop(0)
        ctypes.memmove(buffer, payload, len(payload))
        status._obj.Information = information
        return 0

    def NtQueryInformationFile(self, handle: int, status: Any, flag: Any, *rest: Any) -> int:
        flag._obj.value = self.case_flags.pop(0)
        return 0

    def NtCreateFile(self, *arguments: Any) -> int:
        return 0


class _Clock:
    """A monotonic clock that advances only when the code under test sleeps."""

    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def directory(tmp_path: Path) -> Iterator[int]:
    descriptor = os.open(tmp_path, os.O_RDONLY)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def _install(monkeypatch: pytest.MonkeyPatch, kernel: _Kernel) -> None:
    monkeypatch.setattr(nt_file_ops, "native_file_api", lambda: kernel)


def _open_fds() -> int:
    return len(os.listdir("/proc/self/fd")) if Path("/proc/self/fd").is_dir() else 0


def test_a_scan_yields_real_names_and_stops_at_the_end(
    monkeypatch: pytest.MonkeyPatch, directory: int
) -> None:
    # Records are aligned: the second one starts at the next 8-byte boundary.
    first = _record(".".encode("utf-16le"), next_offset=16) + b"\0\0"
    second = _record("peer-α".encode("utf-16le"))
    page = first + second
    _install(monkeypatch, _Kernel(pages=[(page, len(page))]))
    before = _open_fds()
    assert list(nt_file_ops.directory_names_at(directory)) == ["peer-α"]
    assert _open_fds() == before


@pytest.mark.parametrize(
    ("payload", "information", "message"),
    [
        (b"", 0, "made no progress"),
        (b"\0" * 8, 8, "record is truncated"),
        (_record(b"abc"), 15, "name is truncated"),
        (_record(b"\x00\xd8"), 14, "not valid Unicode"),
        (_record(b"ab", next_offset=4), 14, "record offset is invalid"),
        (_record(b"ab", next_offset=14), 14, "record offset is invalid"),
    ],
    ids=["no-progress", "short-record", "odd-name", "lone-surrogate", "backward", "past-end"],
)
def test_a_scan_refuses_every_malformed_record(
    monkeypatch: pytest.MonkeyPatch,
    directory: int,
    payload: bytes,
    information: int,
    message: str,
) -> None:
    _install(monkeypatch, _Kernel(pages=[(payload, information)]))
    before = _open_fds()
    with pytest.raises(OSError, match=message):
        list(nt_file_ops.directory_names_at(directory))
    assert _open_fds() == before


def test_a_reopened_view_of_another_directory_is_refused_and_closed(
    monkeypatch: pytest.MonkeyPatch, directory: int, tmp_path: Path
) -> None:
    other = tmp_path / "other"
    other.mkdir()
    elsewhere = os.open(other, os.O_RDONLY)
    try:
        _install(monkeypatch, _Kernel(reopen=elsewhere))
        before = _open_fds()
        with pytest.raises(OSError, match="scan identity differs") as caught:
            nt_file_ops.directory_view(directory)
        assert caught.value.errno == errno.EIO
        assert _open_fds() == before
    finally:
        os.close(elsewhere)


def test_a_successful_open_without_a_handle_is_refused(
    monkeypatch: pytest.MonkeyPatch, directory: int
) -> None:
    _install(monkeypatch, _Kernel())
    monkeypatch.setattr(
        nt_file_ops, "owner_birth_descriptor", lambda **_: contextlib.nullcontext(None)
    )
    with pytest.raises(OSError, match="returned no object handle"):
        nt_file_ops.open_leaf_at(directory, "journal.jsonl", owner_only=False)


@pytest.mark.parametrize(
    ("kind", "target", "message"),
    [
        ("file", "directory", "must be a regular file"),
        ("directory", "file", "must be a directory"),
    ],
)
def test_an_opened_object_of_the_wrong_type_is_refused_and_closed(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    directory: int,
    kind: str,
    target: str,
    message: str,
) -> None:
    leaf = tmp_path / "leaf"
    if target == "directory":
        leaf.mkdir()
    else:
        leaf.write_bytes(b"{}")
    _install(monkeypatch, _Kernel())
    monkeypatch.setattr(nt_file_ops, "_open_relative", lambda *_, **__: os.open(leaf, os.O_RDONLY))
    before = _open_fds()
    with pytest.raises(OSError, match=message):
        nt_file_ops.open_leaf_at(
            directory,
            "leaf",
            kind=cast(Literal["file", "directory", "any"], kind),
            owner_only=False,
        )
    assert _open_fds() == before


def test_a_reader_waits_for_a_creator_to_enable_case_sensitivity(
    monkeypatch: pytest.MonkeyPatch, directory: int
) -> None:
    clock = _Clock()
    monkeypatch.setattr(nt_file_ops, "time", clock)
    _install(monkeypatch, _Kernel(case_flags=[0, 0, 0, 1]))
    nt_file_ops.require_case_sensitive_directory(directory)
    assert clock.now == pytest.approx(0.015)


def test_a_reader_refuses_a_directory_that_stays_case_insensitive(
    monkeypatch: pytest.MonkeyPatch, directory: int
) -> None:
    clock = _Clock()
    monkeypatch.setattr(nt_file_ops, "time", clock)
    _install(monkeypatch, _Kernel(case_flags=[0] * 202))
    with pytest.raises(OSError, match="requires case sensitivity") as caught:
        nt_file_ops.require_case_sensitive_directory(directory)
    assert caught.value.errno == errno.EPERM
    assert clock.now >= 1.0
