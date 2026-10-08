# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — held native process identities for isolated console signals
"""Observe bounded console clients without spawning a PowerShell or WMI process."""

from __future__ import annotations

import ctypes
import errno
import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any


class _ProcessEntry(ctypes.Structure):
    """Match the documented PROCESSENTRY32W layout on the actual Windows host."""

    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ProcessID", ctypes.c_uint32),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", ctypes.c_uint32),
        ("cntThreads", ctypes.c_uint32),
        ("th32ParentProcessID", ctypes.c_uint32),
        ("pcPriClassBase", ctypes.c_int32),
        ("dwFlags", ctypes.c_uint32),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


class _FileTime(ctypes.Structure):
    """Retain the two DWORDs of an exact native process creation timestamp."""

    _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]

    def ticks(self) -> int:
        """Return the original 100 ns count without rounding the identity."""
        return int(self.high) << 32 | int(self.low)


class NativeProcesses:
    """Own read-only handles for the clients of one admitted console."""

    def __init__(self) -> None:
        """Bind fixed Win32 ABIs only after selecting a real Windows host."""
        if os.name != "nt":
            raise OSError(errno.ENOTSUP, "native Windows process identities are unavailable")
        native: Any = ctypes
        self._native = native
        self._kernel = native.WinDLL("kernel32", use_last_error=True)
        if ctypes.sizeof(_ProcessEntry) != (568 if ctypes.sizeof(ctypes.c_void_p) == 8 else 556):
            raise OSError(errno.EINVAL, "native process entry layout is invalid")
        pointer, dword = ctypes.c_void_p, ctypes.c_uint32
        specs: dict[str, tuple[list[Any], Any]] = {
            "CreateToolhelp32Snapshot": ([dword, dword], pointer),
            "Process32FirstW": ([pointer, ctypes.POINTER(_ProcessEntry)], ctypes.c_int32),
            "Process32NextW": ([pointer, ctypes.POINTER(_ProcessEntry)], ctypes.c_int32),
            "OpenProcess": ([dword, ctypes.c_int32, dword], pointer),
            "GetProcessTimes": ([pointer, *[ctypes.POINTER(_FileTime)] * 4], ctypes.c_int32),
            "WaitForSingleObject": ([pointer, dword], dword),
            "CloseHandle": ([pointer], ctypes.c_int32),
        }
        for name, (arguments, result) in specs.items():
            function = getattr(self._kernel, name)
            function.argtypes, function.restype = arguments, result

    def _number(self, name: str, *arguments: object) -> int:
        """Validate a native numeric result before using an identity or verdict."""
        value: object = getattr(self._kernel, name)(*arguments)
        if not isinstance(value, int) or isinstance(value, bool):
            raise OSError(self._native.get_last_error(), "native process observation failed")
        return value

    def _close(self, handle: int) -> None:
        """Release exactly one owned query or snapshot handle."""
        if self._number("CloseHandle", handle) == 0:
            raise OSError(self._native.get_last_error(), "native process handle close failed")

    def _parents(self, targets: set[int]) -> dict[int, int]:
        """Capture only requested parent IDs from one finite process snapshot."""
        snapshot = self._number("CreateToolhelp32Snapshot", 2, 0)
        if snapshot == ctypes.c_void_p(-1).value:
            raise OSError(self._native.get_last_error(), "native process snapshot failed")
        try:
            entry = _ProcessEntry()
            entry.dwSize = ctypes.sizeof(entry)
            more = self._number("Process32FirstW", snapshot, ctypes.byref(entry))
            rows: dict[int, int] = {}
            count = 0
            while more:
                count += 1
                if count > 100_000:
                    raise OSError(errno.EOVERFLOW, "native process snapshot exceeded its bound")
                pid = int(entry.th32ProcessID)
                if pid in targets:
                    rows[pid] = int(entry.th32ParentProcessID)
                more = self._number("Process32NextW", snapshot, ctypes.byref(entry))
            if self._native.get_last_error() != 18 or set(rows) != targets:
                raise OSError(errno.ESRCH, "console process identity is unavailable")
            return rows
        finally:
            self._close(snapshot)

    @contextmanager
    def hold(self, pids: list[int]) -> Iterator[list[dict[str, object]]]:
        """Keep each observed process object until the console operation settles."""
        targets = set(pids)
        parents = self._parents(targets)
        handles: list[int] = []
        rows: list[dict[str, object]] = []
        try:
            for pid in pids:
                handle = self._number("OpenProcess", 0x00101000, False, pid)
                if handle == 0:
                    raise OSError(self._native.get_last_error(), "console process open failed")
                handles.append(handle)
                if self._number("WaitForSingleObject", handle, 0) != 258:
                    raise OSError(errno.ESRCH, "console process exited before admission")
                creation, exited, kernel, user = (_FileTime() for _ in range(4))
                if (
                    self._number(
                        "GetProcessTimes",
                        handle,
                        ctypes.byref(creation),
                        ctypes.byref(exited),
                        ctypes.byref(kernel),
                        ctypes.byref(user),
                    )
                    == 0
                ):
                    raise OSError(self._native.get_last_error(), "console process birth failed")
                ticks = creation.ticks()
                if ticks <= 0:
                    raise OSError(errno.EINVAL, "console process birth is invalid")
                birth = datetime.fromtimestamp(
                    (ticks - 116444736000000000) / 10_000_000, timezone.utc
                ).isoformat()
                rows.append(
                    {"pid": pid, "parent": parents[pid], "birth": birth, "birth_ticks": ticks}
                )
            if self._parents(targets) != parents:
                raise OSError(errno.ESRCH, "console process parents changed during admission")
            yield rows
        finally:
            first_error: OSError | None = None
            for handle in reversed(handles):
                try:
                    self._close(handle)
                except OSError as error:
                    first_error = first_error or error
            if first_error is not None:
                raise first_error


@contextmanager
def hold_process_identities(pids: list[int]) -> Iterator[list[dict[str, object]]]:
    """Validate the bounded console audience before opening native handles."""
    if (
        not pids
        or len(pids) > 16
        or len(set(pids)) != len(pids)
        or any(
            isinstance(pid, bool) or not isinstance(pid, int) or not 0 < pid <= 0xFFFFFFFF
            for pid in pids
        )
    ):
        raise ValueError("console audience requires one to sixteen unique positive Windows PIDs")
    with NativeProcesses().hold(pids) as rows:
        yield rows
