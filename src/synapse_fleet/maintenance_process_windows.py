# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — read-only native process observation
"""Observe an exact Windows PID without requesting process mutation rights."""

from __future__ import annotations

import ctypes
import errno
import os
from typing import Protocol, cast


class _WindowsCtypes(Protocol):
    """Type the two ctypes attributes exposed only by the Windows runtime."""

    def WinDLL(self, name: str, *, use_last_error: bool) -> ctypes.CDLL:
        """Load a library with thread-local native error capture."""
        ...

    def get_last_error(self) -> int:
        """Read the calling thread's last captured Windows error."""
        ...


def process_alive(pid: int) -> bool | None:
    """Observe whether an exact process handle has become signalled.

    Parameters
    ----------
    pid : int
        Positive Windows DWORD process identifier.

    Returns
    -------
    bool | None
        True while the kernel process is running, False after exit or when
        absent, and None when access or an API failure prevents observation.
        This observation does not establish executable identity or ownership.

    Raises
    ------
    ValueError
        The PID is boolean, nonpositive or outside the Windows DWORD range.
    OSError
        Native Windows process APIs are unavailable.
    """
    if isinstance(pid, bool) or not isinstance(pid, int) or not 0 < pid <= 0xFFFFFFFF:
        raise ValueError("process id must be a positive Windows DWORD")
    if os.name != "nt":
        raise OSError(errno.ENOTSUP, "native Windows process observation is unavailable")
    native = cast("_WindowsCtypes", ctypes)
    kernel = native.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int32, ctypes.c_uint32]
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel.WaitForSingleObject.restype = ctypes.c_uint32
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel.CloseHandle.restype = ctypes.c_int32
    handle = kernel.OpenProcess(0x00100000, False, pid)
    if not handle:
        return False if native.get_last_error() == 87 else None
    state: bool | None = None
    try:
        result = int(kernel.WaitForSingleObject(handle, 0))
        if result in (0, 258):
            state = result == 258
    finally:
        if not kernel.CloseHandle(handle):
            state = None
    return state
