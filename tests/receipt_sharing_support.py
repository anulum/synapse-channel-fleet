# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual parent reader sharing and custody
"""Hold a real read-only parent handle and qualify its kernel release."""

from __future__ import annotations

import ctypes
import errno
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


def _native_kernel() -> ctypes.CDLL:
    """Bind native handle operations without replacing any filesystem function."""
    loader = getattr(ctypes, "WinDLL", None)
    assert callable(loader)
    kernel = loader("kernel32", use_last_error=True)
    assert isinstance(kernel, ctypes.CDLL)
    kernel.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    kernel.CreateFileW.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel.CloseHandle.restype = ctypes.c_int32
    kernel.GetHandleInformation.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    kernel.GetHandleInformation.restype = ctypes.c_int32
    return kernel


@contextmanager
def held_parent_reader(path: Path) -> Iterator[dict[str, object]]:
    """Hold a Windows read-sharing handle or a POSIX shared advisory directory lock.

    Parameters
    ----------
    path : Path
        Existing private fixture directory whose custody remains with the caller.

    Yields
    ------
    dict[str, object]
        Actual platform, sharing policy and release proof populated at context exit.
    """
    proof: dict[str, object] = {"platform": os.name, "closed": False}
    if os.name == "nt":
        kernel = _native_kernel()
        last_error = getattr(ctypes, "get_last_error", None)
        error_factory = getattr(ctypes, "WinError", None)
        assert callable(last_error) and callable(error_factory)
        handle = kernel.CreateFileW(str(path), 0x80000000, 1, None, 3, 0x02000000, None)
        if handle is None or handle == ctypes.c_void_p(-1).value:
            error = error_factory(last_error())
            assert isinstance(error, OSError)
            raise error
        assert isinstance(handle, int)
        proof["sharing_policy"] = "FILE_SHARE_READ only"
        try:
            yield proof
        finally:
            assert kernel.CloseHandle(handle)
            flags = ctypes.c_uint32()
            assert not kernel.GetHandleInformation(handle, ctypes.byref(flags))
            assert last_error() == 6
            proof.update(closed=True, closure_kernel_error=6)
        return
    import fcntl

    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        fcntl.flock(descriptor, fcntl.LOCK_SH)
        proof["sharing_policy"] = "POSIX advisory shared lock"
        yield proof
    finally:
        os.close(descriptor)
        try:
            os.fstat(descriptor)
        except OSError as error:
            assert error.errno == errno.EBADF
            proof.update(closed=True, closure_kernel_error=error.errno)
        else:
            raise AssertionError("released parent descriptor remained valid")
