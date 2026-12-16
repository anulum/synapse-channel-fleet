# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — native filesystem syscall boundary
"""Bind native NT APIs lazily and transfer raw handles into owned CRT descriptors."""

from __future__ import annotations

import ctypes
import errno
import os
from functools import lru_cache
from importlib import import_module
from typing import Any, NoReturn

from synapse_fleet.nt_file_types import FileIdDescriptor, FileIdInfo, IoStatusBlock


class NtFileApi:
    """Own explicitly typed private DLL instances for one native process.

    This boundary uses ``Any`` only for ctypes foreign functions. Callers own
    every returned descriptor; a failed CRT conversion always closes the raw
    kernel handle. Linux imports do not load a Windows library.
    """

    _native: Any
    _crt: Any
    _libraries: dict[str, Any]

    def __init__(self) -> None:
        """Load and prototype native APIs, refusing unsupported platforms.

        Raises
        ------
        OSError
            If native Windows APIs are unavailable.
        """
        if os.name != "nt":
            raise OSError(errno.ENOTSUP, "native Windows filesystem is unavailable")
        native: Any = ctypes
        self._native = native
        self._crt = import_module("msvcrt")
        self._libraries = {
            "kernel": native.WinDLL("kernel32", use_last_error=True),
            "nt": native.WinDLL("ntdll", use_last_error=True),
            "security": native.WinDLL("advapi32", use_last_error=True),
        }
        pointer = ctypes.c_void_p
        unsigned = ctypes.c_uint32
        byte = ctypes.c_uint8
        definitions: dict[str, dict[str, tuple[list[Any], Any]]] = {
            "kernel": {
                "CreateFileW": (
                    [ctypes.c_wchar_p, unsigned, unsigned, pointer, unsigned, unsigned, pointer],
                    pointer,
                ),
                "CloseHandle": ([pointer], ctypes.c_int32),
                "LockFileEx": (
                    [pointer, unsigned, unsigned, unsigned, unsigned, pointer],
                    ctypes.c_int32,
                ),
                "UnlockFileEx": (
                    [pointer, unsigned, unsigned, unsigned, pointer],
                    ctypes.c_int32,
                ),
                "OpenFileById": (
                    [pointer, pointer, unsigned, unsigned, pointer, unsigned],
                    pointer,
                ),
                "LocalFree": ([pointer], pointer),
                "GetFinalPathNameByHandleW": (
                    [pointer, ctypes.c_wchar_p, unsigned, unsigned],
                    unsigned,
                ),
                "GetFileInformationByHandleEx": (
                    [pointer, ctypes.c_int32, pointer, unsigned],
                    ctypes.c_int32,
                ),
            },
            "nt": {
                "NtCreateFile": (
                    [
                        pointer,
                        unsigned,
                        pointer,
                        pointer,
                        pointer,
                        unsigned,
                        unsigned,
                        unsigned,
                        unsigned,
                        pointer,
                        unsigned,
                    ],
                    ctypes.c_int32,
                ),
                "NtSetInformationFile": (
                    [pointer, pointer, pointer, unsigned, ctypes.c_int32],
                    ctypes.c_int32,
                ),
                "NtQueryInformationFile": (
                    [pointer, pointer, pointer, unsigned, ctypes.c_int32],
                    ctypes.c_int32,
                ),
                "NtQueryDirectoryFile": (
                    [
                        pointer,
                        pointer,
                        pointer,
                        pointer,
                        pointer,
                        pointer,
                        unsigned,
                        ctypes.c_int32,
                        byte,
                        pointer,
                        byte,
                    ],
                    ctypes.c_int32,
                ),
                "RtlNtStatusToDosError": ([ctypes.c_int32], unsigned),
            },
            "security": {
                "ConvertStringSecurityDescriptorToSecurityDescriptorW": (
                    [ctypes.c_wchar_p, unsigned, pointer, pointer],
                    ctypes.c_int32,
                ),
                "GetSecurityInfo": (
                    [
                        pointer,
                        ctypes.c_int32,
                        unsigned,
                        pointer,
                        pointer,
                        pointer,
                        pointer,
                        pointer,
                    ],
                    unsigned,
                ),
                "ConvertSidToStringSidW": ([pointer, pointer], ctypes.c_int32),
                "GetAce": ([pointer, unsigned, pointer], ctypes.c_int32),
                "SetKernelObjectSecurity": ([pointer, unsigned, pointer], ctypes.c_int32),
            },
        }
        for library, functions in definitions.items():
            for name, (arguments, result) in functions.items():
                function = getattr(self._libraries[library], name)
                function.argtypes = arguments
                function.restype = result

    def function(self, library: str, name: str) -> Any:
        """Return one privately prototyped foreign function."""
        return getattr(self._libraries[library], name)

    def check_status(self, status: int) -> None:
        """Translate a failed NTSTATUS into its actual Windows OS error."""
        if status < 0:
            code = int(self.function("nt", "RtlNtStatusToDosError")(status))
            raise self._native.WinError(code)

    def check_boolean(self, result: object) -> None:
        """Raise the captured Windows error when a BOOL operation failed."""
        if not result:
            self.raise_last_error()

    def raise_last_error(self) -> NoReturn:
        """Raise the captured Windows error of the operation that just failed."""
        raise self._native.WinError(self._native.get_last_error())

    def check_windows_error(self, code: int) -> None:
        """Raise an explicit Win32 error code returned by a security API."""
        if code:
            raise self._native.WinError(code)

    def handle(self, descriptor: int) -> int:
        """Resolve a live CRT descriptor to its held kernel handle."""
        return int(self._crt.get_osfhandle(descriptor))

    def take_handle(self, handle: int, *, writable: bool) -> int:
        """Transfer a raw handle, closing it if CRT registration fails."""
        try:
            flags = (os.O_RDWR if writable else os.O_RDONLY) | int(getattr(os, "O_BINARY", 0))
            descriptor = int(self._crt.open_osfhandle(handle, flags))
        except BaseException:
            self.function("kernel", "CloseHandle")(handle)
            raise
        try:
            os.set_inheritable(descriptor, False)
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

    def reopen_directory(self, descriptor: int, *, writable: bool) -> int:
        """Reopen the exact held object's ID on its own volume without a path."""
        identity = FileIdInfo()
        self.check_boolean(
            self.function("kernel", "GetFileInformationByHandleEx")(
                self.handle(descriptor),
                18,
                ctypes.byref(identity),
                ctypes.sizeof(identity),
            )
        )
        selected = FileIdDescriptor()
        selected.Size = ctypes.sizeof(selected)
        selected.Type = 2
        selected.Id.ExtendedFileId[:] = identity.FileId[:]
        handle = self.function("kernel", "OpenFileById")(
            self.handle(descriptor),
            ctypes.byref(selected),
            0xC0000000 if writable else 0x80000000,
            3,
            None,
            0x02200000,
        )
        if handle is None or handle == ctypes.c_void_p(-1).value:
            self.raise_last_error()
        return self.take_handle(int(handle), writable=writable)

    def set_information(self, descriptor: int, information: Any, kind: int) -> None:
        """Set a typed NT record on the held object without a path lookup."""
        status = IoStatusBlock()
        outcome = int(
            self.function("nt", "NtSetInformationFile")(
                self.handle(descriptor),
                ctypes.byref(status),
                ctypes.byref(information),
                ctypes.sizeof(information),
                kind,
            )
        )
        self.check_status(outcome)

    def free(self, pointer: object) -> None:
        """Release a security API allocation through LocalFree."""
        self.function("kernel", "LocalFree")(pointer)


@lru_cache(maxsize=1)
def native_file_api() -> NtFileApi:
    """Return this process's lazy native syscall boundary."""
    return NtFileApi()
