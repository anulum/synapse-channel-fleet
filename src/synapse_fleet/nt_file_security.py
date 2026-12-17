# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — held-handle journal SID and DACL custody
"""Create private NT objects at birth and validate their held security records."""

from __future__ import annotations

import ctypes
import errno
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from synapse_fleet.nt_file_api import native_file_api
from synapse_fleet.nt_file_types import AceHeader, AclHeader


def current_sid() -> str:
    """Resolve the current process identity through the admitted public Core API."""
    from synapse_channel.federation_api.security import (
        current_user_key,
    )

    identity = current_user_key()
    if identity.kind != "windows_sid":
        raise OSError(errno.ENOTSUP, "native journal owner identity is unavailable")
    return str(identity.value)


@contextmanager
def owner_birth_descriptor(*, directory: bool = False) -> Iterator[ctypes.c_void_p]:
    """Hold an explicit owner/SYSTEM protected DACL for object creation.

    Unlike post-creation chmod or ACL tools, NtCreateFile receives this
    descriptor in its creation operation. A new object is never briefly
    accessible under a parent directory's inherited broad permissions.
    Directory grants also inherit to ordinary child files and directories,
    so Core and SQLite creators retain the same owner-only floor at birth.
    """
    sid = current_sid()
    api = native_file_api()
    descriptor = ctypes.c_void_p()
    convert = api.function("security", "ConvertStringSecurityDescriptorToSecurityDescriptorW")
    inheritance = "OICI" if directory else ""
    api.check_boolean(
        convert(
            f"O:{sid}D:P(A;{inheritance};FA;;;{sid})(A;{inheritance};FA;;;SY)",
            1,
            ctypes.byref(descriptor),
            None,
        )
    )
    try:
        yield descriptor
    finally:
        api.free(descriptor)


def _sid_string(pointer: ctypes.c_void_p) -> str:
    """Convert one SID inside a held security allocation without leaking it."""
    api = native_file_api()
    encoded = ctypes.c_wchar_p()
    api.check_boolean(
        api.function("security", "ConvertSidToStringSidW")(
            pointer,
            ctypes.byref(encoded),
        )
    )
    try:
        if not encoded.value:
            raise OSError(errno.EPERM, "native journal owner identity is empty")
        return encoded.value
    finally:
        api.free(encoded)


def assert_owner_only_descriptor(descriptor: int) -> None:
    """Prove effective ownership and the public Core ACL floor on a held object.

    File data and custody use the same NT handle. Journal ownership is the
    actual process SID, matching the POSIX effective-owner rule. Only simple
    allow/deny ACEs are accepted; unrecognised grant forms fail closed rather
    than being silently omitted from the Core policy input.

    Parameters
    ----------
    descriptor : int
        A descriptor whose NT handle holds the object.

    Raises
    ------
    OSError
        If custody cannot be established, or a security API fails.
    """
    api = native_file_api()
    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    security = ctypes.c_void_p()
    code = int(
        api.function("security", "GetSecurityInfo")(
            api.handle(descriptor),
            1,
            0x5,
            ctypes.byref(owner),
            None,
            ctypes.byref(dacl),
            None,
            ctypes.byref(security),
        )
    )
    api.check_windows_error(code)
    try:
        sid = current_sid()
        if not owner.value or _sid_string(owner) != sid:
            raise OSError(errno.EPERM, "native journal is not owned by the effective user")
        if not dacl.value:
            raise OSError(errno.EPERM, "native journal has no restrictive DACL")
        header = ctypes.cast(dacl, ctypes.POINTER(AclHeader)).contents
        if header.AclSize < ctypes.sizeof(AclHeader):
            raise OSError(errno.EPERM, "native journal DACL is invalid")
        from synapse_channel.federation_api.security import (
            SecurePathError,
            WindowsAce,
            evaluate_windows_owner_only_policy,
        )

        aces: list[WindowsAce] = []
        start = int(dacl.value)
        end = start + header.AclSize
        for index in range(header.AceCount):
            pointer = ctypes.c_void_p()
            api.check_boolean(
                api.function("security", "GetAce")(
                    dacl,
                    index,
                    ctypes.byref(pointer),
                )
            )
            if pointer.value is None or not start <= pointer.value <= end - 8:
                raise OSError(errno.EPERM, "native journal DACL entry is invalid")
            address = int(pointer.value)
            entry = AceHeader.from_address(address)
            if entry.AceSize < 16 or address + entry.AceSize > end or entry.AceType not in {0, 1}:
                raise OSError(errno.EPERM, "native journal DACL grant type is unsupported")
            mask = ctypes.c_uint32.from_address(address + 4).value
            entry_sid = _sid_string(ctypes.c_void_p(address + 8))
            aces.append(WindowsAce(ace_type=entry.AceType, mask=mask, sid=entry_sid))
        try:
            evaluate_windows_owner_only_policy(
                path=Path("<held journal object>"),
                purpose="native journal",
                owner_sid=sid,
                current_sid=sid,
                dacl_present=True,
                aces=tuple(aces),
            )
        except SecurePathError:
            raise OSError(errno.EPERM, "native journal grants access to another user") from None
    finally:
        api.free(security)
