# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — owner-only custody against anomalous security descriptors
"""Hold the native owner and DACL proof to every refusal, from real ACL bytes.

The Windows security APIs are a scripted stand-in that hands back pointers into
real ACL memory built here, byte for byte in the NT layout, and names each SID
by its address. The parser, the ACE bounds checks and Core's owner-only policy
then run exactly as shipped, on every platform. A real kernel does not return an
empty SID string or an ACE outside its ACL, so only this way can those refusals run.
"""

from __future__ import annotations

import ctypes
import struct
from typing import Any

import pytest

from synapse_fleet import nt_file_security

OWNER = "S-1-5-21-1000"
FULL_ACCESS = 0x001F01FF


def _ace(ace_type: int, mask: int, *, size: int = 20) -> bytes:
    """Return one ACE: type, flags, size, mask, then padding where the SID sits."""
    return struct.pack("<BBHI", ace_type, 0, size, mask) + b"\0" * (size - 8)


class _Security:
    """Answer the security calls from real ACL memory and a SID-by-address table."""

    def __init__(
        self,
        *,
        owner: str | None = OWNER,
        aces: list[tuple[bytes, str]] | None = None,
        acl_size: int | None = None,
        ace_shift: int = 0,
    ) -> None:
        self.names: dict[int, str] = {}
        self.owner = ctypes.create_string_buffer(16) if owner is not None else None
        if self.owner is not None and owner is not None:
            self.names[ctypes.addressof(self.owner)] = owner
        self.acl: Any = None
        self.ace_addresses: list[int] = []
        if aces is not None:
            body = b"".join(raw for raw, _ in aces)
            size = 8 + len(body) if acl_size is None else acl_size
            self.acl = ctypes.create_string_buffer(
                struct.pack("<BBHHH", 2, 0, size, len(aces), 0) + body
            )
            address = ctypes.addressof(self.acl) + 8
            for raw, sid in aces:
                self.ace_addresses.append(address + ace_shift)
                self.names[address + 8] = sid
                address += len(raw)

    def function(self, library: str, name: str) -> Any:
        return getattr(self, name)

    def handle(self, descriptor: int) -> int:
        return descriptor

    def check_windows_error(self, code: int) -> None:
        assert code == 0

    def check_boolean(self, result: int) -> None:
        assert result

    def free(self, pointer: Any) -> None:
        return None

    def GetSecurityInfo(
        self,
        handle: int,
        kind: int,
        info: int,
        owner: Any,
        group: None,
        dacl: Any,
        sacl: None,
        security: Any,
    ) -> int:
        owner._obj.value = None if self.owner is None else ctypes.addressof(self.owner)
        dacl._obj.value = None if self.acl is None else ctypes.addressof(self.acl)
        return 0

    def GetAce(self, dacl: Any, index: int, pointer: Any) -> int:
        pointer._obj.value = self.ace_addresses[index]
        return 1

    def ConvertSidToStringSidW(self, pointer: Any, encoded: Any) -> int:
        address = pointer.value if isinstance(pointer, ctypes.c_void_p) else int(pointer)
        encoded._obj.value = "" if address is None else self.names.get(address, "")
        return 1


def _install(monkeypatch: pytest.MonkeyPatch, security: _Security) -> None:
    monkeypatch.setattr(nt_file_security, "native_file_api", lambda: security)
    monkeypatch.setattr(nt_file_security, "current_sid", lambda: OWNER)


def test_an_owner_only_dacl_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, _Security(aces=[(_ace(0, FULL_ACCESS), OWNER)]))
    nt_file_security.assert_owner_only_descriptor(3)


@pytest.mark.parametrize(
    ("security", "message"),
    [
        (_Security(owner="", aces=[]), "owner identity is empty"),
        (_Security(owner="S-1-5-21-2000", aces=[]), "not owned by the effective user"),
        (_Security(owner=None, aces=[]), "not owned by the effective user"),
        (_Security(aces=None), "no restrictive DACL"),
        (_Security(aces=[], acl_size=4), "DACL is invalid"),
        (
            _Security(aces=[(_ace(0, FULL_ACCESS), OWNER)], ace_shift=4096),
            "DACL entry is invalid",
        ),
        (_Security(aces=[(_ace(2, FULL_ACCESS), OWNER)]), "grant type is unsupported"),
        (_Security(aces=[(_ace(0, FULL_ACCESS, size=12), OWNER)]), "grant type is unsupported"),
        (
            _Security(aces=[(_ace(0, FULL_ACCESS), OWNER), (_ace(0, 0x120089), "S-1-1-0")]),
            "grants access to another user",
        ),
    ],
    ids=[
        "empty-owner-sid",
        "foreign-owner",
        "no-owner",
        "no-dacl",
        "short-acl",
        "ace-outside-acl",
        "audit-ace",
        "short-ace",
        "everyone-read",
    ],
)
def test_every_unsafe_descriptor_is_refused(
    monkeypatch: pytest.MonkeyPatch, security: _Security, message: str
) -> None:
    _install(monkeypatch, security)
    with pytest.raises(OSError, match=message):
        nt_file_security.assert_owner_only_descriptor(3)
