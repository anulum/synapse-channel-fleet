# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — native handle custody when the CRT or a security API refuses
"""Prove a raw handle or descriptor is closed on every failed transfer.

``NtFileApi`` loads Windows libraries in its constructor, so the boundary is
built without it and given a scripted CRT and kernel. Descriptors are real, so
the tests observe the actual close of each one on every platform.
"""

from __future__ import annotations

import errno
import os
from pathlib import Path
from typing import Any

import pytest

from synapse_fleet.nt_file_api import NtFileApi

# Held directory descriptors come from os.open, which Windows does not allow on a directory.
pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX directory descriptors")


class _Native:
    @staticmethod
    def WinError(code: int) -> OSError:
        return OSError(code, f"Windows error {code}")


class _Crt:
    def __init__(self, descriptor: int | None) -> None:
        self.descriptor = descriptor

    def open_osfhandle(self, handle: int, flags: int) -> int:
        if self.descriptor is None:
            raise OSError(errno.EMFILE, "no descriptor slot")
        return self.descriptor


def _boundary(crt: _Crt, closed: list[int]) -> NtFileApi:
    api = object.__new__(NtFileApi)

    def function(library: str, name: str) -> Any:
        assert (library, name) == ("kernel", "CloseHandle")
        return closed.append

    # The constructor would load Windows libraries; the instance gets scripted ones.
    vars(api).update(_native=_Native(), _crt=crt, function=function)
    return api


def test_an_explicit_security_error_is_raised_and_success_is_silent() -> None:
    api = _boundary(_Crt(None), [])
    api.check_windows_error(0)
    with pytest.raises(OSError, match="Windows error 5"):
        api.check_windows_error(5)


def test_a_refused_crt_transfer_closes_the_raw_handle() -> None:
    closed: list[int] = []
    api = _boundary(_Crt(None), closed)
    with pytest.raises(OSError, match="no descriptor slot"):
        api.take_handle(0x1234, writable=False)
    assert closed == [0x1234]


def test_a_descriptor_that_cannot_be_made_private_is_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    descriptor = os.open(tmp_path, os.O_RDONLY)
    closed: list[int] = []
    api = _boundary(_Crt(descriptor), closed)

    def refuse(fd: int, inheritable: bool) -> None:
        raise OSError(errno.EBADF, "inheritance flag refused")

    monkeypatch.setattr(os, "set_inheritable", refuse)
    with pytest.raises(OSError, match="inheritance flag refused"):
        api.take_handle(0x5678, writable=True)
    assert closed == []
    with pytest.raises(OSError) as gone:
        os.fstat(descriptor)
    assert gone.value.errno == errno.EBADF
