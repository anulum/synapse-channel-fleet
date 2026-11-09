# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — exclusive custody of one object's attachment staging
"""Give one transfer exclusive custody of an object's attachment staging.

An object's staging is shared by name: ``<scope>/<digest>.part`` and its record.
Two transfers of the same object, from one source hub or from two, must not use it
at once, or one could replace the bytes the other has already verified before it
imports or writes them. A transfer therefore holds an exclusive kernel lock on
``<digest>.lock`` beside the staging from preparation to cleanup.

The lock is non-blocking: while one transfer holds it, a second transfer of the
same object, in this process or another, is refused at once. The kernel releases
the lock when its holder closes it or exits, even after a crash, so a stale lock
never blocks a rerun. The lock file is kept, because removing it while another
process may open it would split the lock in two.
"""

from __future__ import annotations

import contextlib
import os
from collections.abc import Iterator
from importlib import import_module
from pathlib import Path
from types import ModuleType

fcntl: ModuleType | None
try:
    fcntl = import_module("fcntl")
except ModuleNotFoundError:  # Windows: the native branch below takes the lock.
    fcntl = None


class StagingBusyError(RuntimeError):
    """Another transfer of the same object holds its staging."""


@contextlib.contextmanager
def staging_custody(lock_path: Path) -> Iterator[None]:
    """Hold the exclusive lock of one object's staging for the ``with`` block.

    Parameters
    ----------
    lock_path : pathlib.Path
        ``<digest>.lock`` in the object's existing owner-only staging directory.

    Yields
    ------
    None
        While the lock is held.

    Raises
    ------
    StagingBusyError
        When another transfer of the object holds the lock.
    OSError
        When the lock file cannot be opened (a symbolic link is never followed).
    """
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(lock_path, flags, 0o600)
    try:
        _lock_exclusive(descriptor)
    except OSError:
        os.close(descriptor)
        raise StagingBusyError(
            "another transfer of this object is running; retry when it has finished"
        ) from None
    try:
        yield
    finally:
        os.close(descriptor)


def _lock_exclusive(descriptor: int) -> None:
    """Take the non-blocking exclusive lock, or raise ``OSError`` when it is held."""
    if fcntl is not None:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return
    msvcrt = import_module("msvcrt")  # Windows only; measured on the Windows lane
    msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
