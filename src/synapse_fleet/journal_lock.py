# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — non-stale state-directory writer lock
"""Hold one kernel-backed exclusive writer lease for the daemon lifetime."""

from __future__ import annotations

import errno
import fcntl
import json
import os
import stat
import time
from pathlib import Path
from types import TracebackType
from typing import Literal

from synapse_fleet.journal_codec import JournalIntegrityError


class JournalLockError(JournalIntegrityError):
    """Another live process owns the state directory or the lock is unusable."""


class StateDirectoryLock:
    """Exclusive advisory lock for one Fleet state directory.

    The persistent file contains diagnostic metadata only. Kernel flock state
    is authoritative and disappears automatically on process exit or SIGKILL,
    so stale metadata can never strand the directory.

    Parameters
    ----------
    state_dir : str | Path
        Fleet state directory.
    owner : str
        Operator-facing daemon or maintenance identity.
    """

    def __init__(self, state_dir: str | Path, owner: str) -> None:
        """Retain the lock path and owner without acquiring it.

        Parameters
        ----------
        state_dir : str | Path
            Fleet state directory.
        owner : str
            Non-empty identity written to diagnostic metadata.

        Raises
        ------
        ValueError
            If owner is empty.
        """
        if not owner.strip():
            raise ValueError("journal lock owner must not be empty")
        self._path = Path(state_dir) / ".synapse-fleet.writer.lock"
        self._owner = owner.strip()
        self._descriptor: int | None = None

    @property
    def path(self) -> Path:
        """Return the persistent lock-file path.

        Returns
        -------
        Path
            Diagnostic file whose kernel lock controls ownership.
        """
        return self._path

    def __enter__(self) -> StateDirectoryLock:
        """Acquire the exclusive non-blocking writer lock.

        Returns
        -------
        StateDirectoryLock
            This acquired lock.

        Raises
        ------
        JournalLockError
            If the lock file is inaccessible or another process owns it.
        """
        if self._descriptor is not None:
            raise JournalLockError(f"state-directory lock is already held by {self._owner!r}")
        descriptor = -1
        try:
            nofollow = getattr(os, "O_NOFOLLOW", 0)
            if not nofollow:
                raise OSError(errno.ENOTSUP, "no-follow writer-lock open is unavailable")
            flags = (
                os.O_RDWR
                | os.O_CREAT
                | nofollow
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            descriptor = os.open(self._path, flags, 0o600)
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                raise OSError(errno.EINVAL, "writer lock must be a regular file")
            if metadata.st_nlink != 1:
                raise OSError(
                    errno.EMLINK,
                    f"writer lock must have exactly one link, found {metadata.st_nlink}",
                )
            if not hasattr(os, "geteuid") or metadata.st_uid != os.geteuid():
                raise OSError(errno.EPERM, "writer lock is not owned by the effective user")
            os.fchmod(descriptor, 0o600)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                detail = self._current_metadata(descriptor)
                raise JournalLockError(
                    "state directory already has a live writer" + (f": {detail}" if detail else "")
                ) from exc
            payload = json.dumps(
                {
                    "owner": self._owner,
                    "pid": os.getpid(),
                    "acquired_at": time.time(),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            os.ftruncate(descriptor, 0)
            os.lseek(descriptor, 0, os.SEEK_SET)
            written = os.write(descriptor, payload)
            if written != len(payload):
                raise OSError(f"short lock metadata write: {written}/{len(payload)}")
            os.fsync(descriptor)
        except JournalLockError:
            os.close(descriptor)
            raise
        except OSError as exc:
            if descriptor >= 0:
                os.close(descriptor)
            raise JournalLockError(f"cannot acquire state-directory writer lock: {exc}") from exc
        self._descriptor = descriptor
        return self

    @staticmethod
    def _current_metadata(descriptor: int) -> str:
        """Return bounded lock metadata from the already-validated descriptor."""
        try:
            os.lseek(descriptor, 0, os.SEEK_SET)
            return os.read(descriptor, 201)[:200].decode("utf-8", errors="replace")
        except OSError:
            return ""

    def __exit__(
        self,
        exception_type: type[BaseException] | None,
        exception: BaseException | None,
        traceback: TracebackType | None,
    ) -> Literal[False]:
        """Release the kernel lock and close its descriptor.

        Parameters
        ----------
        exception_type : type[BaseException] | None
            Exception type leaving the protected block.
        exception : BaseException | None
            Exception instance leaving the protected block.
        traceback : TracebackType | None
            Exception traceback leaving the protected block.

        Returns
        -------
        bool
            Always false so exceptions propagate.
        """
        descriptor = self._descriptor
        self._descriptor = None
        if descriptor is not None:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)
        return False
