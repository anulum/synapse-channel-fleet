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
import hashlib
import json
import os
import secrets
import socket
import stat
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from importlib import import_module
from pathlib import Path
from types import ModuleType, TracebackType
from typing import Literal, cast

from synapse_fleet.journal_atomic import open_owner_subdirectory_nofollow
from synapse_fleet.journal_codec import JournalIntegrityError

fcntl: ModuleType | None
try:
    fcntl = import_module("fcntl")
except ModuleNotFoundError:
    fcntl = None


class JournalLockError(JournalIntegrityError):
    """Another live process owns the state directory or the lock is unusable."""


class StateRootDetached(JournalLockError):
    """The configured state path no longer names the leased directory."""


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
        self._root = Path(os.path.abspath(state_dir))
        self._path = self._root / ".synapse-fleet.writer.lock"
        self._owner = owner.strip()
        self._descriptor: int | None = None
        self._root_descriptor: int | None = None
        self._parent_descriptor: int | None = None
        self._identity_socket: socket.socket | None = None
        self._parent_identity: tuple[int, int] | None = None
        self._root_identity: tuple[int, int] | None = None
        self._generation: str | None = None
        self._detached = False
        self._closing = False
        self._borrowed = 0
        self._condition = threading.Condition()

    @property
    def generation(self) -> str | None:
        """Return the active lease's correlation marker, when acquired."""
        return self._generation

    @property
    def root_identity(self) -> tuple[int, int] | None:
        """Return the retained device and inode pair, when acquired."""
        return self._root_identity

    @staticmethod
    def _identity(descriptor: int) -> tuple[int, int]:
        """Return a directory descriptor's stable filesystem identity."""
        metadata = os.fstat(descriptor)
        return metadata.st_dev, metadata.st_ino

    @staticmethod
    def _open_parent(path: Path) -> int:
        """Traverse every configured parent component without following links."""
        if os.name == "nt":
            from synapse_fleet.journal_windows import open_directory

            return open_directory(path, owner_only=False)
        flags = (
            os.O_RDONLY
            | os.O_DIRECTORY
            | os.O_NOFOLLOW
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        descriptor = os.open(path.anchor, flags)
        try:
            for component in path.parts[1:]:
                child = os.open(component, flags, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = child
            return descriptor
        except BaseException:
            os.close(descriptor)
            raise

    def _check_attached(self) -> None:
        """Latch any configured-path detachment before another protected step."""
        if self._detached:
            raise StateRootDetached("state root is detached")
        if self._root_descriptor is None or self._parent_identity is None:
            raise JournalLockError("state-directory writer lease is not active")
        parent = -1
        root = -1
        try:
            parent = self._open_parent(self._root.parent)
            if self._identity(parent) != self._parent_identity:
                raise StateRootDetached("state root parent is detached")
            opened = open_owner_subdirectory_nofollow(
                parent, self._root.name, label="Fleet state directory"
            )
            if opened is None:  # pragma: no cover - missing_ok is false
                raise AssertionError("required Fleet state directory was not opened")
            root = opened
            if self._identity(root) != self._root_identity:
                raise StateRootDetached("state root is detached")
        except (OSError, JournalIntegrityError) as exc:
            self._detached = True
            if isinstance(exc, StateRootDetached):
                raise
            raise StateRootDetached("state root is detached") from None
        finally:
            if root >= 0:
                os.close(root)
            if parent >= 0:
                os.close(parent)

    def check_attached(self) -> None:
        """Require that the configured root still names this live lease."""
        with self._condition:
            if self._closing:
                raise JournalLockError("state-directory writer lease is closing")
            self._check_attached()

    @contextmanager
    def borrow_root(self) -> Iterator[int]:
        """Yield a duplicate of the pinned root for one protected operation."""
        with self._condition:
            if self._closing:
                raise JournalLockError("state-directory writer lease is closing")
            self._check_attached()
            if self._root_descriptor is None:  # pragma: no cover - checked above
                raise AssertionError("required leased root descriptor is absent")
            descriptor = os.dup(self._root_descriptor)
            self._borrowed += 1
        try:
            yield descriptor
        finally:
            try:
                os.close(descriptor)
            finally:
                with self._condition:
                    self._borrowed -= 1
                    self._condition.notify_all()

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
        if os.name == "nt":
            from synapse_fleet.journal_lock_windows import acquire_native_writer

            if self._descriptor is not None:
                raise JournalLockError("state-directory lock is already held")
            try:
                descriptors = acquire_native_writer(self._root, self._owner)
            except OSError:
                raise JournalLockError(
                    "cannot acquire native state-directory writer lock"
                ) from None
            try:
                parent_identity = self._identity(descriptors.parent)
                root_identity = self._identity(descriptors.root)
                generation = secrets.token_hex(16)
            except BaseException:
                for descriptor in (descriptors.lock, descriptors.root, descriptors.parent):
                    os.close(descriptor)
                raise
            self._parent_descriptor = descriptors.parent
            self._root_descriptor = descriptors.root
            self._descriptor = descriptors.lock
            self._parent_identity = parent_identity
            self._root_identity = root_identity
            self._generation = generation
            return self
        if fcntl is None:
            raise JournalLockError("state-directory locking is unavailable on this platform")
        if self._descriptor is not None:
            raise JournalLockError(f"state-directory lock is already held by {self._owner!r}")
        descriptor = -1
        parent = -1
        root = -1
        identity_socket: socket.socket | None = None
        try:
            nofollow = os.O_NOFOLLOW
            flags = (
                os.O_RDWR
                | os.O_CREAT
                | nofollow
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            identity_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            identity_socket.set_inheritable(False)
            identity = f"{os.geteuid()}\0{self._root}".encode()
            name = "\0synapse-fleet-writer:" + hashlib.sha256(identity).hexdigest()
            try:
                identity_socket.bind(name)
            except OSError as exc:
                if exc.errno == errno.EADDRINUSE:
                    raise JournalLockError("state directory already has a live writer") from exc
                # Other bind errors require a kernel resource or socket-policy failure.
                raise
            parent = self._open_parent(self._root.parent)
            opened = open_owner_subdirectory_nofollow(
                parent, self._root.name, label="Fleet state directory"
            )
            if opened is None:  # pragma: no cover - missing_ok is false
                raise AssertionError("required Fleet state directory was not opened")
            root = opened
            parent_identity = self._identity(parent)
            root_identity = self._identity(root)
            descriptor = os.open(self._path.name, flags, 0o600, dir_fd=root)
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
            check_parent = self._open_parent(self._root.parent)
            try:
                check_root = open_owner_subdirectory_nofollow(
                    check_parent, self._root.name, label="Fleet state directory"
                )
                if check_root is None:  # pragma: no cover - missing_ok is false
                    raise AssertionError("required Fleet state directory was not opened")
                try:
                    if (
                        self._identity(check_parent) != parent_identity
                        or self._identity(check_root) != root_identity
                    ):
                        # A different process must replace the root within this admission window.
                        raise StateRootDetached("state root changed during writer admission")
                finally:
                    os.close(check_root)
            finally:
                os.close(check_parent)
            self._parent_descriptor = parent
            self._root_descriptor = root
            self._identity_socket = identity_socket
            self._parent_identity = parent_identity
            self._root_identity = root_identity
            self._generation = secrets.token_hex(16)
            parent = -1
            root = -1
            identity_socket = None
        except JournalLockError:
            if descriptor >= 0:
                os.close(descriptor)
            raise
        except (OSError, JournalIntegrityError):
            if descriptor >= 0:
                os.close(descriptor)
            raise JournalLockError("cannot acquire state-directory writer lock") from None
        finally:
            if root >= 0:
                os.close(root)
            if parent >= 0:
                os.close(parent)
            if identity_socket is not None:
                identity_socket.close()
        self._descriptor = descriptor
        return self

    @staticmethod
    def _current_metadata(descriptor: int) -> str:
        """Return bounded lock metadata from the already-validated descriptor."""
        try:
            os.lseek(descriptor, 0, os.SEEK_SET)
            return os.read(descriptor, 201)[:200].decode("utf-8", errors="replace")
        except OSError:
            # This validated live lock FD needs an external I/O fault to fail a read.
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
        with self._condition:
            self._closing = True
            while self._borrowed:
                self._condition.wait()
        descriptor = self._descriptor
        self._descriptor = None
        try:
            if descriptor is not None:
                try:
                    if os.name != "nt":
                        locking = cast(ModuleType, fcntl)
                        locking.flock(descriptor, locking.LOCK_UN)
                finally:
                    os.close(descriptor)
        finally:
            if self._root_descriptor is not None:
                os.close(self._root_descriptor)
            if self._parent_descriptor is not None:
                os.close(self._parent_descriptor)
            if self._identity_socket is not None:
                self._identity_socket.close()
            self._root_descriptor = None
            self._parent_descriptor = None
            self._identity_socket = None
            self._parent_identity = None
            self._root_identity = None
            self._generation = None
            self._closing = False
            self._detached = False
        return False
