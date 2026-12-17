# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — durable claim-forward counter status
"""Accumulate claim-forward counters under a small atomic file lock."""

from __future__ import annotations

import json
import math
import os
import secrets
import stat
import time
from collections.abc import Callable, Mapping
from importlib import import_module
from pathlib import Path
from types import ModuleType
from typing import Any, cast

from synapse_fleet.journal_atomic import ensure_owner_directory, open_owner_directory_nofollow
from synapse_fleet.journal_codec import JournalIntegrityError

fcntl: ModuleType | None
try:
    fcntl = import_module("fcntl")
except ModuleNotFoundError:
    fcntl = None

FORWARD_STATUS_VERSION = 1
FORWARD_STATUS_NAME = "claim-forward-status.json"
_LOCK_NAME = ".claim-forward-status.lock"
_COUNTERS = ("forwarded", "granted", "denied", "failed", "retries", "deduplicated")

MAX_FORWARD_STATUS_BYTES = 65_536
"""Maximum encoded bytes accepted for one claim-forward counter status."""

MAX_FORWARD_COUNTER = (1 << 53) - 1
"""Largest counter represented exactly by interoperable JSON consumers."""


class ForwardStatusError(RuntimeError):
    """Claim-forward status is inaccessible, corrupt, or has an invalid schema."""


class ForwardStatusReplacedError(ForwardStatusError):
    """The held status inode was unlinked by an atomic replacement."""


_REPLACEMENT_ATTEMPTS = 8
"""Reads of one counter snapshot before a replacement is reported."""


class ForwardStatusCommitAmbiguousError(ForwardStatusError):
    """Status may have committed before durability or descriptor cleanup failed."""


class _DuplicateStatusField(ValueError):
    """Signal one repeated claim-forward status field."""


def _close_descriptor(
    descriptor: int,
    *,
    label: str,
    status_may_be_committed: bool = False,
) -> None:
    """Close one descriptor with stable post-commit ambiguity semantics."""
    try:
        os.close(descriptor)
    except OSError:
        if status_may_be_committed:
            raise ForwardStatusCommitAmbiguousError(
                f"{label} could not be closed; status may already be committed"
            ) from None
        raise ForwardStatusError(f"{label} could not be closed") from None


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build one JSON object while refusing duplicate field names."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateStatusField(key)
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    """Reject non-finite constants outside strict JSON."""
    raise ValueError(f"non-finite constant {value!r}")


def _validate_counters(value: object, label: str) -> dict[str, int]:
    """Normalize actual integer values before validating the exact counter mapping."""
    if not isinstance(value, dict):
        raise ForwardStatusError(f"{label} must be an object")
    counters = cast("dict[str, object]", value)
    if set(counters) != set(_COUNTERS):
        raise ForwardStatusError(f"{label} must contain exactly {', '.join(_COUNTERS)}")
    result: dict[str, int] = {}
    for name in _COUNTERS:
        raw = counters[name]
        integer = (
            int.__int__(cast(int, raw))
            if issubclass(type(raw), int) and type(raw) is not bool
            else None
        )
        if integer is None or integer < 0 or integer > MAX_FORWARD_COUNTER:
            raise ForwardStatusError(
                f"{label}.{name} must be a non-negative integer no greater than "
                f"{MAX_FORWARD_COUNTER}"
            )
        result[name] = integer
    return result


def _decode_status(raw: bytes) -> dict[str, Any]:
    """Decode the strict version-one status document."""
    try:
        document: object = json.loads(
            raw,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except _DuplicateStatusField as exc:
        raise ForwardStatusError(f"claim-forward status repeats field {str(exc)!r}") from None
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise ForwardStatusError("claim-forward status is not valid JSON") from None
    if not isinstance(document, dict):
        raise ForwardStatusError("claim-forward status must be an object")
    status = cast("dict[str, object]", document)
    if set(status) != {"version", "written_at", "counters"}:
        raise ForwardStatusError(
            "claim-forward status must contain version, written_at, and counters"
        )
    version = status["version"]
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise ForwardStatusError("unsupported claim-forward status version")
    written_at = status["written_at"]
    if (
        isinstance(written_at, bool)
        or not isinstance(written_at, (int, float))
        or not math.isfinite(written_at)
    ):
        raise ForwardStatusError("claim-forward status written_at must be finite")
    return {
        "version": FORWARD_STATUS_VERSION,
        "written_at": float(written_at),
        "counters": _validate_counters(status["counters"], "counters"),
    }


def _status_identity(metadata: os.stat_result) -> tuple[int, ...]:
    """Return metadata fields that must remain stable during a status read."""
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_uid,
        stat.S_IMODE(metadata.st_mode),
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _read_from_directory(directory_descriptor: int) -> dict[str, Any] | None:
    """Read strict status relative to one held owner-directory descriptor.

    A replacement that unlinks the held inode is tried again, up to
    ``_REPLACEMENT_ATTEMPTS``. Any other refusal stops at once.
    """
    if os.name == "nt":
        from synapse_fleet.claim_forward_status_windows import read_status_bytes

        try:
            raw = read_status_bytes(
                directory_descriptor, FORWARD_STATUS_NAME, max_bytes=MAX_FORWARD_STATUS_BYTES
            )
        except OSError:
            raise ForwardStatusError("native claim-forward status is unreadable") from None
        return None if raw is None else _decode_status(raw)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if not nofollow:
        raise ForwardStatusError("claim-forward status no-follow open is unavailable")
    flags = os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    error = ForwardStatusReplacedError("claim-forward status was replaced while it was being read")
    for _attempt in range(_REPLACEMENT_ATTEMPTS):
        descriptor = -1
        try:
            try:
                descriptor = os.open(FORWARD_STATUS_NAME, flags, dir_fd=directory_descriptor)
            except FileNotFoundError:
                return None
            except OSError:
                raise ForwardStatusError("claim-forward status is unavailable") from None
            try:
                metadata = os.fstat(descriptor)
                if not stat.S_ISREG(metadata.st_mode):
                    raise ForwardStatusError("claim-forward status must be a regular file")
                if metadata.st_nlink == 0:
                    raise ForwardStatusReplacedError(
                        "claim-forward status was replaced while it was being read"
                    )
                if metadata.st_nlink != 1:
                    found = metadata.st_nlink
                    raise ForwardStatusError(
                        f"claim-forward status must have exactly one link, found {found}"
                    )
                if hasattr(os, "geteuid") and metadata.st_uid != os.geteuid():
                    raise ForwardStatusError("claim-forward status has the wrong owner")
                mode = stat.S_IMODE(metadata.st_mode)
                if mode != 0o600:
                    raise ForwardStatusError(
                        f"claim-forward status mode must be 0600, got {mode:04o}"
                    )
                if metadata.st_size > MAX_FORWARD_STATUS_BYTES:
                    raise ForwardStatusError(
                        f"claim-forward status exceeds {MAX_FORWARD_STATUS_BYTES} bytes"
                    )
                chunks: list[bytes] = []
                total = 0
                while total <= MAX_FORWARD_STATUS_BYTES:
                    chunk = os.read(descriptor, MAX_FORWARD_STATUS_BYTES + 1 - total)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                raw = b"".join(chunks)
                if len(raw) > MAX_FORWARD_STATUS_BYTES:
                    raise ForwardStatusError(
                        f"claim-forward status exceeds {MAX_FORWARD_STATUS_BYTES} bytes"
                    )
                after = os.fstat(descriptor)
                if after.st_nlink == 0:
                    raise ForwardStatusReplacedError(
                        "claim-forward status was replaced while it was being read"
                    )
                if _status_identity(metadata) != _status_identity(after):
                    raise ForwardStatusError("claim-forward status changed while it was being read")
            except ForwardStatusReplacedError as exc:
                error = exc
                continue
            except ForwardStatusError:
                raise
            except OSError:
                raise ForwardStatusError("claim-forward status is unreadable") from None
            return _decode_status(raw)
        finally:
            if descriptor >= 0:
                closing, descriptor = descriptor, -1
                _close_descriptor(closing, label="claim-forward status")
    raise error


def _read_snapshot(path: Path) -> dict[str, Any] | None:
    """Read strict status with shared writer exclusion during descriptor custody."""
    try:
        directory_descriptor = open_owner_directory_nofollow(
            path.parent,
            label="claim-forward status directory",
            missing_ok=True,
        )
    except JournalIntegrityError:
        raise ForwardStatusError("claim-forward status directory is unavailable") from None
    if directory_descriptor is None:
        return None
    try:
        if os.name == "nt":
            from synapse_fleet.claim_forward_status_windows import read_status_snapshot_bytes

            try:
                raw = read_status_snapshot_bytes(
                    directory_descriptor,
                    FORWARD_STATUS_NAME,
                    lock_name=_LOCK_NAME,
                    max_bytes=MAX_FORWARD_STATUS_BYTES,
                )
            except OSError:
                raise ForwardStatusError(
                    "native claim-forward status snapshot is unavailable"
                ) from None
            return None if raw is None else _decode_status(raw)
        try:
            lock_descriptor = _open_lock(directory_descriptor, create=False)
        except FileNotFoundError:
            return _read_from_directory(directory_descriptor)
        except OSError:
            raise ForwardStatusError("claim-forward status snapshot lock is unavailable") from None
        acquired = False
        try:
            if fcntl is None:
                raise ForwardStatusError("claim-forward status snapshot locking is unavailable")
            fcntl.flock(lock_descriptor, fcntl.LOCK_SH)
            acquired = True
            return _read_from_directory(directory_descriptor)
        except OSError:
            raise ForwardStatusError("claim-forward status snapshot is unavailable") from None
        finally:
            closing_lock, lock_descriptor = lock_descriptor, -1
            _close_lock(closing_lock, acquired=acquired)
    finally:
        closing_directory, directory_descriptor = directory_descriptor, -1
        _close_descriptor(
            closing_directory,
            label="claim-forward status directory",
        )


def _open_lock(directory_descriptor: int, *, create: bool = True) -> int:
    """Open and verify the owner-only regular status lock without following links."""
    if os.name == "nt":
        from synapse_fleet.claim_forward_status_windows import open_status_lock

        return open_status_lock(directory_descriptor, _LOCK_NAME, create=create)
    flags = os.O_RDWR | getattr(os, "O_CLOEXEC", 0)
    if create:
        flags |= os.O_CREAT
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if not nofollow:
        raise ForwardStatusError("claim-forward status lock no-follow open is unavailable")
    descriptor = -1
    try:
        descriptor = os.open(
            _LOCK_NAME,
            flags | nofollow,
            0o600,
            dir_fd=directory_descriptor,
        )
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ForwardStatusError("claim-forward status lock must be a regular file")
        if metadata.st_nlink != 1:
            raise ForwardStatusError("claim-forward status lock must have one link")
        if hasattr(os, "geteuid") and metadata.st_uid != os.geteuid():
            raise ForwardStatusError("claim-forward status lock has the wrong owner")
        if create:
            os.fchmod(descriptor, 0o600)
        elif stat.S_IMODE(metadata.st_mode) != 0o600:
            raise ForwardStatusError("claim-forward status lock mode must be 0600")
        opened, descriptor = descriptor, -1
        return opened
    except BaseException:
        if descriptor >= 0:
            closing, descriptor = descriptor, -1
            os.close(closing)
        raise


def _close_lock(descriptor: int, *, acquired: bool, status_may_be_committed: bool = False) -> None:
    """Release custody while reporting ambiguity only after a possible commit."""
    if acquired:
        try:
            if os.name == "nt":
                from synapse_fleet.claim_forward_status_windows import release_status_lock

                release_status_lock(descriptor)
            else:
                locking = cast(ModuleType, fcntl)
                locking.flock(descriptor, locking.LOCK_UN)
        except OSError:
            pass
    _close_descriptor(
        descriptor,
        label="claim-forward status lock",
        status_may_be_committed=status_may_be_committed,
    )


def _sync_directory_descriptor(directory_descriptor: int) -> None:
    """Fsync the held directory containing the replaced status file."""
    os.fsync(directory_descriptor)


def _encode_status(document: Mapping[str, object]) -> bytes:
    """Encode one status while enforcing the reader's byte contract."""
    try:
        encoded = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()
    except (TypeError, ValueError, OverflowError):
        raise ForwardStatusError("claim-forward status cannot be encoded as JSON") from None
    if len(encoded) > MAX_FORWARD_STATUS_BYTES:
        raise ForwardStatusError(
            f"claim-forward status exceeds the {MAX_FORWARD_STATUS_BYTES}-byte safety bound"
        )
    return encoded


def _write_unlocked(
    directory_descriptor: int,
    document: Mapping[str, object],
) -> None:
    """Replace status relative to one held directory and sync that directory."""
    encoded = _encode_status(document)
    if os.name == "nt":
        from synapse_fleet.claim_forward_status_windows import (
            NativeStatusCommitAmbiguousError,
            replace_status_bytes,
        )

        try:
            replace_status_bytes(directory_descriptor, FORWARD_STATUS_NAME, encoded)
        except NativeStatusCommitAmbiguousError:
            raise ForwardStatusCommitAmbiguousError(
                "claim-forward status was replaced but directory durability is unconfirmed; "
                "do not retry blindly"
            ) from None
        return
    temporary = f".{FORWARD_STATUS_NAME}.{secrets.token_hex(16)}.tmp"
    descriptor = -1
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0),
            0o600,
            dir_fd=directory_descriptor,
        )
        os.fchmod(descriptor, 0o600)
        view = memoryview(encoded)
        written = 0
        while written < len(view):
            written += os.write(descriptor, view[written:])
        os.fsync(descriptor)
        closing, descriptor = descriptor, -1
        os.close(closing)
        os.replace(
            temporary,
            FORWARD_STATUS_NAME,
            src_dir_fd=directory_descriptor,
            dst_dir_fd=directory_descriptor,
        )
    except BaseException:
        if descriptor >= 0:
            closing, descriptor = descriptor, -1
            try:
                os.close(closing)
            except OSError:
                pass
        try:
            os.unlink(temporary, dir_fd=directory_descriptor)
        except FileNotFoundError:
            pass
        raise
    try:
        _sync_directory_descriptor(directory_descriptor)
    except OSError:
        raise ForwardStatusCommitAmbiguousError(
            "claim-forward status was replaced but directory durability is unconfirmed; "
            "do not retry blindly"
        ) from None


def read_forward_status(state_dir: str | Path) -> dict[str, Any] | None:
    """Read one strict counter snapshot without creating state or a lock.

    Parameters
    ----------
    state_dir : str | Path
        Local owner-controlled directory containing counter status.

    Returns
    -------
    dict[str, Any] | None
        Version, timestamp and six cumulative counters, or ``None`` before
        first use. Shared locking prevents a cooperating writer from replacing
        the file while the reader holds its validated descriptor.

    Raises
    ------
    ForwardStatusError
        Directory, lock or status custody fails, locking is unavailable, or
        encoded status is corrupt. Native status without its sibling lock
        is refused; existing standalone POSIX status remains readable.
    """
    return _read_snapshot(Path(state_dir) / FORWARD_STATUS_NAME)


def record_forward_metrics(
    state_dir: str | Path,
    delta: Mapping[str, object],
    *,
    clock: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Atomically add one invocation's metrics to durable counters.

    Parameters
    ----------
    state_dir : str | Path
        Fleet state directory shared with sync status.
    delta : Mapping[str, object]
        Exact six-counter invocation delta.
    clock : Callable[[], float], default=time.time
        UNIX timestamp source.

    Returns
    -------
    dict[str, Any]
        Newly persisted strict status document.

    Raises
    ------
    ForwardStatusCommitAmbiguousError
        Atomic replacement may have committed before synchronization or
        descriptor cleanup failed. The visible counters may already include
        the delta and must not be retried without reading the status.
    ForwardStatusError
        Input, state, locking, encoding, or pre-replacement persistence failed.
    """
    if fcntl is None and os.name != "nt":
        raise ForwardStatusError("claim-forward status locking is unavailable on this platform")
    increment = _validate_counters(dict(delta), "counter delta")
    written_at = clock()
    if type(written_at) is bool or not issubclass(type(written_at), (int, float)):
        raise ForwardStatusError("claim-forward status clock must be finite")
    try:
        timestamp = (
            float.__float__(written_at)
            if issubclass(type(written_at), float)
            else int.__float__(cast(int, written_at))
        )
    except (ValueError, OverflowError):
        raise ForwardStatusError("claim-forward status clock must be finite") from None
    if not math.isfinite(timestamp):
        raise ForwardStatusError("claim-forward status clock must be finite")
    _encode_status(
        {
            "version": FORWARD_STATUS_VERSION,
            "written_at": timestamp,
            "counters": increment,
        }
    )

    root = Path(state_dir)
    try:
        ensure_owner_directory(root, label="claim-forward status directory")
        directory_descriptor = cast(
            "int",
            open_owner_directory_nofollow(
                root,
                label="claim-forward status directory",
            ),
        )
    except (JournalIntegrityError, OSError):
        raise ForwardStatusError("claim-forward status directory is unavailable") from None
    lock_descriptor = -1
    lock_acquired = False
    status_may_be_committed = False
    try:
        try:
            lock_descriptor = _open_lock(directory_descriptor)
        except OSError:
            raise ForwardStatusError("claim-forward status directory is unavailable") from None
        try:
            if os.name == "nt":
                from synapse_fleet.claim_forward_status_windows import acquire_status_lock

                acquire_status_lock(lock_descriptor)
            else:
                locking = cast(ModuleType, fcntl)
                locking.flock(lock_descriptor, locking.LOCK_EX)
        except OSError:
            raise ForwardStatusError("claim-forward status lock is unavailable") from None
        lock_acquired = True
        existing = _read_from_directory(directory_descriptor)
        current = (
            {name: 0 for name in _COUNTERS}
            if existing is None
            else cast("dict[str, int]", existing["counters"])
        )
        counters = _validate_counters(
            {name: current[name] + increment[name] for name in _COUNTERS},
            "counters",
        )
        document: dict[str, Any] = {
            "version": FORWARD_STATUS_VERSION,
            "written_at": timestamp,
            "counters": counters,
        }
        try:
            _write_unlocked(directory_descriptor, document)
        except ForwardStatusCommitAmbiguousError:
            status_may_be_committed = True
            raise
        except OSError:
            raise ForwardStatusError("claim-forward status is unwritable") from None
        status_may_be_committed = True
        return document
    finally:
        try:
            if lock_descriptor >= 0:
                closing_lock, lock_descriptor = lock_descriptor, -1
                _close_lock(
                    closing_lock,
                    acquired=lock_acquired,
                    status_may_be_committed=status_may_be_committed,
                )
        finally:
            closing_directory, directory_descriptor = directory_descriptor, -1
            _close_descriptor(
                closing_directory,
                label="claim-forward status directory",
                status_may_be_committed=status_may_be_committed,
            )
