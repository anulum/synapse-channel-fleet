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


class ForwardStatusCommitAmbiguousError(ForwardStatusError):
    """Status replacement succeeded but directory durability is unconfirmed."""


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
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        if status_may_be_committed:
            raise ForwardStatusCommitAmbiguousError(
                f"{label} could not be closed: {reason}; status may already be committed"
            ) from None
        raise ForwardStatusError(f"{label} could not be closed: {reason}") from None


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
    """Return an exact non-negative counter mapping."""
    if not isinstance(value, dict):
        raise ForwardStatusError(f"{label} must be an object")
    counters = cast("dict[str, object]", value)
    if set(counters) != set(_COUNTERS):
        raise ForwardStatusError(f"{label} must contain exactly {', '.join(_COUNTERS)}")
    result: dict[str, int] = {}
    for name in _COUNTERS:
        raw = counters[name]
        if (
            isinstance(raw, bool)
            or not isinstance(raw, int)
            or raw < 0
            or raw > MAX_FORWARD_COUNTER
        ):
            raise ForwardStatusError(
                f"{label}.{name} must be a non-negative integer no greater than "
                f"{MAX_FORWARD_COUNTER}"
            )
        result[name] = raw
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
    """Read strict status relative to one held owner-directory descriptor."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if not nofollow:
        raise ForwardStatusError("claim-forward status no-follow open is unavailable")
    flags = os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = -1
    try:
        descriptor = os.open(FORWARD_STATUS_NAME, flags, dir_fd=directory_descriptor)
    except FileNotFoundError:
        return None
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise ForwardStatusError(f"claim-forward status is unavailable: {reason}") from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ForwardStatusError("claim-forward status must be a regular file")
        if metadata.st_nlink != 1:
            raise ForwardStatusError(
                f"claim-forward status must have exactly one link, found {metadata.st_nlink}"
            )
        if hasattr(os, "geteuid") and metadata.st_uid != os.geteuid():
            raise ForwardStatusError("claim-forward status has the wrong owner")
        mode = stat.S_IMODE(metadata.st_mode)
        if mode != 0o600:
            raise ForwardStatusError(f"claim-forward status mode must be 0600, got {mode:04o}")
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
        if _status_identity(metadata) != _status_identity(os.fstat(descriptor)):
            raise ForwardStatusError("claim-forward status changed while it was being read")
    except ForwardStatusError:
        raise
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise ForwardStatusError(f"claim-forward status is unreadable: {reason}") from None
    finally:
        _close_descriptor(descriptor, label="claim-forward status")
    return _decode_status(raw)


def _read_unlocked(path: Path) -> dict[str, Any] | None:
    """Read strict status without acquiring its sibling lock."""
    try:
        directory_descriptor = open_owner_directory_nofollow(
            path.parent,
            label="claim-forward status directory",
            missing_ok=True,
        )
    except JournalIntegrityError as exc:
        raise ForwardStatusError(str(exc)) from None
    if directory_descriptor is None:
        return None
    try:
        return _read_from_directory(directory_descriptor)
    finally:
        _close_descriptor(
            directory_descriptor,
            label="claim-forward status directory",
        )


def _open_lock(directory_descriptor: int) -> int:
    """Open and verify the owner-only regular status lock without following links."""
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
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
        os.fchmod(descriptor, 0o600)
        return descriptor
    except BaseException:
        if descriptor >= 0:
            os.close(descriptor)
        raise


def _close_lock(descriptor: int, *, acquired: bool) -> None:
    """Release one lock, using successful descriptor close as the fallback."""
    if acquired:
        locking = cast(ModuleType, fcntl)
        try:
            locking.flock(descriptor, locking.LOCK_UN)
        except OSError:
            pass
    try:
        os.close(descriptor)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        ambiguity = "; status may already be committed" if acquired else ""
        raise ForwardStatusError(
            f"claim-forward status lock could not be closed: {reason}{ambiguity}"
        ) from None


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
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        descriptor = -1
        os.replace(
            temporary,
            FORWARD_STATUS_NAME,
            src_dir_fd=directory_descriptor,
            dst_dir_fd=directory_descriptor,
        )
        temporary = ""
    except BaseException:
        if descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass
        try:
            os.unlink(temporary, dir_fd=directory_descriptor)
        except FileNotFoundError:
            pass
        raise
    try:
        _sync_directory_descriptor(directory_descriptor)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise ForwardStatusCommitAmbiguousError(
            "claim-forward status was replaced but directory durability is unconfirmed: "
            f"{reason}; do not retry blindly"
        ) from None


def read_forward_status(state_dir: str | Path) -> dict[str, Any] | None:
    """Return the latest strict counter status, or ``None`` before first use."""
    return _read_unlocked(Path(state_dir) / FORWARD_STATUS_NAME)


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
    clock : Callable[[], float]
        UNIX timestamp source.

    Returns
    -------
    dict[str, Any]
        Newly persisted strict status document.

    Raises
    ------
    ForwardStatusCommitAmbiguousError
        Atomic replacement succeeded but directory synchronization failed. The
        visible counters may already include the delta and must not be retried
        without reading the status.
    ForwardStatusError
        Input, state, locking, encoding, or pre-replacement persistence failed.
    """
    if fcntl is None:
        raise ForwardStatusError("claim-forward status locking is unavailable on this platform")
    increment = _validate_counters(dict(delta), "counter delta")
    written_at = clock()
    if isinstance(written_at, bool) or not isinstance(written_at, (int, float)):
        raise ForwardStatusError("claim-forward status clock must be finite")
    try:
        timestamp = float(written_at)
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
    directory_descriptor = -1
    try:
        ensure_owner_directory(root, label="claim-forward status directory")
        directory_descriptor = cast(
            "int",
            open_owner_directory_nofollow(
                root,
                label="claim-forward status directory",
            ),
        )
        lock_descriptor = _open_lock(directory_descriptor)
    except ForwardStatusError:
        _close_descriptor(
            directory_descriptor,
            label="claim-forward status directory",
        )
        raise
    except (JournalIntegrityError, OSError) as exc:
        if directory_descriptor >= 0:
            _close_descriptor(
                directory_descriptor,
                label="claim-forward status directory",
            )
        reason = (exc.strerror or type(exc).__name__) if isinstance(exc, OSError) else str(exc)
        raise ForwardStatusError(
            f"claim-forward status directory is unavailable: {reason}"
        ) from None
    lock_acquired = False
    status_may_be_committed = False
    try:
        try:
            fcntl.flock(lock_descriptor, fcntl.LOCK_EX)
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise ForwardStatusError(
                f"claim-forward status lock is unavailable: {reason}"
            ) from None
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
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise ForwardStatusError(f"claim-forward status is unwritable: {reason}") from None
        status_may_be_committed = True
        return document
    finally:
        try:
            _close_lock(lock_descriptor, acquired=lock_acquired)
        finally:
            _close_descriptor(
                directory_descriptor,
                label="claim-forward status directory",
                status_may_be_committed=status_may_be_committed,
            )
