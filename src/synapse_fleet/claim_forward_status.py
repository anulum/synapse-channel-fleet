# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — durable claim-forward counter status
"""Accumulate claim-forward counters under a small atomic file lock."""

from __future__ import annotations

import fcntl
import json
import math
import os
import stat
import tempfile
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, cast

from synapse_fleet.journal_atomic import ensure_owner_directory, open_owner_directory_nofollow
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.safe_input_files import (
    UnsafeInputFileError,
    read_owner_only_file_nofollow,
)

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
        os.stat(path.name, dir_fd=directory_descriptor, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise ForwardStatusError(f"claim-forward status is unreadable: {reason}") from None
    finally:
        os.close(directory_descriptor)
    try:
        raw = read_owner_only_file_nofollow(
            path,
            label="claim-forward status",
            max_bytes=MAX_FORWARD_STATUS_BYTES,
            expected_posix_mode=0o600,
            require_single_link=True,
        )
    except UnsafeInputFileError as exc:
        raise ForwardStatusError(str(exc)) from None
    return _decode_status(raw)


def _open_lock(root: Path) -> int:
    """Open and verify the owner-only regular status lock without following links."""
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if not nofollow:
        raise ForwardStatusError("claim-forward status lock no-follow open is unavailable")
    descriptor = -1
    try:
        descriptor = os.open(root / _LOCK_NAME, flags | nofollow, 0o600)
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
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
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


def _sync_directory(path: Path) -> None:
    """Fsync the directory containing a replaced status file."""
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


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


def _write_unlocked(path: Path, document: Mapping[str, object]) -> None:
    """Atomically replace one owner-only status and sync its directory."""
    encoded = _encode_status(document)
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        temporary.unlink(missing_ok=True)
        raise
    try:
        _sync_directory(path.parent)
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
    try:
        ensure_owner_directory(root, label="claim-forward status directory")
        lock_descriptor = _open_lock(root)
    except (JournalIntegrityError, OSError) as exc:
        reason = (exc.strerror or type(exc).__name__) if isinstance(exc, OSError) else str(exc)
        raise ForwardStatusError(
            f"claim-forward status directory is unavailable: {reason}"
        ) from None
    lock_acquired = False
    try:
        try:
            fcntl.flock(lock_descriptor, fcntl.LOCK_EX)
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise ForwardStatusError(
                f"claim-forward status lock is unavailable: {reason}"
            ) from None
        lock_acquired = True
        path = root / FORWARD_STATUS_NAME
        existing = _read_unlocked(path)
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
            _write_unlocked(path, document)
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise ForwardStatusError(f"claim-forward status is unwritable: {reason}") from None
        return document
    finally:
        _close_lock(lock_descriptor, acquired=lock_acquired)
