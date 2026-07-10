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
import tempfile
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, cast

FORWARD_STATUS_VERSION = 1
FORWARD_STATUS_NAME = "claim-forward-status.json"
_LOCK_NAME = ".claim-forward-status.lock"
_COUNTERS = ("forwarded", "granted", "denied", "failed", "retries", "deduplicated")


class ForwardStatusError(RuntimeError):
    """Claim-forward status is inaccessible, corrupt, or has an invalid schema."""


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
        if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
            raise ForwardStatusError(f"{label}.{name} must be a non-negative integer")
        result[name] = raw
    return result


def _decode_status(raw: bytes) -> dict[str, Any]:
    """Decode the strict version-one status document."""
    try:
        document: object = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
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
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise ForwardStatusError(f"claim-forward status is unreadable: {reason}") from None
    return _decode_status(raw)


def _sync_directory(path: Path) -> None:
    """Fsync the directory containing a replaced status file."""
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_unlocked(path: Path, document: Mapping[str, object]) -> None:
    """Atomically replace one owner-only status and sync its directory."""
    encoded = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
        _sync_directory(path.parent)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        temporary.unlink(missing_ok=True)
        raise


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
    """
    root = Path(state_dir)
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock_descriptor = os.open(root / _LOCK_NAME, os.O_RDWR | os.O_CREAT, 0o600)
        os.fchmod(lock_descriptor, 0o600)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise ForwardStatusError(
            f"claim-forward status directory is unavailable: {reason}"
        ) from None
    try:
        fcntl.flock(lock_descriptor, fcntl.LOCK_EX)
        path = root / FORWARD_STATUS_NAME
        existing = _read_unlocked(path)
        current = (
            {name: 0 for name in _COUNTERS}
            if existing is None
            else cast("dict[str, int]", existing["counters"])
        )
        increment = _validate_counters(dict(delta), "counter delta")
        written_at = clock()
        if (
            isinstance(written_at, bool)
            or not isinstance(written_at, (int, float))
            or not math.isfinite(written_at)
        ):
            raise ForwardStatusError("claim-forward status clock must be finite")
        counters = {name: current[name] + increment[name] for name in _COUNTERS}
        document: dict[str, Any] = {
            "version": FORWARD_STATUS_VERSION,
            "written_at": float(written_at),
            "counters": counters,
        }
        try:
            _write_unlocked(path, document)
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            raise ForwardStatusError(f"claim-forward status is unwritable: {reason}") from None
        return document
    finally:
        try:
            fcntl.flock(lock_descriptor, fcntl.LOCK_UN)
        finally:
            os.close(lock_descriptor)
