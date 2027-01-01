# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — claim-forward status tests
"""Prove strict cumulative counters and owner-only atomic persistence."""

import json
import os
import stat
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import NoReturn, cast

import pytest

from forward_kernel_support import counter_kernel_refusal
from synapse_fleet import claim_forward_status
from synapse_fleet.claim_forward_status import (
    FORWARD_STATUS_NAME,
    MAX_FORWARD_COUNTER,
    MAX_FORWARD_STATUS_BYTES,
    ForwardStatusError,
    read_forward_status,
    record_forward_metrics,
)
from synapse_fleet.journal_atomic import open_owner_directory_nofollow

ZERO = {
    "forwarded": 0,
    "granted": 0,
    "denied": 0,
    "failed": 0,
    "retries": 0,
    "deduplicated": 0,
}


def test_status_is_absent_before_first_forward(tmp_path: Path) -> None:
    """Treat an absent snapshot or state directory as an empty forwarding history."""
    assert read_forward_status(tmp_path) is None
    assert read_forward_status(tmp_path / "missing") is None


def test_metrics_accumulate_atomically_in_owner_only_status(tmp_path: Path) -> None:
    """Accumulate deltas without leaving temporary files or exposing status and lock bytes."""
    first_delta = {**ZERO, "forwarded": 1, "granted": 1, "retries": 2}
    second_delta = {**ZERO, "forwarded": 1, "denied": 1, "deduplicated": 3}

    first = record_forward_metrics(tmp_path, first_delta, clock=lambda: 10.0)
    second = record_forward_metrics(tmp_path, second_delta, clock=lambda: 20.0)

    assert first["counters"] == first_delta
    assert second == {
        "version": 1,
        "written_at": 20.0,
        "counters": {
            "forwarded": 2,
            "granted": 1,
            "denied": 1,
            "failed": 0,
            "retries": 2,
            "deduplicated": 3,
        },
    }
    assert read_forward_status(tmp_path) == second
    status_path = tmp_path / FORWARD_STATUS_NAME
    assert stat.S_IMODE(status_path.stat().st_mode) == 0o600
    assert list(tmp_path.glob(f".{FORWARD_STATUS_NAME}.*")) == []
    assert stat.S_IMODE((tmp_path / ".claim-forward-status.lock").stat().st_mode) == 0o600


def test_existing_state_directory_is_tightened_to_owner_only(tmp_path: Path) -> None:
    """Restrict an existing POSIX state directory before persisting forwarding counters."""
    tmp_path.chmod(0o755)

    record_forward_metrics(tmp_path, ZERO)

    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700


def test_reader_refuses_symlink_duplicate_fields_and_oversized_status(tmp_path: Path) -> None:
    """Reject redirected, multiply linked, ambiguous, and oversized counter snapshots."""
    target = tmp_path / "target.json"
    target.write_text(
        json.dumps({"version": 1, "written_at": 1.0, "counters": ZERO}),
        encoding="utf-8",
    )
    status = tmp_path / FORWARD_STATUS_NAME
    status.symlink_to(target)
    with pytest.raises(ForwardStatusError, match="unavailable"):
        read_forward_status(tmp_path)

    status.unlink()
    target.chmod(0o600)
    os.link(target, status)
    with pytest.raises(ForwardStatusError, match="exactly one link"):
        read_forward_status(tmp_path)

    status.unlink()
    status.write_text(
        '{"version":1,"version":1,"written_at":1,"counters":' + json.dumps(ZERO) + "}",
        encoding="utf-8",
    )
    status.chmod(0o600)
    with pytest.raises(ForwardStatusError, match="repeats field 'version'"):
        read_forward_status(tmp_path)

    status.write_bytes(b" " * (MAX_FORWARD_STATUS_BYTES + 1))
    with pytest.raises(ForwardStatusError, match="exceeds"):
        read_forward_status(tmp_path)


def test_lock_symlink_is_refused_without_changing_its_target(tmp_path: Path) -> None:
    """Refuse a redirected lock while preserving the target's contents and permissions."""
    victim = tmp_path / "victim.txt"
    victim.write_text("preserve", encoding="utf-8")
    victim.chmod(0o644)
    (tmp_path / ".claim-forward-status.lock").symlink_to(victim)

    with pytest.raises(ForwardStatusError, match="directory is unavailable"):
        record_forward_metrics(tmp_path, ZERO)

    assert victim.read_text(encoding="utf-8") == "preserve"
    assert stat.S_IMODE(victim.stat().st_mode) == 0o644


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"version": 1},
        {"version": 2, "written_at": 1.0, "counters": ZERO},
        {"version": True, "written_at": 1.0, "counters": ZERO},
        {"version": 1, "written_at": float("nan"), "counters": ZERO},
        {"version": 1, "written_at": True, "counters": ZERO},
        {"version": 1, "written_at": 10**400, "counters": ZERO},
        {"version": 1, "written_at": 1.0, "counters": []},
        {"version": 1, "written_at": 1.0, "counters": {**ZERO, "extra": 1}},
        {"version": 1, "written_at": 1.0, "counters": {**ZERO, "failed": True}},
        {"version": 1, "written_at": 1.0, "counters": {**ZERO, "failed": -1}},
    ],
)
def test_corrupt_or_unknown_status_schema_fails_closed(tmp_path: Path, document: object) -> None:
    """Reject counter documents outside the supported schema instead of reporting metrics."""
    path = tmp_path / FORWARD_STATUS_NAME
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(ForwardStatusError):
        read_forward_status(tmp_path)


@pytest.mark.parametrize("raw", [b"{", b"\xff"])
def test_invalid_status_json_fails_closed(tmp_path: Path, raw: bytes) -> None:
    """Report invalid JSON or UTF-8 as a bounded forwarding-status refusal."""
    path = tmp_path / FORWARD_STATUS_NAME
    path.write_bytes(raw)
    path.chmod(0o600)
    with pytest.raises(ForwardStatusError, match="not valid JSON"):
        read_forward_status(tmp_path)


def test_unreadable_status_path_fails_closed(tmp_path: Path) -> None:
    """Reject a directory occupying the status filename before attempting JSON decoding."""
    (tmp_path / FORWARD_STATUS_NAME).mkdir()
    with pytest.raises(ForwardStatusError, match="regular file"):
        read_forward_status(tmp_path)


def test_reader_requires_platform_nofollow_support(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refuse snapshot reads when the host cannot guarantee a no-follow lock open."""
    record_forward_metrics(tmp_path, ZERO)
    monkeypatch.delattr(os, "O_NOFOLLOW")

    with pytest.raises(ForwardStatusError, match="status lock no-follow open is unavailable"):
        read_forward_status(tmp_path)


def test_standalone_reader_requires_platform_nofollow_support(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refuse direct status reads from a held directory when O_NOFOLLOW is absent."""
    status = tmp_path / FORWARD_STATUS_NAME
    encoded = (
        json.dumps({"version": 1, "written_at": 1.0, "counters": ZERO}, sort_keys=True) + "\n"
    ).encode()
    status.write_bytes(encoded)
    status.chmod(0o600)
    tmp_path.chmod(0o700)
    directory = open_owner_directory_nofollow(tmp_path, label="claim-forward status directory")
    assert directory is not None
    try:
        monkeypatch.delattr(os, "O_NOFOLLOW")
        with pytest.raises(
            ForwardStatusError, match="^claim-forward status no-follow open is unavailable$"
        ):
            claim_forward_status._read_from_directory(directory)
    finally:
        os.close(directory)
    assert status.read_bytes() == encoded


def test_reader_refuses_existing_lock_when_posix_locking_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refuse locked POSIX snapshots when the fcntl module is unavailable."""
    expected = record_forward_metrics(tmp_path, ZERO, clock=lambda: 1.0)
    monkeypatch.setattr(claim_forward_status, "fcntl", None)

    with pytest.raises(
        ForwardStatusError, match="^claim-forward status snapshot locking is unavailable$"
    ):
        read_forward_status(tmp_path)

    monkeypatch.undo()
    assert read_forward_status(tmp_path) == expected


def test_lock_requires_platform_nofollow_support(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refuse writes when no-follow locking is unavailable on the host."""
    monkeypatch.delattr(os, "O_NOFOLLOW")

    with pytest.raises(ForwardStatusError, match="no-follow open is unavailable"):
        record_forward_metrics(tmp_path, ZERO)


@pytest.mark.parametrize("existing_status", [False, True])
def test_lock_acquisition_failure_is_a_stable_precommit_error(
    tmp_path: Path, existing_status: bool
) -> None:
    """Real kernel lock refusal preserves either initial absence or existing counters.

    Parameters
    ----------
    tmp_path : Path
        Disposable counter state for the denied public writer.
    existing_status : bool
        Qualify the first invocation and an existing counter generation.
    """
    from forward_kernel_support import counter_kernel_refusal

    expected = (
        record_forward_metrics(tmp_path, {**ZERO, "forwarded": 3}, clock=lambda: 1.0)
        if existing_status
        else None
    )
    proof = counter_kernel_refusal(tmp_path, "writer-lock")
    assert proof["refusal"] == "claim-forward status lock is unavailable"
    assert proof["descriptor_custody_preserved"] is True
    assert read_forward_status(tmp_path) == expected
    if not existing_status:
        assert not (tmp_path / FORWARD_STATUS_NAME).exists()
    recovered = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1}, clock=lambda: 3.0)
    assert recovered["counters"]["forwarded"] == (4 if existing_status else 1)


@pytest.mark.parametrize("phase", ["reader-lock-open", "reader-lock"])
def test_snapshot_lock_failures_keep_counters_and_recover(tmp_path: Path, phase: str) -> None:
    """A real lock-open or shared-lock syscall denial preserves the saved generation.

    Parameters
    ----------
    tmp_path : Path
        Disposable owner-only counter state with an existing generation.
    phase : str
        Actual snapshot lock-open or shared-lock kernel refusal.
    """
    from forward_kernel_support import counter_kernel_refusal

    expected = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 3}, clock=lambda: 1.0)
    proof = counter_kernel_refusal(tmp_path, phase)
    assert proof["descriptor_custody_preserved"] is True
    assert proof["visible_status"] == expected
    assert read_forward_status(tmp_path) == expected
    recovered = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 2}, clock=lambda: 3.0)
    assert recovered["counters"]["forwarded"] == 5


def test_unlock_failure_uses_descriptor_close_and_does_not_false_fail(tmp_path: Path) -> None:
    """An actual denied unlock still releases custody through successful close.

    Parameters
    ----------
    tmp_path : Path
        Disposable state for two updates and live-process close fallback proof.
    """
    from forward_kernel_support import counter_kernel_refusal

    proof = counter_kernel_refusal(tmp_path, "unlock")
    assert proof["refusal"] is None
    assert proof["close_released_lock_in_live_process"] is True
    assert proof["descriptor_custody_preserved"] is True
    assert read_forward_status(tmp_path) == proof["visible_status"]
    recovered = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1}, clock=lambda: 3.0)
    assert recovered["counters"]["forwarded"] == 3


def test_lock_close_failure_is_stable_and_commit_ambiguous(tmp_path: Path) -> None:
    """A real failed lock close after replacement reports typed ambiguity."""
    from forward_close_support import counter_close_refusal

    record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1}, clock=lambda: 1.0)
    proof = counter_close_refusal(tmp_path, "lock-write")
    assert proof["error_type"] == "ForwardStatusCommitAmbiguousError"
    assert "status may already be committed" in str(proof["refusal"])
    assert read_forward_status(tmp_path) == proof["visible_status"]
    assert record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1})["counters"]["forwarded"] == 3


def test_status_file_close_failure_is_stable_after_completed_read(tmp_path: Path) -> None:
    """A real failed status close preserves bytes, metadata and cumulative counts."""
    from forward_close_support import counter_close_refusal

    expected = record_forward_metrics(tmp_path, ZERO)
    proof = counter_close_refusal(tmp_path, "status-read")
    assert proof["refusal"] == "claim-forward status could not be closed"
    assert proof["error_type"] == "ForwardStatusError"
    assert proof["read_bytes_and_metadata_preserved"] is True
    assert read_forward_status(tmp_path) == expected


def test_directory_close_failure_is_stable_after_completed_read(tmp_path: Path) -> None:
    """A read-only directory close failure never reports a committed write."""
    from forward_close_support import counter_close_refusal

    expected = record_forward_metrics(tmp_path, ZERO)
    proof = counter_close_refusal(tmp_path, "directory-read")
    assert proof["refusal"] == "claim-forward status directory could not be closed"
    assert proof["error_type"] == "ForwardStatusError"
    assert proof["read_bytes_and_metadata_preserved"] is True
    assert read_forward_status(tmp_path) == expected


def test_directory_close_failure_after_write_is_commit_ambiguous(tmp_path: Path) -> None:
    """A real post-write directory close failure keeps the committed increment."""
    from forward_close_support import counter_close_refusal

    record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1}, clock=lambda: 1.0)
    proof = counter_close_refusal(tmp_path, "directory-write")
    assert proof["error_type"] == "ForwardStatusCommitAmbiguousError"
    assert "status may already be committed" in str(proof["refusal"])
    assert read_forward_status(tmp_path) == proof["visible_status"]
    assert record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1})["counters"]["forwarded"] == 3


def test_status_metadata_failure_is_bounded(tmp_path: Path) -> None:
    """An actual denied metadata syscall leaves the readable counter generation intact."""
    from forward_read_support import counter_read_refusal

    expected = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 3}, clock=lambda: 1.0)
    proof = counter_read_refusal(tmp_path, "metadata-error")
    assert proof["refusal"] == "claim-forward status is unreadable"
    assert proof["descriptor_closed"] is True
    assert read_forward_status(tmp_path) == expected
    assert record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1})["counters"]["forwarded"] == 4


@pytest.mark.parametrize("object_kind", ["foreign-owner", "mode"])
def test_status_reader_refuses_unsafe_descriptor_metadata(tmp_path: Path, object_kind: str) -> None:
    """Real foreign ownership or unsafe mode is refused without rewriting the status.

    Parameters
    ----------
    tmp_path : Path
        Disposable owned counter state for the POSIX mode profile.
    object_kind : str
        Actual nonroot foreign-owner fixture or unsafe mode on the saved generation.
    """
    if object_kind == "foreign-owner":
        from journal_owner_support import foreign_owner_refusal

        proof = foreign_owner_refusal("status")
        assert proof["original_metadata_preserved"] is True
        assert proof["public_recovery"] is True
        return
    expected = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 3}, clock=lambda: 1.0)
    status = tmp_path / FORWARD_STATUS_NAME
    original = status.read_bytes()
    status.chmod(0o640)
    metadata = status.stat()
    with pytest.raises(ForwardStatusError, match="mode must be 0600"):
        read_forward_status(tmp_path)
    assert status.read_bytes() == original and status.stat() == metadata
    status.chmod(0o600)
    assert read_forward_status(tmp_path) == expected
    assert record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1})["counters"]["forwarded"] == 4


def test_snapshot_lock_mode_is_refused_without_repairing_on_read(tmp_path: Path) -> None:
    """A public snapshot refuses an unsafe sibling mode; only the writer repairs it."""
    expected = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 3}, clock=lambda: 1.0)
    status = tmp_path / FORWARD_STATUS_NAME
    lock = tmp_path / ".claim-forward-status.lock"
    original = status.read_bytes()
    lock.chmod(0o640)
    lock_metadata = lock.stat()
    with pytest.raises(ForwardStatusError, match="lock mode must be 0600"):
        read_forward_status(tmp_path)
    assert lock.stat() == lock_metadata and status.read_bytes() == original
    recovered = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1}, clock=lambda: 2.0)
    assert recovered["counters"]["forwarded"] == expected["counters"]["forwarded"] + 1
    assert stat.S_IMODE(lock.stat().st_mode) == 0o600
    assert read_forward_status(tmp_path) == recovered


def test_status_reader_detects_growth_beyond_metadata_bound(tmp_path: Path) -> None:
    """Actual same-inode growth after metadata capture trips the raw byte bound."""
    from forward_read_support import counter_read_refusal

    expected = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 3}, clock=lambda: 1.0)
    proof = counter_read_refusal(tmp_path, "growth")
    assert proof["refusal"] == f"claim-forward status exceeds {MAX_FORWARD_STATUS_BYTES} bytes"
    assert proof["mutated_size"] == MAX_FORWARD_STATUS_BYTES + 1
    assert proof["custody_identity_preserved"] is True
    assert read_forward_status(tmp_path) == expected
    assert record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1})["counters"]["forwarded"] == 4


def test_status_reader_detects_metadata_change_during_read(tmp_path: Path) -> None:
    """A real timestamp change on the retained inode is refused without a counter reset."""
    from forward_read_support import counter_read_refusal

    expected = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 3}, clock=lambda: 1.0)
    proof = counter_read_refusal(tmp_path, "metadata-change")
    assert proof["refusal"] == "claim-forward status changed while it was being read"
    assert proof["mutated_mtime_ns"] != proof["original_mtime_ns"]
    assert proof["custody_identity_preserved"] is True
    assert read_forward_status(tmp_path) == expected
    assert record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1})["counters"]["forwarded"] == 4


def test_status_reader_refuses_redirected_empty_parent(tmp_path: Path) -> None:
    """Reject a symlinked parent even when it contains no forwarding snapshot."""
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    redirected = tmp_path / "redirected"
    redirected.symlink_to(target, target_is_directory=True)

    with pytest.raises(ForwardStatusError, match="^claim-forward status directory is unavailable$"):
        read_forward_status(redirected)


@pytest.mark.parametrize("object_kind", ["fifo", "hardlink", "foreign-owner"])
def test_public_writer_refuses_invalid_lock_descriptor_metadata(
    tmp_path: Path, object_kind: str
) -> None:
    """Actual lock custody violations refuse first-use or preserve existing counters.

    Parameters
    ----------
    tmp_path : Path
        Disposable state with no status before the unsafe first-use lock profiles.
    object_kind : str
        Real FIFO, multiply linked lock or genuine foreign UID fixture.
    """
    if object_kind == "foreign-owner":
        from journal_owner_support import foreign_owner_refusal

        proof = foreign_owner_refusal("status-lock")
        assert proof["original_metadata_preserved"] is True
        assert proof["public_recovery"] is True
        return
    lock = tmp_path / ".claim-forward-status.lock"
    victim = tmp_path / "owned-lock-target"
    if object_kind == "fifo":
        os.mkfifo(lock, 0o600)
        message = "regular file"
    else:
        victim.write_bytes(b"preserve")
        victim.chmod(0o600)
        os.link(victim, lock)
        message = "one link"
    metadata = lock.stat()
    with pytest.raises(ForwardStatusError, match=message):
        record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1})
    assert lock.stat() == metadata
    assert not (tmp_path / FORWARD_STATUS_NAME).exists()
    if object_kind == "hardlink":
        assert victim.read_bytes() == b"preserve"
    lock.unlink()
    assert record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1})["counters"]["forwarded"] == 1


@pytest.mark.parametrize(
    "delta",
    [
        {},
        {**ZERO, "extra": 1},
        {**ZERO, "failed": True},
        {**ZERO, "failed": -1},
        {**ZERO, "failed": 1.5},
    ],
)
def test_counter_delta_is_exact_and_nonnegative(tmp_path: Path, delta: dict[str, object]) -> None:
    """Reject malformed deltas before any invalid counter can enter persisted state."""
    with pytest.raises(ForwardStatusError, match="counter delta"):
        record_forward_metrics(tmp_path, delta)


def test_json_encoding_failure_is_bounded_before_state_creation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Translate an encoding failure into a fixed refusal without creating state."""
    state = tmp_path / "state"

    def refuse_encoding(*_args: object, **_kwargs: object) -> NoReturn:
        """Exercise the public update boundary when JSON encoding refuses an integer."""
        raise ValueError("integer conversion refused")

    monkeypatch.setattr(json, "dumps", refuse_encoding)
    with pytest.raises(ForwardStatusError, match="cannot be encoded as JSON"):
        record_forward_metrics(state, ZERO)

    assert not state.exists()


def test_oversized_delta_is_refused_before_state_creation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Enforce the encoded snapshot byte limit before creating a state directory."""
    state = tmp_path / "state"
    monkeypatch.setattr(claim_forward_status, "MAX_FORWARD_STATUS_BYTES", 128)

    with pytest.raises(ForwardStatusError, match="128-byte safety bound"):
        record_forward_metrics(
            state,
            {name: MAX_FORWARD_COUNTER for name in ZERO},
        )

    assert not state.exists()


def test_accumulated_overflow_preserves_readable_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Preserve the previous snapshot when an accumulated delta exceeds its byte budget."""
    current = {
        "version": 1,
        "written_at": 1.0,
        "counters": {**ZERO, "forwarded": 99},
    }
    encoded = (json.dumps(current, sort_keys=True, separators=(",", ":")) + "\n").encode()
    status = tmp_path / FORWARD_STATUS_NAME
    status.write_bytes(encoded)
    status.chmod(0o600)
    monkeypatch.setattr(claim_forward_status, "MAX_FORWARD_STATUS_BYTES", len(encoded))

    with pytest.raises(ForwardStatusError, match="byte safety bound"):
        record_forward_metrics(
            tmp_path,
            {**ZERO, "forwarded": 1},
            clock=lambda: 2.0,
        )

    assert status.read_bytes() == encoded
    assert read_forward_status(tmp_path) == current


def test_json_safe_counter_maximum_round_trips(tmp_path: Path) -> None:
    """Persist and reload the largest counter that JSON consumers can represent exactly."""
    maximum = {**ZERO, "forwarded": MAX_FORWARD_COUNTER}

    assert record_forward_metrics(tmp_path, maximum, clock=lambda: 1.0)["counters"] == maximum
    status = read_forward_status(tmp_path)
    assert status is not None
    assert status["counters"] == maximum


def test_over_safe_integer_delta_is_refused_across_runtime_digit_policies(tmp_path: Path) -> None:
    """Enforce the counter limit even with Python's integer conversion limit disabled."""
    state = tmp_path / "state"
    prior_limit = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(0)

    try:
        with pytest.raises(ForwardStatusError, match="no greater than"):
            record_forward_metrics(state, {**ZERO, "forwarded": 10**5000})
    finally:
        sys.set_int_max_str_digits(prior_limit)

    assert not state.exists()


def test_reader_refuses_counter_above_json_safe_maximum(tmp_path: Path) -> None:
    """Reject persisted counters that exceed the exact JSON integer range."""
    document = {
        "version": 1,
        "written_at": 1.0,
        "counters": {**ZERO, "forwarded": MAX_FORWARD_COUNTER + 1},
    }
    status = tmp_path / FORWARD_STATUS_NAME
    status.write_text(json.dumps(document), encoding="utf-8")
    status.chmod(0o600)

    with pytest.raises(ForwardStatusError, match="no greater than"):
        read_forward_status(tmp_path)


def test_counter_sum_over_safe_maximum_preserves_status(tmp_path: Path) -> None:
    """Leave the original snapshot intact when individually valid counters overflow in sum."""
    current = {
        "version": 1,
        "written_at": 1.0,
        "counters": {**ZERO, "forwarded": MAX_FORWARD_COUNTER},
    }
    encoded = (json.dumps(current, sort_keys=True, separators=(",", ":")) + "\n").encode()
    status = tmp_path / FORWARD_STATUS_NAME
    status.write_bytes(encoded)
    status.chmod(0o600)

    with pytest.raises(ForwardStatusError, match="no greater than"):
        record_forward_metrics(
            tmp_path,
            {**ZERO, "forwarded": 1},
            clock=lambda: 2.0,
        )

    assert status.read_bytes() == encoded
    assert read_forward_status(tmp_path) == current


@pytest.mark.parametrize("reading", [float("nan"), float("inf"), True, "now"])
def test_status_clock_must_be_finite_numeric(tmp_path: Path, reading: object) -> None:
    """Reject clock readings that cannot form a finite numeric snapshot timestamp."""
    with pytest.raises(ForwardStatusError, match="clock"):
        record_forward_metrics(tmp_path, ZERO, clock=lambda: cast(float, reading))


def test_status_clock_overflow_is_bounded_before_state_creation(tmp_path: Path) -> None:
    """Bound an unrepresentable clock reading without creating forwarding state."""
    state = tmp_path / "state"

    with pytest.raises(ForwardStatusError, match="clock"):
        record_forward_metrics(state, ZERO, clock=lambda: 10**5000)

    assert not state.exists()


def test_unavailable_state_directory_fails_safely(tmp_path: Path) -> None:
    """Return a fixed refusal when an ordinary file blocks state-directory creation."""
    blocker = tmp_path / "file"
    blocker.write_text("not a directory", encoding="utf-8")
    with pytest.raises(ForwardStatusError, match="directory is unavailable"):
        record_forward_metrics(blocker / "child", ZERO)


def test_pre_replace_file_sync_failure_preserves_prior_status(tmp_path: Path) -> None:
    """An actual kernel file-flush refusal retains the prior counters and recovers."""
    prior = record_forward_metrics(tmp_path, ZERO, clock=lambda: 1.0)
    status = tmp_path / FORWARD_STATUS_NAME
    prior_bytes = status.read_bytes()

    proof = counter_kernel_refusal(tmp_path, "file-sync")
    assert proof["refusal"] == "claim-forward status is unwritable"
    assert proof["ambiguous"] is False

    assert status.read_bytes() == prior_bytes
    assert read_forward_status(tmp_path) == prior
    assert list(tmp_path.glob(f".{FORWARD_STATUS_NAME}.*")) == []
    recovered = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1}, clock=lambda: 3.0)
    assert recovered["counters"]["forwarded"] == 1
    assert read_forward_status(tmp_path) == recovered


def test_temporary_open_failure_is_bounded_and_cleans_by_descriptor(tmp_path: Path) -> None:
    """A kernel-denied exclusive open leaves no temporary and allows the next update."""
    prior = record_forward_metrics(tmp_path, ZERO, clock=lambda: 1.0)
    proof = counter_kernel_refusal(tmp_path, "temporary-open")
    assert proof["refusal"] == "claim-forward status is unwritable"
    assert proof["ambiguous"] is False

    assert read_forward_status(tmp_path) == prior
    assert list(tmp_path.glob(f".{FORWARD_STATUS_NAME}.*")) == []
    recovered = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1})
    assert recovered["counters"]["forwarded"] == 1
    assert read_forward_status(tmp_path) == recovered


@pytest.mark.parametrize(
    "phase",
    ["temporary-close", "temporary-chmod", "temporary-chmod-close"],
)
def test_temporary_close_and_chmod_failures_do_not_retry_close_or_strand_files(
    tmp_path: Path, phase: str
) -> None:
    """Pre-replacement chmod or close denials never retry close or leave temporaries."""
    prior = record_forward_metrics(tmp_path, ZERO, clock=lambda: 1.0)
    status = tmp_path / FORWARD_STATUS_NAME
    prior_bytes = status.read_bytes()

    proof = counter_kernel_refusal(tmp_path, phase)
    assert proof["refusal"] == "claim-forward status is unwritable"
    assert proof["ambiguous"] is False

    assert status.read_bytes() == prior_bytes
    assert read_forward_status(tmp_path) == prior
    assert list(tmp_path.glob(f".{FORWARD_STATUS_NAME}.*")) == []
    recovered = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1}, clock=lambda: 3.0)
    assert recovered["counters"]["forwarded"] == 1
    assert read_forward_status(tmp_path) == recovered


def test_failed_directory_sync_reports_visible_commit_ambiguity(tmp_path: Path) -> None:
    """A real post-replacement flush failure exposes committed counters without a retry."""
    record_forward_metrics(tmp_path, ZERO, clock=lambda: 1.0)
    proof = counter_kernel_refusal(tmp_path, "directory-sync")
    assert proof["ambiguous"] is True
    assert "do not retry blindly" in str(proof["refusal"])

    assert list(tmp_path.glob(f".{FORWARD_STATUS_NAME}.*")) == []
    status = read_forward_status(tmp_path)
    assert status is not None
    assert status["counters"] == {**ZERO, "forwarded": 1}
    recovered = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1})
    assert recovered["counters"]["forwarded"] == 2
    assert read_forward_status(tmp_path) == recovered


def test_path_swap_cannot_separate_status_write_from_locked_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep writes attached to the locked original after its pathname is redirected."""
    root = tmp_path / "state"
    redirected = tmp_path / "redirected"
    redirected.mkdir(mode=0o700)
    moved = tmp_path / "locked-original"
    real_write = claim_forward_status._write_unlocked

    def swap_then_write(directory_descriptor: int, document: Mapping[str, object]) -> None:
        """Swap the path while the status writer retains its original locked directory."""
        root.rename(moved)
        root.symlink_to(redirected, target_is_directory=True)
        return real_write(directory_descriptor, document)

    monkeypatch.setattr(claim_forward_status, "_write_unlocked", swap_then_write)

    result = record_forward_metrics(
        root,
        {**ZERO, "forwarded": 1},
        clock=lambda: 1.0,
    )

    assert result["counters"]["forwarded"] == 1
    assert root.is_symlink()
    assert sorted(path.name for path in moved.iterdir()) == [
        ".claim-forward-status.lock",
        FORWARD_STATUS_NAME,
    ]
    assert list(redirected.iterdir()) == []
    assert read_forward_status(moved) == result
