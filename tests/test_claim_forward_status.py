# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — claim-forward status tests
"""Prove strict cumulative counters and owner-only atomic persistence."""

import json
import os
import stat
import sys
from types import SimpleNamespace

import pytest

from synapse_fleet import claim_forward_status
from synapse_fleet.claim_forward_status import (
    FORWARD_STATUS_NAME,
    MAX_FORWARD_COUNTER,
    MAX_FORWARD_STATUS_BYTES,
    ForwardStatusCommitAmbiguousError,
    ForwardStatusError,
    read_forward_status,
    record_forward_metrics,
)

ZERO = {
    "forwarded": 0,
    "granted": 0,
    "denied": 0,
    "failed": 0,
    "retries": 0,
    "deduplicated": 0,
}


def test_status_is_absent_before_first_forward(tmp_path):
    assert read_forward_status(tmp_path) is None
    assert read_forward_status(tmp_path / "missing") is None


def test_metrics_accumulate_atomically_in_owner_only_status(tmp_path):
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


def test_existing_state_directory_is_tightened_to_owner_only(tmp_path):
    tmp_path.chmod(0o755)

    record_forward_metrics(tmp_path, ZERO)

    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700


def test_reader_refuses_symlink_duplicate_fields_and_oversized_status(tmp_path):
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


def test_lock_symlink_is_refused_without_changing_its_target(tmp_path):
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
        {"version": 1, "written_at": 1.0, "counters": []},
        {"version": 1, "written_at": 1.0, "counters": {**ZERO, "extra": 1}},
        {"version": 1, "written_at": 1.0, "counters": {**ZERO, "failed": True}},
        {"version": 1, "written_at": 1.0, "counters": {**ZERO, "failed": -1}},
    ],
)
def test_corrupt_or_unknown_status_schema_fails_closed(tmp_path, document):
    path = tmp_path / FORWARD_STATUS_NAME
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(ForwardStatusError):
        read_forward_status(tmp_path)


@pytest.mark.parametrize("raw", [b"{", b"\xff"])
def test_invalid_status_json_fails_closed(tmp_path, raw):
    path = tmp_path / FORWARD_STATUS_NAME
    path.write_bytes(raw)
    path.chmod(0o600)
    with pytest.raises(ForwardStatusError, match="not valid JSON"):
        read_forward_status(tmp_path)


def test_unreadable_status_path_fails_closed(tmp_path):
    (tmp_path / FORWARD_STATUS_NAME).mkdir()
    with pytest.raises(ForwardStatusError, match="regular file"):
        read_forward_status(tmp_path)


def test_reader_requires_platform_nofollow_support(tmp_path, monkeypatch):
    record_forward_metrics(tmp_path, ZERO)
    monkeypatch.delattr(claim_forward_status.os, "O_NOFOLLOW")

    with pytest.raises(ForwardStatusError, match="status no-follow open is unavailable"):
        read_forward_status(tmp_path)


def test_lock_requires_platform_nofollow_support(tmp_path, monkeypatch):
    monkeypatch.delattr(claim_forward_status.os, "O_NOFOLLOW")

    with pytest.raises(ForwardStatusError, match="no-follow open is unavailable"):
        record_forward_metrics(tmp_path, ZERO)


def test_lock_acquisition_failure_is_a_stable_precommit_error(tmp_path, monkeypatch):
    def refuse_lock(_descriptor, operation):
        if operation == claim_forward_status.fcntl.LOCK_EX:
            raise PermissionError("lock acquisition refused")
        raise AssertionError("unlock attempted without acquisition")

    monkeypatch.setattr(claim_forward_status.fcntl, "flock", refuse_lock)

    with pytest.raises(ForwardStatusError, match="lock is unavailable"):
        record_forward_metrics(tmp_path, ZERO)

    assert not (tmp_path / FORWARD_STATUS_NAME).exists()


def test_unlock_failure_uses_descriptor_close_and_does_not_false_fail(tmp_path, monkeypatch):
    real_flock = claim_forward_status.fcntl.flock

    def refuse_explicit_unlock(descriptor, operation):
        if operation == claim_forward_status.fcntl.LOCK_UN:
            raise PermissionError("lock release refused")
        return real_flock(descriptor, operation)

    monkeypatch.setattr(claim_forward_status.fcntl, "flock", refuse_explicit_unlock)

    first = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1}, clock=lambda: 1.0)
    second = record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1}, clock=lambda: 2.0)

    assert first["counters"]["forwarded"] == 1
    assert second["counters"]["forwarded"] == 2
    assert read_forward_status(tmp_path) == second


def test_lock_close_failure_is_stable_and_commit_ambiguous(tmp_path, monkeypatch):
    real_open_lock = claim_forward_status._open_lock
    real_close = claim_forward_status.os.close
    lock_descriptor = -1
    injected = False

    def remember_lock(root):
        nonlocal lock_descriptor
        lock_descriptor = real_open_lock(root)
        return lock_descriptor

    def fail_lock_close(descriptor):
        nonlocal injected
        real_close(descriptor)
        if descriptor == lock_descriptor and not injected:
            injected = True
            raise OSError("lock close refused")

    monkeypatch.setattr(claim_forward_status, "_open_lock", remember_lock)
    monkeypatch.setattr(claim_forward_status.os, "close", fail_lock_close)

    with pytest.raises(ForwardStatusError, match="status may already be committed"):
        record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1}, clock=lambda: 1.0)

    assert read_forward_status(tmp_path)["counters"]["forwarded"] == 1


def test_status_file_close_failure_is_stable_after_completed_read(tmp_path, monkeypatch):
    record_forward_metrics(tmp_path, ZERO)
    real_close = os.close
    injected = False

    def fail_status_close(descriptor):
        nonlocal injected
        target = os.readlink(f"/proc/self/fd/{descriptor}")
        real_close(descriptor)
        if target.endswith(FORWARD_STATUS_NAME) and not injected:
            injected = True
            raise OSError("status close refused")

    monkeypatch.setattr(claim_forward_status.os, "close", fail_status_close)

    with pytest.raises(ForwardStatusError, match="status could not be closed"):
        read_forward_status(tmp_path)


def test_directory_close_failure_is_stable_after_completed_read(tmp_path, monkeypatch):
    record_forward_metrics(tmp_path, ZERO)
    real_open = claim_forward_status.open_owner_directory_nofollow
    real_close = os.close
    box = {"descriptor": -1, "injected": False}

    def remember_directory(*args, **kwargs):
        descriptor = real_open(*args, **kwargs)
        if descriptor is not None:
            box["descriptor"] = descriptor
        return descriptor

    def fail_directory_close(descriptor):
        real_close(descriptor)
        if descriptor == box["descriptor"] and not box["injected"]:
            box["injected"] = True
            raise OSError("directory close refused")

    monkeypatch.setattr(
        claim_forward_status,
        "open_owner_directory_nofollow",
        remember_directory,
    )
    monkeypatch.setattr(claim_forward_status.os, "close", fail_directory_close)

    with pytest.raises(ForwardStatusError, match="directory could not be closed"):
        read_forward_status(tmp_path)


def test_directory_close_failure_after_write_is_commit_ambiguous(tmp_path, monkeypatch):
    record_forward_metrics(tmp_path, {**ZERO, "forwarded": 1}, clock=lambda: 1.0)
    real_open = claim_forward_status.open_owner_directory_nofollow
    real_close = os.close
    box = {"descriptor": -1, "injected": False}

    def remember_directory(*args, **kwargs):
        descriptor = real_open(*args, **kwargs)
        if descriptor is not None:
            box["descriptor"] = descriptor
        return descriptor

    def fail_directory_close(descriptor):
        real_close(descriptor)
        if descriptor == box["descriptor"] and not box["injected"]:
            box["injected"] = True
            raise OSError("directory close refused")

    monkeypatch.setattr(
        claim_forward_status,
        "open_owner_directory_nofollow",
        remember_directory,
    )
    monkeypatch.setattr(claim_forward_status.os, "close", fail_directory_close)

    with pytest.raises(ForwardStatusCommitAmbiguousError, match="status may already be committed"):
        record_forward_metrics(
            tmp_path,
            {**ZERO, "forwarded": 1},
            clock=lambda: 2.0,
        )

    assert read_forward_status(tmp_path)["counters"]["forwarded"] == 2


def test_status_metadata_failure_is_bounded(tmp_path, monkeypatch):
    path = tmp_path / FORWARD_STATUS_NAME
    path.write_text("{}", encoding="utf-8")
    path.chmod(0o600)
    original_fstat = os.fstat

    def refuse_metadata(descriptor):
        target = os.readlink(f"/proc/self/fd/{descriptor}")
        if target.endswith(FORWARD_STATUS_NAME):
            raise PermissionError("metadata denied")
        return original_fstat(descriptor)

    monkeypatch.setattr(claim_forward_status.os, "fstat", refuse_metadata)
    with pytest.raises(ForwardStatusError, match="unreadable"):
        read_forward_status(tmp_path)


@pytest.mark.parametrize(
    "replacement, message",
    [
        ({"st_uid": -1}, "wrong owner"),
        ({"st_mode": stat.S_IFREG | 0o640}, "mode must be 0600"),
    ],
)
def test_status_reader_refuses_unsafe_descriptor_metadata(
    tmp_path, monkeypatch, replacement, message
):
    record_forward_metrics(tmp_path, ZERO)
    real_fstat = os.fstat

    def invalid_status_metadata(descriptor):
        metadata = real_fstat(descriptor)
        target = os.readlink(f"/proc/self/fd/{descriptor}")
        if not target.endswith(FORWARD_STATUS_NAME):
            return metadata
        fields = {
            name: getattr(metadata, name)
            for name in (
                "st_mode",
                "st_nlink",
                "st_uid",
                "st_dev",
                "st_ino",
                "st_size",
                "st_mtime_ns",
                "st_ctime_ns",
            )
        }
        fields.update(replacement)
        return SimpleNamespace(**fields)

    monkeypatch.setattr(claim_forward_status.os, "fstat", invalid_status_metadata)

    with pytest.raises(ForwardStatusError, match=message):
        read_forward_status(tmp_path)


def test_status_reader_detects_growth_beyond_metadata_bound(tmp_path, monkeypatch):
    record_forward_metrics(tmp_path, ZERO)
    real_read = os.read
    reads = 0

    def growing_read(descriptor, amount):
        nonlocal reads
        target = os.readlink(f"/proc/self/fd/{descriptor}")
        if not target.endswith(FORWARD_STATUS_NAME):
            return real_read(descriptor, amount)
        reads += 1
        return b"x" * amount if reads == 1 else b"x"

    monkeypatch.setattr(claim_forward_status.os, "read", growing_read)

    with pytest.raises(ForwardStatusError, match="exceeds"):
        read_forward_status(tmp_path)


def test_status_reader_detects_metadata_change_during_read(tmp_path, monkeypatch):
    record_forward_metrics(tmp_path, ZERO)
    real_identity = claim_forward_status._status_identity
    calls = 0

    def changing_identity(metadata):
        nonlocal calls
        calls += 1
        identity = real_identity(metadata)
        return identity if calls == 1 else (*identity[:-1], identity[-1] + 1)

    monkeypatch.setattr(claim_forward_status, "_status_identity", changing_identity)

    with pytest.raises(ForwardStatusError, match="changed while it was being read"):
        read_forward_status(tmp_path)


def test_status_reader_refuses_redirected_empty_parent(tmp_path):
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    redirected = tmp_path / "redirected"
    redirected.symlink_to(target, target_is_directory=True)

    with pytest.raises(ForwardStatusError, match="not a directory"):
        read_forward_status(redirected)


@pytest.mark.parametrize(
    "replacement, message",
    [
        ({"st_mode": stat.S_IFDIR | 0o700}, "regular file"),
        ({"st_nlink": 2}, "one link"),
        ({"st_uid": -1}, "wrong owner"),
    ],
)
def test_public_writer_refuses_invalid_lock_descriptor_metadata(
    tmp_path, monkeypatch, replacement, message
):
    real_fstat = claim_forward_status.os.fstat

    def invalid_metadata(descriptor):
        metadata = real_fstat(descriptor)
        target = os.readlink(f"/proc/self/fd/{descriptor}")
        if not target.endswith(".claim-forward-status.lock"):
            return metadata
        fields = {
            "st_mode": metadata.st_mode,
            "st_nlink": metadata.st_nlink,
            "st_uid": metadata.st_uid,
        }
        fields.update(replacement)
        return SimpleNamespace(**fields)

    monkeypatch.setattr(claim_forward_status.os, "fstat", invalid_metadata)
    with pytest.raises(ForwardStatusError, match=message):
        record_forward_metrics(tmp_path, ZERO)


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
def test_counter_delta_is_exact_and_nonnegative(tmp_path, delta):
    with pytest.raises(ForwardStatusError, match="counter delta"):
        record_forward_metrics(tmp_path, delta)


def test_json_encoding_failure_is_bounded_before_state_creation(tmp_path, monkeypatch):
    state = tmp_path / "state"

    def refuse_encoding(*_args, **_kwargs):
        raise ValueError("integer conversion refused")

    monkeypatch.setattr(claim_forward_status.json, "dumps", refuse_encoding)
    with pytest.raises(ForwardStatusError, match="cannot be encoded as JSON"):
        record_forward_metrics(state, ZERO)

    assert not state.exists()


def test_oversized_delta_is_refused_before_state_creation(tmp_path, monkeypatch):
    state = tmp_path / "state"
    monkeypatch.setattr(claim_forward_status, "MAX_FORWARD_STATUS_BYTES", 128)

    with pytest.raises(ForwardStatusError, match="128-byte safety bound"):
        record_forward_metrics(
            state,
            {name: MAX_FORWARD_COUNTER for name in ZERO},
        )

    assert not state.exists()


def test_accumulated_overflow_preserves_readable_status(tmp_path, monkeypatch):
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


def test_json_safe_counter_maximum_round_trips(tmp_path):
    maximum = {**ZERO, "forwarded": MAX_FORWARD_COUNTER}

    assert record_forward_metrics(tmp_path, maximum, clock=lambda: 1.0)["counters"] == maximum
    assert read_forward_status(tmp_path)["counters"] == maximum


def test_over_safe_integer_delta_is_refused_across_runtime_digit_policies(tmp_path):
    state = tmp_path / "state"
    prior_limit = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(0)

    try:
        with pytest.raises(ForwardStatusError, match="no greater than"):
            record_forward_metrics(state, {**ZERO, "forwarded": 10**5000})
    finally:
        sys.set_int_max_str_digits(prior_limit)

    assert not state.exists()


def test_reader_refuses_counter_above_json_safe_maximum(tmp_path):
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


def test_counter_sum_over_safe_maximum_preserves_status(tmp_path):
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
def test_status_clock_must_be_finite_numeric(tmp_path, reading):
    with pytest.raises(ForwardStatusError, match="clock"):
        record_forward_metrics(tmp_path, ZERO, clock=lambda: reading)


def test_status_clock_overflow_is_bounded_before_state_creation(tmp_path):
    state = tmp_path / "state"

    with pytest.raises(ForwardStatusError, match="clock"):
        record_forward_metrics(state, ZERO, clock=lambda: 10**5000)

    assert not state.exists()


def test_unavailable_state_directory_fails_safely(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("not a directory", encoding="utf-8")
    with pytest.raises(ForwardStatusError, match="directory is unavailable"):
        record_forward_metrics(blocker / "child", ZERO)


def test_pre_replace_file_sync_failure_preserves_prior_status(tmp_path, monkeypatch):
    prior = record_forward_metrics(tmp_path, ZERO, clock=lambda: 1.0)
    status = tmp_path / FORWARD_STATUS_NAME
    prior_bytes = status.read_bytes()

    real_fsync = claim_forward_status.os.fsync

    def fail_file_sync(descriptor):
        if stat.S_ISREG(claim_forward_status.os.fstat(descriptor).st_mode):
            raise OSError("storage refused sync")
        return real_fsync(descriptor)

    monkeypatch.setattr(claim_forward_status.os, "fsync", fail_file_sync)
    with pytest.raises(ForwardStatusError, match="unwritable"):
        record_forward_metrics(
            tmp_path,
            {**ZERO, "forwarded": 1},
            clock=lambda: 2.0,
        )

    assert status.read_bytes() == prior_bytes
    assert read_forward_status(tmp_path) == prior
    assert list(tmp_path.glob(f".{FORWARD_STATUS_NAME}.*")) == []


def test_temporary_open_failure_is_bounded_and_cleans_by_descriptor(tmp_path, monkeypatch):
    prior = record_forward_metrics(tmp_path, ZERO, clock=lambda: 1.0)
    real_open = os.open

    def refuse_temporary(path, flags, mode=0o777, *, dir_fd=None):
        if isinstance(path, str) and path.startswith(f".{FORWARD_STATUS_NAME}."):
            raise PermissionError("temporary open refused")
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(claim_forward_status.os, "open", refuse_temporary)

    with pytest.raises(ForwardStatusError, match="unwritable"):
        record_forward_metrics(
            tmp_path,
            {**ZERO, "forwarded": 1},
            clock=lambda: 2.0,
        )

    assert read_forward_status(tmp_path) == prior
    assert list(tmp_path.glob(f".{FORWARD_STATUS_NAME}.*")) == []


def test_failed_directory_sync_reports_visible_commit_ambiguity(tmp_path, monkeypatch):
    def fail_sync(_path):
        raise OSError("storage refused sync")

    monkeypatch.setattr(claim_forward_status, "_sync_directory_descriptor", fail_sync)
    with pytest.raises(ForwardStatusCommitAmbiguousError, match="do not retry blindly"):
        record_forward_metrics(tmp_path, ZERO)

    assert list(tmp_path.glob(f".{FORWARD_STATUS_NAME}.*")) == []
    assert read_forward_status(tmp_path)["counters"] == ZERO


def test_path_swap_cannot_separate_status_write_from_locked_directory(tmp_path, monkeypatch):
    root = tmp_path / "state"
    redirected = tmp_path / "redirected"
    redirected.mkdir(mode=0o700)
    moved = tmp_path / "locked-original"
    real_write = claim_forward_status._write_unlocked

    def swap_then_write(directory_descriptor, document):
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
