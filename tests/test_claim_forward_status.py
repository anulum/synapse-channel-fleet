# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — claim-forward status tests
"""Prove strict cumulative counters and owner-only atomic persistence."""

import json
import stat

import pytest

from synapse_fleet import claim_forward_status
from synapse_fleet.claim_forward_status import (
    FORWARD_STATUS_NAME,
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
    with pytest.raises(ForwardStatusError):
        read_forward_status(tmp_path)


@pytest.mark.parametrize("raw", [b"{", b"\xff"])
def test_invalid_status_json_fails_closed(tmp_path, raw):
    (tmp_path / FORWARD_STATUS_NAME).write_bytes(raw)
    with pytest.raises(ForwardStatusError, match="not valid JSON"):
        read_forward_status(tmp_path)


def test_unreadable_status_path_fails_closed(tmp_path):
    (tmp_path / FORWARD_STATUS_NAME).mkdir()
    with pytest.raises(ForwardStatusError, match="unreadable"):
        read_forward_status(tmp_path)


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


@pytest.mark.parametrize("reading", [float("nan"), float("inf"), True, "now"])
def test_status_clock_must_be_finite_numeric(tmp_path, reading):
    with pytest.raises(ForwardStatusError, match="clock"):
        record_forward_metrics(tmp_path, ZERO, clock=lambda: reading)


def test_unavailable_state_directory_fails_safely(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("not a directory", encoding="utf-8")
    with pytest.raises(ForwardStatusError, match="directory is unavailable"):
        record_forward_metrics(blocker / "child", ZERO)


def test_failed_directory_sync_is_wrapped_and_cleans_temporary_file(tmp_path, monkeypatch):
    def fail_sync(_path):
        raise OSError("storage refused sync")

    monkeypatch.setattr(claim_forward_status, "_sync_directory", fail_sync)
    with pytest.raises(ForwardStatusError, match="unwritable"):
        record_forward_metrics(tmp_path, ZERO)

    assert list(tmp_path.glob(f".{FORWARD_STATUS_NAME}.*")) == []
