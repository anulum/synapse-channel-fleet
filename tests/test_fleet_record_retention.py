# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — calendar retention observations
"""Exercise month ends, empty journals, and clocks that cannot confirm retention."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest
from synapse_channel.core.persistence import EventStore

from synapse_fleet.record_keeping import build_export
from synapse_fleet.record_retention import assess_retention, render_retention, retention_to_json


@pytest.mark.parametrize(
    ("oldest", "anniversary"),
    [
        ("2025-08-31T12:30:00+00:00", "2026-02-28T12:30:00+00:00"),
        ("2023-08-30T12:30:00+00:00", "2024-02-29T12:30:00+00:00"),
        ("2024-02-29T12:30:00+00:00", "2024-08-29T12:30:00+00:00"),
        ("2026-01-15T12:30:00+00:00", "2026-07-15T12:30:00+00:00"),
    ],
)
def test_calendar_anniversary_uses_the_original_day(
    tmp_path: Path,
    oldest: str,
    anniversary: str,
) -> None:
    """Six calendar months clamp a missing day and include the exact anniversary."""
    path = tmp_path / "calendar.db"
    first = datetime.fromisoformat(oldest).timestamp()
    boundary = datetime.fromisoformat(anniversary).timestamp()
    store = EventStore(path)
    store.append("claim", {"task_id": "T"}, ts=first + 1)
    store.append("release", {"task_id": "T"}, ts=first)
    store.close()
    export = build_export(path)
    before = assess_retention(export, now=boundary - 0.000001)
    reached = assess_retention(export, now=boundary)
    assert not before.reaches_floor
    assert reached.reaches_floor
    assert reached.anniversary == anniversary
    assert reached.retained_span_days == pytest.approx(1 / 86400)
    rendered = render_retention(reached)
    assert "6 calendar months" in rendered
    assert retention_to_json(reached)["minimum_months"] == 6
    assert retention_to_json(reached)["as_of"] == reached.as_of
    assert "Reading:" in rendered


def test_empty_future_and_overflow_windows_stay_explicit(tmp_path: Path) -> None:
    """An empty log, a future event, a bad clock, and an impossible anniversary fail closed."""
    path = tmp_path / "clock.db"
    store = EventStore(path)
    try:
        empty = assess_retention(build_export(path), now=0)
        assert not empty.reaches_floor
        assert empty.anniversary is None
        assert empty.event_count == 0
        assert "empty" in render_retention(empty)
        with pytest.raises(ValueError, match="finite"):
            assess_retention(build_export(path), now=float("nan"))
        store.append("claim", {"task_id": "T"}, ts=0)
        store.append("release", {"task_id": "T"}, ts=30_000_000)
        future = assess_retention(build_export(path), now=20_000_000)
        assert future.future_events
        assert not future.reaches_floor
        assert "after the reference clock" in future.note
    finally:
        store.close()
    overflow = tmp_path / "overflow.db"
    store = EventStore(overflow)
    store.append(
        "claim",
        {"task_id": "T"},
        ts=datetime.fromisoformat("9999-12-01T00:00:00+00:00").timestamp(),
    )
    store.close()
    with pytest.raises(ValueError, match="anniversary"):
        assess_retention(build_export(overflow), now=0)
