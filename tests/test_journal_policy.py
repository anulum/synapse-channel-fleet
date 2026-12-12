# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for bounded journal segment policy
"""Validate defaults, exact counter types, and both rotation limits."""

from typing import cast

import pytest

from runtime_type_support import raises_for_invalid_argument
from synapse_fleet.journal_policy import (
    DEFAULT_SEGMENT_MAX_BYTES,
    DEFAULT_SEGMENT_MAX_EVENTS,
    MAX_SEGMENT_MAX_BYTES,
    JournalPolicy,
)


def test_defaults_are_positive_and_bound_both_segment_dimensions() -> None:
    policy = JournalPolicy()

    assert policy.segment_max_bytes == DEFAULT_SEGMENT_MAX_BYTES
    assert policy.segment_max_events == DEFAULT_SEGMENT_MAX_EVENTS
    assert policy.should_seal(byte_count=DEFAULT_SEGMENT_MAX_BYTES - 1, event_count=0) is False
    assert policy.should_seal(byte_count=DEFAULT_SEGMENT_MAX_BYTES, event_count=0) is True
    assert policy.should_seal(byte_count=0, event_count=DEFAULT_SEGMENT_MAX_EVENTS) is True


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("segment_max_bytes", 0),
        ("segment_max_bytes", True),
        ("segment_max_bytes", 1.5),
        ("segment_max_events", -1),
        ("segment_max_events", False),
        ("segment_max_events", "10"),
    ],
)
def test_policy_rejects_non_positive_or_coerced_limits(field: str, value: object) -> None:
    values = {"segment_max_bytes": 100, "segment_max_events": 10}
    values[field] = cast(int, value)
    with pytest.raises(ValueError, match=field):
        JournalPolicy(**values)


def test_segment_byte_threshold_has_a_hard_upper_bound() -> None:
    assert JournalPolicy(segment_max_bytes=MAX_SEGMENT_MAX_BYTES).segment_max_bytes == 64 * 1024**2
    with pytest.raises(ValueError, match="segment_max_bytes must be <="):
        JournalPolicy(segment_max_bytes=MAX_SEGMENT_MAX_BYTES + 1)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("byte_count", -1),
        ("byte_count", True),
        ("byte_count", 1.5),
        ("event_count", -1),
        ("event_count", False),
        ("event_count", "1"),
    ],
)
def test_policy_rejects_invalid_live_counters(field: str, value: object) -> None:
    """Refuse invalid counters before using them in the segment policy."""
    counters = {"byte_count": 0, "event_count": 0}
    counters[field] = cast(int, value)
    with raises_for_invalid_argument(ValueError, match=field, untyped=not isinstance(value, int)):
        JournalPolicy().should_seal(**counters)
