# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — bounded journal segment policy
"""Validate the two limits that seal a mutable journal segment."""

from __future__ import annotations

from dataclasses import dataclass

DEFAULT_SEGMENT_MAX_BYTES = 16 * 1024 * 1024
"""Default active-segment ceiling of 16 MiB before sealing."""

DEFAULT_SEGMENT_MAX_EVENTS = 50_000
"""Default active-segment event ceiling before sealing."""

MAX_SEGMENT_MAX_BYTES = 64 * 1024 * 1024
"""Largest configurable active-segment threshold (64 MiB)."""


@dataclass(frozen=True)
class JournalPolicy:
    """Rotation limits for one Fleet state directory.

    Attributes
    ----------
    segment_max_bytes : int, default=DEFAULT_SEGMENT_MAX_BYTES
        Seal an active segment after its durable byte count reaches this
        value.
    segment_max_events : int, default=DEFAULT_SEGMENT_MAX_EVENTS
        Seal an active segment after its decoded event count reaches this
        value.

    Raises
    ------
    ValueError
        If either limit is boolean, non-integer, not positive, or the byte
        threshold exceeds the supported recovery ceiling.
    """

    segment_max_bytes: int = DEFAULT_SEGMENT_MAX_BYTES
    segment_max_events: int = DEFAULT_SEGMENT_MAX_EVENTS

    def __post_init__(self) -> None:
        """Reject limits that cannot bound a segment."""
        for name, value in (
            ("segment_max_bytes", self.segment_max_bytes),
            ("segment_max_events", self.segment_max_events),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if self.segment_max_bytes > MAX_SEGMENT_MAX_BYTES:
            raise ValueError(f"segment_max_bytes must be <= {MAX_SEGMENT_MAX_BYTES}")

    def should_seal(self, *, byte_count: int, event_count: int) -> bool:
        """Return whether either active-segment limit has been reached.

        Parameters
        ----------
        byte_count : int
            Current durable byte count.
        event_count : int
            Current strictly decoded event count.

        Returns
        -------
        bool
            True when the active segment should become immutable.

        Raises
        ------
        ValueError
            If either counter is boolean, non-integer, or negative.
        """
        for name, value in (("byte_count", byte_count), ("event_count", event_count)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        return byte_count >= self.segment_max_bytes or event_count >= self.segment_max_events
