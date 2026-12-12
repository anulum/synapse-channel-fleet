# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — public poll and retry schedules
"""Check fractional starting delays, growth, saturation and overflow."""

from synapse_fleet.claim_forwarding import RetryPolicy
from synapse_fleet.sync_daemon import BackoffPolicy

_INDICES = (1, 2, 3, 4, 5, 10_000)
_EXPECTED = (0.25, 0.75, 2.25, 5.0, 5.0, 5.0)


def test_poll_schedule() -> None:
    """Count the first poll failure as one and cap the remaining delays."""
    policy = BackoffPolicy(initial=0.25, factor=3.0, maximum=5.0)
    delays = tuple(policy.delay(index) for index in _INDICES)
    assert delays == _EXPECTED, f"poll schedule mismatch {delays}"


def test_retry_schedule() -> None:
    """Preserve fractional seconds through the first and subsequent retries."""
    policy = RetryPolicy(attempts=10_001, initial_backoff=0.25, factor=3.0, max_backoff=5.0)
    delays = tuple(policy.backoff(index) for index in _INDICES)
    assert delays == _EXPECTED, f"retry schedule mismatch {delays}"
