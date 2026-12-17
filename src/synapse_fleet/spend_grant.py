# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — whether a peer may start paid work on an owner's grant
"""Decide whether a grant is usable: Core's rule, with the pool and the answering owner bound.

:func:`usable_grant` delegates to ``synapse_channel.core.spend_epoch.usable_grant``,
which since Core 0.99.71 binds a grant to its pool and to the owner the latest
revocation names:

- the grant is admitted for a valid pool id and an epoch of at least 1;
- with ``expected_pool_id``, the grant is for exactly that pool;
- the latest revoked epoch of the pool, if any, hands it to exactly one new owner.
  Two verified revocations of that epoch naming different owners are an
  equivocation, and no grant of the pool is usable, whatever their order;
- with ``owner_hub_id`` (the hub that answered), it is that one new owner.

Fleet carried this rule on top of Core 0.99.70. The case table in
``tests/test_spend_grant.py`` was written against that copy and passes unchanged
against Core's rule.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from synapse_channel.federation_api.spend import (
    OwnerRevocation,
)
from synapse_channel.federation_api.spend import (
    usable_grant as _core_usable_grant,
)

_PLAIN_TOKEN = re.compile(r"[A-Za-z0-9._:/@-]{1,128}")
"""Core's plain-token rule, which pool ids and reservation ids follow."""


def plain_token(value: object) -> bool:
    """Return whether ``value`` is a plain token by Core's rule (``[A-Za-z0-9._:/@-]{1,128}``).

    Core's ledger accepts a pool id or a reservation id only in this form, so a grant
    whose ids break it can neither be bound to its pool nor be settled.
    """
    return isinstance(value, str) and _PLAIN_TOKEN.fullmatch(value) is not None


def usable_grant(
    grant: Mapping[str, Any],
    revocations: Iterable[OwnerRevocation],
    *,
    now: datetime,
    min_remaining_seconds: float = 0.0,
    expected_pool_id: str | None = None,
    owner_hub_id: str | None = None,
) -> bool:
    """Return whether a peer may *start* consumption on ``grant`` at ``now``.

    Parameters
    ----------
    grant : Mapping[str, Any]
        The owner's answer to a reservation.
    revocations : Iterable[OwnerRevocation]
        Verified owner revocations.
    now : datetime
        The evaluation time, with a UTC offset.
    min_remaining_seconds : float, default=0.0
        Margin before the grant's expiry within which no work starts.
    expected_pool_id : str | None, default=None
        The pool the caller asked for; the grant must be for exactly that pool.
    owner_hub_id : str | None, default=None
        The hub that answered; it must be the owner the latest revocation names.

    Returns
    -------
    bool
        Whether new work may start. A grant that is not usable may still be settled.

    Raises
    ------
    SpendEpochError
        When ``now`` has no UTC offset or ``min_remaining_seconds`` is not a
        non-negative number (Core's checks).
    """
    return _core_usable_grant(
        grant,
        revocations,
        now=now,
        min_remaining_seconds=min_remaining_seconds,
        expected_pool_id=expected_pool_id,
        owner_hub_id=owner_hub_id,
    )
