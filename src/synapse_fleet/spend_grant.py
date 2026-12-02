# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — whether a peer may start paid work on an owner's grant
"""Decide whether a grant is usable: Core's rule, with the pool and the answering owner bound.

:func:`usable_grant` has the signature and the behaviour of Core's
``synapse_channel.core.spend_epoch.usable_grant`` from the release that binds a
grant to its pool and owner. The pinned Core 0.99.70 checks only admission,
expiry and epoch fencing, so this module adds the rest on top of it:

- the grant is admitted for a valid pool id and an epoch of at least 1;
- with ``expected_pool_id``, the grant is for exactly that pool;
- the latest revoked epoch of the pool, if any, hands it to exactly one new owner.
  Two verified revocations of that epoch naming different owners are an
  equivocation, and no grant of the pool is usable, whatever their order;
- with ``owner_hub_id`` (the hub that answered), it is that one new owner.

Once Fleet admits a Core release with that rule, this module delegates to it and the
same case table must pass unchanged.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any, cast

from synapse_channel.federation_api import OwnerRevocation
from synapse_channel.federation_api import usable_grant as _core_usable_grant

_PLAIN_TOKEN = re.compile(r"[A-Za-z0-9._:/@-]{1,128}")
"""Core's plain-token rule, which pool ids and reservation ids follow."""


def plain_token(value: object) -> bool:
    """Return whether ``value`` is a plain token by Core's rule (``[A-Za-z0-9._:/@-]{1,128}``).

    Core's ledger accepts a pool id or a reservation id only in this form, so a grant
    whose ids break it can neither be bound to its pool nor be settled.
    """
    return isinstance(value, str) and _PLAIN_TOKEN.fullmatch(value) is not None


def _grant_target(grant: Mapping[str, Any], expected_pool_id: str | None) -> str | None:
    """Return the admitted grant's pool, or ``None`` when its pool or epoch is unusable."""
    pool_id = grant.get("pool_id")
    epoch = grant.get("epoch")
    if grant.get("admitted") is not True or isinstance(epoch, bool) or not isinstance(epoch, int):
        return None
    if epoch < 1:
        return None
    if expected_pool_id is not None and pool_id != expected_pool_id:
        return None
    if not plain_token(pool_id):
        return None
    return cast(str, pool_id)


def _handed_to(fences: list[OwnerRevocation], owner_hub_id: str | None) -> bool:
    """Return whether one pool's latest ``fences`` name one new owner, ``owner_hub_id`` if given.

    With no fence there is nothing to check. Revocations of the latest revoked epoch
    that name different new owners fail closed, so the answer never depends on order.
    """
    if not fences:
        return True
    latest = max(revocation.revoked_epoch for revocation in fences)
    owners = {
        revocation.new_owner_hub_id for revocation in fences if revocation.revoked_epoch == latest
    }
    if len(owners) != 1:
        return False
    return owner_hub_id is None or owners == {owner_hub_id}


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
    min_remaining_seconds : float, optional
        Margin before the grant's expiry within which no work starts.
    expected_pool_id : str or None, optional
        The pool the caller asked for; the grant must be for exactly that pool.
    owner_hub_id : str or None, optional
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
    fences = tuple(revocations)
    usable_in_core = _core_usable_grant(
        grant, fences, now=now, min_remaining_seconds=min_remaining_seconds
    )
    pool_id = _grant_target(grant, expected_pool_id)
    if not usable_in_core or pool_id is None:
        return False
    return _handed_to([fence for fence in fences if fence.pool_id == pool_id], owner_hub_id)
