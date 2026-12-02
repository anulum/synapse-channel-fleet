# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — a grant binds to its pool, its request and the owner that answered
"""Core's grant-binding case table, run against Fleet's rule, and the client's request binding.

The first three tests copy Core's case table for ``usable_grant(…, expected_pool_id=…,
owner_hub_id=…)`` (equivocation in both orders, with and without an owner, and an
earlier equivocation settled by a later single revocation). When Fleet admits a Core
release with that rule and delegates to it, these tests must pass unchanged.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from synapse_channel.core.spend_epoch import (
    OwnerRevocation,
    SpendEpochError,
    sign_owner_revocation,
    verify_owner_revocation,
)
from websockets.asyncio.server import ServerConnection, serve

from spend_owner_support import OPERATOR_KEY, OPERATOR_KEYS, reservation
from synapse_fleet.claim_forwarding import RetryPolicy
from synapse_fleet.spend_client import ResilientSpendClient
from synapse_fleet.spend_grant import usable_grant

OWNER = "hub-owner"
NEW_OWNER = "hub-new"
T0 = datetime(2026, 10, 1, 12, tzinfo=UTC)
LATER = (T0 + timedelta(hours=1)).isoformat()
FAST = RetryPolicy(attempts=1, initial_backoff=0.01, max_backoff=0.02)


def _revocation(revoked: int, new_owner: str, pool_id: str = "pool-a") -> OwnerRevocation:
    body = {
        "pool_id": pool_id,
        "revoked_epoch": revoked,
        "new_epoch": revoked + 1,
        "new_owner_hub_id": new_owner,
        "ledger_sequence": 3,
        "ledger_digest": "0" * 64,
        "attestation": "host_retired",
        "cause": "old owner host lost",
        "issued_at": "2026-10-01T13:00:00Z",
    }
    signed = sign_owner_revocation(body, OPERATOR_KEY, "operator-1")
    return verify_owner_revocation(signed, OPERATOR_KEYS)


def _grant(**overrides: Any) -> dict[str, Any]:
    grant: dict[str, Any] = {"admitted": True, "pool_id": "pool-a", "epoch": 2, "expires_at": LATER}
    grant.update(overrides)
    return {key: value for key, value in grant.items() if value is not None}


@pytest.mark.parametrize(
    "grant",
    [
        _grant(pool_id=None, epoch=1),
        _grant(pool_id="", epoch=1),
        _grant(pool_id="bad id", epoch=1),
        _grant(pool_id=7, epoch=1),
        _grant(epoch=0),
        _grant(pool_id="pool-other", epoch=-5),
    ],
    ids=["no-pool", "empty-pool", "bad-pool", "number-pool", "epoch-0", "negative-epoch"],
)
def test_a_grant_without_a_valid_pool_or_epoch_is_never_usable(grant: dict[str, Any]) -> None:
    """Missing, empty or malformed pools and epochs below 1 fail closed, even unrevoked."""
    fence = _revocation(1, NEW_OWNER)
    assert usable_grant(grant, [fence], now=T0) is False
    assert usable_grant(grant, [], now=T0) is False
    assert usable_grant(_grant(), [fence], now=T0) is True


def test_a_caller_binds_the_grant_to_its_pool_and_to_the_owner_that_answered() -> None:
    """``expected_pool_id`` and ``owner_hub_id`` refuse another pool and a superseded owner."""
    first = _revocation(1, NEW_OWNER)
    second = _revocation(2, "hub-third")
    elsewhere = _revocation(1, "hub-fourth", pool_id="pool-b")
    other_pool = _grant(pool_id="pool-other", epoch=1)
    assert usable_grant(other_pool, [first], now=T0) is True  # no fence names pool-other
    assert usable_grant(other_pool, [first], now=T0, expected_pool_id="pool-a") is False
    assert usable_grant(_grant(), [first], now=T0, expected_pool_id="pool-a") is True

    assert usable_grant(_grant(), [first], now=T0, owner_hub_id=OWNER) is False
    assert usable_grant(_grant(), [first], now=T0, owner_hub_id=NEW_OWNER) is True
    third = _grant(epoch=3)
    for fences in ([first, second], [second, first]):
        assert usable_grant(third, fences, now=T0, owner_hub_id=NEW_OWNER) is False
        assert usable_grant(third, fences, now=T0, owner_hub_id="hub-third") is True
    assert usable_grant(_grant(), [elsewhere], now=T0, owner_hub_id=OWNER) is True
    assert usable_grant(_grant(), [], now=T0, owner_hub_id=OWNER) is True


@pytest.mark.parametrize("owner_hub_id", [None, "hub-A", "hub-B"])
def test_an_equivocating_latest_revocation_makes_no_grant_usable(owner_hub_id: str | None) -> None:
    """Two verified revocations of the latest epoch naming different owners fail closed.

    The answer does not depend on their order. A later single revocation settles it.
    """
    to_a, to_b = _revocation(1, "hub-A"), _revocation(1, "hub-B")
    for fences in ([to_a, to_b], [to_b, to_a]):
        assert usable_grant(_grant(), fences, now=T0, owner_hub_id=owner_hub_id) is False
    settled = _revocation(2, "hub-C")
    for fences in ([to_a, to_b, settled], [settled, to_b, to_a]):
        assert usable_grant(_grant(epoch=3), fences, now=T0, owner_hub_id="hub-C") is True
        assert usable_grant(_grant(epoch=3), fences, now=T0) is True
        assert usable_grant(_grant(epoch=3), fences, now=T0, owner_hub_id="hub-A") is False


def test_core_checks_still_decide_first() -> None:
    """Expiry, epoch fencing and Core's argument checks hold before the binding rules."""
    assert usable_grant(_grant(expires_at=T0.isoformat()), [], now=T0) is False
    assert (
        usable_grant(_grant(), [_revocation(2, NEW_OWNER)], now=T0, owner_hub_id=NEW_OWNER) is False
    )
    assert usable_grant(_grant(admitted=False), [], now=T0) is False
    assert usable_grant(_grant(epoch=True), [], now=T0) is False
    with pytest.raises(SpendEpochError, match="UTC offset"):
        usable_grant(_grant(pool_id="bad id"), [], now=T0.replace(tzinfo=None))
    with pytest.raises(SpendEpochError, match="non-negative"):
        usable_grant(_grant(), [], now=T0, min_remaining_seconds=-1)


def _answer(**overrides: object) -> dict[str, object]:
    """An owner's grant for ``reservation()``, admitted and fully bound unless overridden."""
    answer: dict[str, object] = {
        "admitted": True,
        "reservation_id": "rsv-bound",
        "pool_id": "pool-a",
        "epoch": 2,
        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        "unit": "USD",
    }
    answer.update(overrides)
    return {key: value for key, value in answer.items() if value is not None}


async def _reserve(
    answer: Mapping[str, object],
    *,
    request: Mapping[str, Any] | None = None,
    revocations: tuple[OwnerRevocation, ...] = (),
    owner_hub_id: str = OWNER,
) -> tuple[bool, bool]:
    """Ask a real websocket owner that answers ``answer``; return (admitted, usable)."""

    async def handler(connection: ServerConnection) -> None:
        await connection.recv()
        await connection.send(
            json.dumps({"type": "spend_result", "spend_action": "reserve", "spend_result": answer})
        )

    async with serve(handler, "127.0.0.1", 0) as server:
        uri = f"ws://127.0.0.1:{next(iter(server.sockets)).getsockname()[1]}"
        client = ResilientSpendClient(
            uri=uri,
            local_id="fleet-a",
            owner_hub_id=owner_hub_id,
            retry=FAST,
            revocations=lambda: revocations,
        )
        outcome = await client.reserve(reservation() if request is None else request)
    return outcome.admitted, outcome.usable


async def test_a_bound_grant_from_the_answering_owner_is_usable() -> None:
    """The control: a grant for the request, from an owner no revocation supersedes."""
    assert await _reserve(_answer()) == (True, True)
    longest = "rsv:a/b@c." + "x" * 118  # 128 characters of Core's token alphabet
    assert await _reserve(_answer(reservation_id=longest)) == (True, True)
    assert await _reserve(_answer(), revocations=(_revocation(1, OWNER),)) == (True, True)


@pytest.mark.parametrize(
    "answer",
    [
        _answer(pool_id="pool-other"),
        _answer(unit="EUR"),
        _answer(unit=None),
        _answer(reservation_id=""),
        _answer(reservation_id=None),
        _answer(reservation_id=7),
        _answer(reservation_id=" "),
        _answer(reservation_id="rsv bound"),
        _answer(reservation_id="rsv-bound\n"),
        _answer(reservation_id="rsv-" + "x" * 125),
        _answer(reservation_id="rsv#bound"),
        _answer(epoch=0),
        _answer(epoch=-1),
    ],
    ids=[
        "other-pool",
        "other-unit",
        "no-unit",
        "empty-reservation-id",
        "no-reservation-id",
        "number-reservation-id",
        "blank-reservation-id",
        "spaced-reservation-id",
        "newline-reservation-id",
        "long-reservation-id",
        "symbol-reservation-id",
        "epoch-0",
        "negative-epoch",
    ],
)
async def test_an_admitted_answer_that_does_not_answer_the_request_is_not_usable(
    answer: dict[str, object],
) -> None:
    """Another pool or unit, a reservation id that is not a plain token, or an epoch below 1.

    A reservation id must be what Core's ``settle`` accepts (``[A-Za-z0-9._:/@-]{1,128}``),
    so a usable grant is always one the follower can settle.
    """
    assert await _reserve(answer) == (True, False)


async def test_a_request_without_a_pool_or_unit_binds_no_grant() -> None:
    """A grant can be bound only to a request that names its pool and unit."""
    for field in ("pool_id", "unit"):
        request = {key: value for key, value in reservation().items() if key != field}
        assert await _reserve(_answer(), request=request) == (True, False)
    assert await _reserve(_answer(), request=reservation(pool_id=7)) == (True, False)


async def test_a_superseded_or_equivocated_owner_is_not_usable() -> None:
    """After a revocation only the named new owner's grant counts; an equivocation, none."""
    handed = (_revocation(1, NEW_OWNER),)
    assert await _reserve(_answer(), revocations=handed) == (True, False)  # OWNER answered
    assert await _reserve(_answer(), revocations=handed, owner_hub_id=NEW_OWNER) == (True, True)
    split = (_revocation(1, "hub-A"), _revocation(1, "hub-B"))
    for answering in ("hub-A", "hub-B", OWNER):
        assert await _reserve(_answer(), revocations=split, owner_hub_id=answering) == (True, False)
        assert await _reserve(
            _answer(), revocations=tuple(reversed(split)), owner_hub_id=answering
        ) == (True, False)
