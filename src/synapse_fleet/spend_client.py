# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — reserve and settle on a pool owner hub, surviving lost answers
"""Ask a pool owner hub for reservations and settlements, and never guess a grant.

The owner (a Core hub started with ``--spend-ledger``) is the only authority. This
client adds what a follower needs on an unreliable network:

- **Idempotent retries.** A retry reuses the same key (reservation) or usage reference
  (settlement), so the owner replays its stored answer instead of deciding twice.
- **Recovery of a lost answer.** A timeout is ambiguous: the owner may have committed a
  grant. The client first asks ``query`` for the stored answer, and only then retries.
  It waits the first backoff before that query: the query registers this hub's name on
  a fresh connection, and the owner may still bind the name to the connection that
  timed out until it has noticed the close.
- **No cache.** Every answer comes from the owner. A grant is never served locally.
- **One request at a time.** Each request registers this hub's id on a fresh
  connection, and the owner binds one live socket per name. Concurrent requests from
  one hub would collide ("name conflict"), so a client sends them one at a time.
  Different hubs still reach the owner concurrently.
- **Use boundary.** An admitted grant is *usable* only while it has not expired, with
  a margin for clock skew between this host and the owner, and while no verified owner
  revocation fences its epoch (:func:`synapse_fleet.spend_grant.usable_grant`). It must
  also answer the request that was sent: the same pool and unit, a reservation id that
  is a plain token by Core's rule (so it can be settled) and an epoch of at least 1.
  When the pool has been revoked, the hub that answered must be the one new owner the
  latest revocation names; revocations of that epoch naming different owners make no
  grant of the pool usable. Revocations are read again at every classification. A
  grant that is not usable may still be settled,
  but it must not start new work. A replayed or recovered answer is the owner's
  original grant, so its expiry is checked here, at the time of use.
- **No reservation without revocations.** A client built without a revocation source
  (a Fleet config without its ``spend`` section) refuses to reserve before it sends
  anything, because it could not tell a fenced grant from a usable one. Settlements and
  headroom reads need no revocations.

The client fails closed. When the owner cannot be reached after the configured
attempts it raises :class:`SpendOwnerUnavailable`, and the caller must not start
paid work.
"""

from __future__ import annotations

import asyncio
import math
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast

from synapse_channel.federation_api.identity import (
    PeerRegistrationSigner,
)
from synapse_channel.federation_api.spend import (
    DEFAULT_SPEND_TIMEOUT,
    Connector,
    OwnerRevocation,
    SpendTransportError,
    SpendTransportTimeoutError,
    request_spend,
)

from synapse_fleet.claim_forwarding import RetryPolicy
from synapse_fleet.spend_grant import plain_token, usable_grant

if TYPE_CHECKING:
    from synapse_fleet.pinned_transport import Connector as PinnedConnector

_QUERY_FIELDS = ("pool_id", "seat", "task", "operation", "key")
DEFAULT_MAX_CLOCK_SKEW_SECONDS = 30.0
"""Margin before a grant's expiry within which no new work starts."""


def spend_connector(connector: PinnedConnector) -> Connector:
    """Return a Fleet pinned connector typed for the spend transport.

    :mod:`synapse_fleet.pinned_transport` types its connections as ``object`` because
    several core seams share it. At run time each is a websockets client connection,
    which provides the ``send`` and ``recv`` that :func:`request_spend` uses.
    """
    return cast("Connector", connector)


def _utc_now() -> datetime:
    return datetime.now(UTC)


class SpendOwnerUnavailable(RuntimeError):
    """The pool owner gave no answer within the retry budget; start no paid work."""


class SpendDisabledError(ValueError):
    """No revocation source is configured, so no reservation may be sent."""


@dataclass(frozen=True)
class SpendOutcome:
    """The owner's answer to one reservation, and whether work may start on it.

    Attributes
    ----------
    response : Mapping[str, object]
        The owner's answer exactly as stored: a grant or the uniform refusal.
    admitted : bool
        Whether the owner granted the reservation.
    usable : bool
        Whether new work may start: admitted for the request that was sent, by the
        owner the revocations name, and not fenced by a revocation.
    recovered : bool
        Whether the answer was recovered by ``query`` after a lost reply.
    attempts : int
        Requests sent, including queries.
    """

    response: Mapping[str, object]
    admitted: bool
    usable: bool
    recovered: bool
    attempts: int


class ResilientSpendClient:
    """Reserve and settle on one pool owner hub with bounded, idempotent retries.

    Parameters
    ----------
    uri : str
        The owner hub's websocket URI.
    local_id : str
        This hub's id, as the owner's serving policy grants it.
    owner_hub_id : str
        The owner hub's id (the configured peer id): a grant is usable only when the
        latest verified revocation of its pool, if any, names this hub.
    revocations : Callable[[], Sequence[OwnerRevocation]] | None
        Returns the verified revocations to fence grants with; read on every reserve.
        ``None`` disables reservations: :meth:`reserve` refuses before sending.
    connector : Connector | None, default=None
        A pinned TLS connector for ``wss://``; ``None`` uses the plain client.
    signer : PeerRegistrationSigner | None, default=None
        This hub's identity key, for an identity-key grant.
    token : str | None, default=None
        A connect token for a secured owner.
    retry : RetryPolicy | None, default=None
        Attempts and backoff for transport failures; ``None`` uses the default policy.
    timeout : float, default=DEFAULT_SPEND_TIMEOUT
        Seconds to wait for one answer.
    sleep : Callable[[float], Awaitable[None]], default=asyncio.sleep
        The backoff sleep.
    clock : Callable[[], datetime], default=_utc_now
        The current UTC time, read when an answer is classified.
    max_clock_skew_seconds : float, default=DEFAULT_MAX_CLOCK_SKEW_SECONDS
        A grant closer to its expiry than this is not usable.

    Raises
    ------
    ValueError
        If ``max_clock_skew_seconds`` is negative or not a finite number.
    """

    def __init__(
        self,
        *,
        uri: str,
        local_id: str,
        owner_hub_id: str,
        revocations: Callable[[], Sequence[OwnerRevocation]] | None,
        connector: Connector | None = None,
        signer: PeerRegistrationSigner | None = None,
        token: str | None = None,
        retry: RetryPolicy | None = None,
        timeout: float = DEFAULT_SPEND_TIMEOUT,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], datetime] = _utc_now,
        max_clock_skew_seconds: float = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    ) -> None:
        if not math.isfinite(max_clock_skew_seconds) or max_clock_skew_seconds < 0:
            raise ValueError("max_clock_skew_seconds must be a non-negative number")
        self._uri = uri
        self._local_id = local_id
        self._owner_hub_id = owner_hub_id
        self._connector = connector
        self._signer = signer
        self._token = token
        self._retry = retry or RetryPolicy()
        self._revocations = revocations
        self._timeout = timeout
        self._sleep = sleep
        self._clock = clock
        self._max_clock_skew = max_clock_skew_seconds
        self._one_at_a_time = asyncio.Lock()

    async def _ask(self, action: str, document: Mapping[str, Any]) -> dict[str, Any]:
        options: dict[str, Any] = {
            "uri": self._uri,
            "local_id": self._local_id,
            "token": self._token,
            "timeout": self._timeout,
            "signer": self._signer,
        }
        if self._connector is not None:
            options["connector"] = self._connector
        async with self._one_at_a_time:
            return await request_spend(action, document, **options)

    async def reserve(self, document: Mapping[str, Any]) -> SpendOutcome:
        """Reserve once on the owner, retrying and recovering until it answers.

        Parameters
        ----------
        document : Mapping[str, Any]
            The reservation request sent to the owner.

        Returns
        -------
        SpendOutcome
            The owner's answer, whether it was recovered, the attempts made, and
            whether new work may start on it.

        Raises
        ------
        SpendDisabledError
            When the client has no revocation source; nothing is sent.
        SpendOwnerUnavailable
            When no answer arrives within the retry budget.
        """
        revocations = self._revocations
        if revocations is None:
            raise SpendDisabledError(
                "spend is not configured: no revocation store and pinned keys, so no reservation"
            )
        attempts = 0
        for retry_index in range(self._retry.attempts):
            if retry_index:
                await self._sleep(self._retry.backoff(retry_index))
            attempts += 1
            try:
                answer = await self._ask("reserve", document)
                return self._outcome(document, answer, False, attempts, revocations)
            except SpendTransportTimeoutError:
                attempts += 1
                # Give the owner time to let go of the timed-out connection's name, or the
                # query is refused as a name conflict and the stored answer is never read.
                await self._sleep(self._retry.backoff(1))
                recovered = await self._recover(document)
                if recovered is not None:
                    return self._outcome(document, recovered, True, attempts, revocations)
            except SpendTransportError:
                continue
        raise SpendOwnerUnavailable(
            f"the pool owner at {self._uri!r} did not answer after {attempts} requests"
        )

    async def _recover(self, document: Mapping[str, Any]) -> Mapping[str, object] | None:
        """Return the stored answer for the request's key, or ``None`` if there is none yet."""
        query = {name: document.get(name) for name in _QUERY_FIELDS}
        try:
            found = await self._ask("query", query)
        except SpendTransportError:
            return None
        response = found.get("response")
        return response if found.get("found") is True and isinstance(response, Mapping) else None

    def _outcome(
        self,
        request: Mapping[str, Any],
        response: Mapping[str, object],
        recovered: bool,
        attempts: int,
        revocations: Callable[[], Sequence[OwnerRevocation]],
    ) -> SpendOutcome:
        admitted = response.get("admitted") is True
        return SpendOutcome(
            response=response,
            admitted=admitted,
            usable=admitted
            and self._answers(request, response)
            and usable_grant(
                response,
                revocations(),
                now=self._clock(),
                min_remaining_seconds=self._max_clock_skew,
                expected_pool_id=request.get("pool_id"),
                owner_hub_id=self._owner_hub_id,
            ),
            recovered=recovered,
            attempts=attempts,
        )

    @staticmethod
    def _answers(request: Mapping[str, Any], response: Mapping[str, object]) -> bool:
        """Return whether ``response`` is a grant for ``request``'s pool and unit.

        Its reservation id must be a plain token by Core's rule, the form Core's
        ``settle`` accepts, so a usable grant is always one this follower can settle.
        """
        pool_id = request.get("pool_id")
        unit = request.get("unit")
        return (
            isinstance(pool_id, str)
            and isinstance(unit, str)
            and response.get("unit") == unit
            and plain_token(response.get("reservation_id"))
        )

    async def status(self, pool_id: str) -> Mapping[str, object]:
        """Read one pool's headroom from its owner, retrying on any transport failure.

        The owner answers only a grantee hub of the pool; everyone else, an unknown pool
        and an owner older than the action get ``{"found": False}`` or a refusal. The
        reading holds nothing: a reservation still decides alone.

        Parameters
        ----------
        pool_id : str
            The pool whose headroom is read.

        Returns
        -------
        Mapping[str, object]
            The owner's answer exactly as received.

        Raises
        ------
        SpendOwnerUnavailable
            When no answer arrives within the retry budget, including an owner that
            refuses the action as malformed.
        """
        for retry_index in range(self._retry.attempts):
            if retry_index:
                await self._sleep(self._retry.backoff(retry_index))
            try:
                return await self._ask("status", {"pool_id": pool_id})
            except SpendTransportError:
                continue
        raise SpendOwnerUnavailable(f"the pool owner at {self._uri!r} did not answer a status read")

    async def settle(self, document: Mapping[str, Any]) -> Mapping[str, object]:
        """Settle usage on the owner, retrying on any transport failure.

        A settlement is idempotent per usage reference, so a retry after a lost reply
        returns the owner's stored answer.

        Parameters
        ----------
        document : Mapping[str, Any]
            The settlement request sent to the owner.

        Returns
        -------
        Mapping[str, object]
            The owner's answer exactly as received, the stored one after a retry.

        Raises
        ------
        SpendOwnerUnavailable
            When no answer arrives within the retry budget.
        """
        for retry_index in range(self._retry.attempts):
            if retry_index:
                await self._sleep(self._retry.backoff(retry_index))
            try:
                return await self._ask("settle", document)
            except SpendTransportError:
                continue
        raise SpendOwnerUnavailable(f"the pool owner at {self._uri!r} did not answer a settlement")
