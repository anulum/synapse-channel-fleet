# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — live pool headroom beside the advertised pool options
"""Add the owner's live headroom reading to each advertised pool option the operator linked.

An entitlement advertisement names a pool by its owner's alias; Core's spend
``status`` read names it by its spend pool id. Only the operator knows which
alias is which pool, so a reading is added only through a ``pool_links`` entry
of the Fleet config. Each option then carries one of:

- ``found``: the owner's reading (bound, settled, outstanding, headroom, unit,
  window, reading time), for a grantee hub of the pool;
- ``not_found``: the owner gave no reading (not a grantee or an unknown pool);
- ``unavailable``: the owner could not be read, with the reason; never shown as
  zero. An owner older than the status action refuses it as unknown, so it is
  reported here;
- ``not_linked``: the operator has not linked this alias.

One read is made per (peer, pool), however many windows share it. Readings are
advisory like the advertisements: nothing is reserved or written.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import cast

from synapse_fleet.claim_forwarding import RetryPolicy
from synapse_fleet.federation_trust import FleetTrustError
from synapse_fleet.fleet_config import FleetConfig, PoolLinkConfig
from synapse_fleet.ops_view import FAILED, NOT_APPLICABLE, OK, UNKNOWN, Check
from synapse_fleet.pinned_transport import PinnedTransportError
from synapse_fleet.pool_adverts import PoolAdvice, PoolOption, render_pool_advice
from synapse_fleet.spend_client import SpendOwnerUnavailable
from synapse_fleet.spend_client_config import spend_client_for
from synapse_fleet.token_source import TokenSourceError

FOUND = "found"
NOT_FOUND = "not_found"
UNAVAILABLE = "unavailable"
NOT_LINKED = "not_linked"

StatusRead = Callable[[str, str], Awaitable[Mapping[str, object]]]
"""One owner read: ``(peer_id, pool_id)`` → Core's ``{"found": …, "status": {…}}`` answer."""


class LiveReadError(RuntimeError):
    """A live read could not be made; the message is the operator-facing reason."""


@dataclass(frozen=True)
class LiveReading:
    """What the owner said about one linked pool, or why there is no reading.

    Attributes
    ----------
    state : str
        ``found``, ``not_found``, ``unavailable`` or ``not_linked``.
    pool_id : str | None, default=None
        The linked spend pool id; ``None`` when not linked.
    status : Mapping[str, object] | None, default=None
        The owner's reading when found.
    reason : str | None, default=None
        Why the owner could not be read, when unavailable.
    """

    state: str
    pool_id: str | None = None
    status: Mapping[str, object] | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Return the JSON form; absent parts are left out."""
        document: dict[str, object] = {"state": self.state}
        if self.pool_id is not None:
            document["pool_id"] = self.pool_id
        if self.status is not None:
            document["status"] = dict(self.status)
        if self.reason is not None:
            document["reason"] = self.reason
        return document

    def describe(self) -> str:
        """Return the one-line operator form."""
        if self.state == FOUND and self.status is not None:
            return (
                f"live: headroom {self.status.get('headroom')} {self.status.get('unit', '')}"
                f" of {self.status.get('bound')} (pool {self.pool_id},"
                f" as of {self.status.get('as_of')})"
            )
        if self.state == UNAVAILABLE:
            return f"live: unavailable ({self.reason})"
        if self.state == NOT_FOUND:
            return f"live: no reading for pool {self.pool_id}"
        return "live: not linked"


def _options(advice: PoolAdvice) -> tuple[PoolOption, ...]:
    """Return every option the advice shows, candidates first."""
    return (*advice.candidates, *advice.excluded)


async def read_live(
    options: Iterable[PoolOption],
    links: Sequence[PoolLinkConfig],
    read: StatusRead,
) -> dict[tuple[str, str], LiveReading]:
    """Read each linked pool once and return a reading per (peer, alias) shown.

    Parameters
    ----------
    options : Iterable[PoolOption]
        The options the advice shows.
    links : Sequence[PoolLinkConfig]
        The operator's alias-to-pool links.
    read : StatusRead
        The owner read; it raises :class:`LiveReadError` when the owner cannot be read.

    Returns
    -------
    dict[tuple[str, str], LiveReading]
        ``(peer_id, pool_alias)`` → :class:`LiveReading`.
    """
    linked = {(link.peer_id, link.alias): link.pool_id for link in links}
    by_pool: dict[tuple[str, str], LiveReading] = {}
    readings: dict[tuple[str, str], LiveReading] = {}
    for option in options:
        key = (option.peer_id, option.pool_alias)
        if key in readings:
            continue
        pool_id = linked.get(key)
        if pool_id is None:
            readings[key] = LiveReading(NOT_LINKED)
            continue
        pool_key = (option.peer_id, pool_id)
        if pool_key not in by_pool:
            by_pool[pool_key] = await _read_one(read, option.peer_id, pool_id)
        readings[key] = by_pool[pool_key]
    return readings


async def _read_one(read: StatusRead, peer_id: str, pool_id: str) -> LiveReading:
    """Make one owner read and classify its answer."""
    try:
        answer = await read(peer_id, pool_id)
    except LiveReadError as exc:
        return LiveReading(UNAVAILABLE, pool_id=pool_id, reason=str(exc))
    status = answer.get("status")
    if answer.get("found") is True and isinstance(status, Mapping):
        return LiveReading(FOUND, pool_id=pool_id, status=status)
    return LiveReading(NOT_FOUND, pool_id=pool_id)


async def read_advice_live(
    advice: PoolAdvice, links: Sequence[PoolLinkConfig], read: StatusRead
) -> dict[tuple[str, str], LiveReading]:
    """Return the readings of every option ``advice`` shows; see :func:`read_live`."""
    return await read_live(_options(advice), links, read)


def live_document(
    advice: PoolAdvice, readings: Mapping[tuple[str, str], LiveReading]
) -> dict[str, object]:
    """Return the advice's JSON form with ``live`` added to every option.

    Parameters
    ----------
    advice : PoolAdvice
        Ranked advice.
    readings : Mapping[tuple[str, str], LiveReading]
        ``(peer_id, pool_alias)`` → reading, for every option shown.

    Returns
    -------
    dict[str, object]
        The advisory document, each option carrying its ``live`` reading.
    """
    document = advice.to_dict()
    for section, options in (("candidates", advice.candidates), ("excluded", advice.excluded)):
        rendered = cast("list[dict[str, object]]", document[section])
        for entry, option in zip(rendered, options, strict=True):
            entry["live"] = readings[(option.peer_id, option.pool_alias)].to_dict()
    return document


def render_live_lines(
    advice: PoolAdvice, readings: Mapping[tuple[str, str], LiveReading]
) -> list[str]:
    """Return one operator line per (peer, alias) shown, in the advice's order."""
    lines = ["live readings (advisory; nothing is reserved):"]
    shown: set[tuple[str, str]] = set()
    for option in _options(advice):
        key = (option.peer_id, option.pool_alias)
        if key not in shown:
            shown.add(key)
            lines.append(f"  {option.pool_alias}@{option.peer_id} {readings[key].describe()}")
    return lines


def owner_reader(config: FleetConfig, *, timeout: float, attempts: int) -> StatusRead:
    """Return the owner read over each peer's configured spend client.

    A client is built per read, so one peer's unusable token or trust only makes
    that peer's readings unavailable.

    Parameters
    ----------
    config : FleetConfig
        Validated Fleet configuration whose peers own the linked pools.
    timeout : float
        Seconds per attempt.
    attempts : int
        Total transport attempts per read.

    Returns
    -------
    StatusRead
        ``read(peer_id, pool_id)``; raises :class:`LiveReadError` with the reason.
    """
    peers = {peer.peer_id: peer for peer in config.peers}
    retry = RetryPolicy(attempts=attempts)

    async def read(peer_id: str, pool_id: str) -> Mapping[str, object]:
        try:
            client = spend_client_for(config, peers[peer_id], retry=retry, timeout=timeout)
            return await client.status(pool_id)
        except (
            FleetTrustError,
            PinnedTransportError,
            SpendOwnerUnavailable,
            TokenSourceError,
            ValueError,
        ) as exc:
            raise LiveReadError(str(exc)) from exc

    return read


def live_report(
    advice: PoolAdvice, config: FleetConfig, *, timeout: float, attempts: int, as_json: bool
) -> str:
    """Read every linked pool shown in ``advice`` and render the advice with the readings.

    Parameters
    ----------
    advice : PoolAdvice
        Ranked advice.
    config : FleetConfig
        Validated Fleet configuration holding the peers and ``pool_links``.
    timeout : float
        Seconds per attempt.
    attempts : int
        Total transport attempts per read.
    as_json : bool
        One JSON document instead of operator text.

    Returns
    -------
    str
        The rendered report, ending with a newline.
    """
    readings = asyncio.run(
        read_advice_live(
            advice, config.pool_links, owner_reader(config, timeout=timeout, attempts=attempts)
        )
    )
    if as_json:
        return json.dumps(live_document(advice, readings), sort_keys=True) + "\n"
    return render_pool_advice(advice) + "\n".join(render_live_lines(advice, readings)) + "\n"


def _as_of(status: Mapping[str, object]) -> float | None:
    """Return the reading's ``as_of`` as a POSIX time, or ``None``."""
    value = status.get("as_of")
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


async def reservation_checks(links: Sequence[PoolLinkConfig], read: StatusRead) -> list[Check]:
    """Return one ``reservation_balance`` check per linked pool, each read once.

    ``found`` is ``ok`` with the headroom; ``not_found`` is ``failed`` (this hub is
    not a grantee, the pool is unknown, or the owner is older than the action);
    an owner that cannot be read is ``unknown``. Without links the single check is
    ``not_applicable``.

    Parameters
    ----------
    links : Sequence[PoolLinkConfig]
        The operator's alias-to-pool links.
    read : StatusRead
        The owner read.

    Returns
    -------
    list[Check]
        The reservation checks.
    """
    if not links:
        return [
            Check("reservation_balance", NOT_APPLICABLE, "spend status", detail="no pool_links")
        ]
    checks: list[Check] = []
    seen: set[tuple[str, str]] = set()
    for link in links:
        if (link.peer_id, link.pool_id) in seen:
            continue
        seen.add((link.peer_id, link.pool_id))
        reading = await _read_one(read, link.peer_id, link.pool_id)
        where = f"pool {link.pool_id}"
        if reading.state == FOUND and reading.status is not None:
            status = reading.status
            detail = f"{where}: headroom {status.get('headroom')} {status.get('unit', '')}".strip()
            checks.append(
                Check(
                    "reservation_balance",
                    OK,
                    "spend status",
                    link.peer_id,
                    _as_of(status),
                    detail,
                    subject=link.pool_id,
                )
            )
        elif reading.state == NOT_FOUND:
            checks.append(
                Check(
                    "reservation_balance",
                    FAILED,
                    "spend status",
                    link.peer_id,
                    detail=f"{where}: no reading (not a grantee or unknown pool)",
                    subject=link.pool_id,
                )
            )
        else:
            checks.append(
                Check(
                    "reservation_balance",
                    UNKNOWN,
                    "spend status",
                    link.peer_id,
                    detail=f"{where}: {reading.reason}",
                    subject=link.pool_id,
                )
            )
    return checks


def live_reservation_checks(config: FleetConfig, *, timeout: float, attempts: int) -> list[Check]:
    """Read every linked pool once and return its ``reservation_balance`` check."""
    return asyncio.run(
        reservation_checks(
            config.pool_links, owner_reader(config, timeout=timeout, attempts=attempts)
        )
    )
