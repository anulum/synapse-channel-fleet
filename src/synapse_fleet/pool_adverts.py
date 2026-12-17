# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — advisory pool planning from mirrored advertisements
"""Fold hub owners' redacted pool advertisements into advisory, ranked options.

A hub owner may advertise one pool of its private entitlement ledger under an
alias (Core ``synapse entitlements advertise``). The hub journals it as an
audit-only ``entitlement_advert`` row, which Fleet mirrors like any other event.
This module reads those rows from the local mirror only, with no network, and:

- validates each row with Core's :func:`validate_advert`, the same schema check the
  hub applied. A malformed row is reported as rejected, never used silently;
- keeps the latest advertisement per (peer hub, pool alias), because each is a full
  snapshot of that pool;
- refuses an alias advertised by two hubs as conflicting authority. Both are
  excluded, because Fleet cannot tell which owner is right;
- marks an advertisement stale when its ``as_of`` is older than the allowed age.
  A stale option is shown with its reason, never dropped;
- ranks the remaining current windows by expiry, then remaining-balance bucket,
  and lists every other window with the reasons it was excluded.

Nothing here grants, reserves or spends anything: the result is advisory only.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import cast

from synapse_channel.federation_api.health import (
    EntitlementAdvertError,
    validate_advert,
)
from synapse_channel.federation_api.models import (
    EventKind,
    HubEvent,
)

from synapse_fleet.journal_public_view import viewed_hub_events
from synapse_fleet.journal_snapshot import read_mirror_plan

ADVISORY_NOTICE = "pool options are advisory; they never grant, reserve or spend anything"
DEFAULT_MAX_AGE_SECONDS = 86_400.0
"""Default age after which an advertisement is reported stale."""

_PAYLOAD_FIELDS = frozenset({"advertiser", "advertiser_key_id", "hub_id", "advert"})
_BUCKET_RANK = {">50%": 0, "10-50%": 1, "<10%": 2, "unknown": 3}


@dataclass(frozen=True)
class PoolAdvertisement:
    """The latest valid advertisement one peer hub holds for one pool alias."""

    peer_id: str
    seq: int
    advertiser: str
    hub_id: str
    advert: Mapping[str, object]

    @property
    def pool_alias(self) -> str:
        """Return the owner-chosen alias."""
        return str(self.advert["pool_alias"])


@dataclass(frozen=True)
class RejectedAdvertisement:
    """A mirrored advertisement row that failed validation."""

    peer_id: str
    seq: int
    reason: str


@dataclass(frozen=True)
class PoolAdvertFold:
    """Advertisements folded from the mirror, with rejections and conflicts."""

    adverts: tuple[PoolAdvertisement, ...]
    rejected: tuple[RejectedAdvertisement, ...]
    conflicts: Mapping[str, tuple[str, ...]]


def fold_pool_adverts(events: Iterable[HubEvent]) -> PoolAdvertFold:
    """Fold mirrored ``entitlement_advert`` rows; other kinds are ignored.

    Parameters
    ----------
    events : Iterable[HubEvent]
        Mirrored events; ``hub_id`` is the peer the row was mirrored from.

    Returns
    -------
    PoolAdvertFold
        The latest valid advertisement per (peer, alias), every rejected row, and
        each alias that more than one peer advertises.
    """
    latest: dict[tuple[str, str], PoolAdvertisement] = {}
    rejected: list[RejectedAdvertisement] = []
    for event in events:
        if event.kind != EventKind.ENTITLEMENT_ADVERT:
            continue
        payload = event.payload
        if set(payload) != _PAYLOAD_FIELDS:
            rejected.append(
                RejectedAdvertisement(event.hub_id, event.seq, "row has unexpected fields")
            )
            continue
        try:
            advert = validate_advert(payload["advert"])
        except EntitlementAdvertError as exc:
            rejected.append(RejectedAdvertisement(event.hub_id, event.seq, str(exc)))
            continue
        candidate = PoolAdvertisement(
            peer_id=event.hub_id,
            seq=event.seq,
            advertiser=str(payload["advertiser"]),
            hub_id=str(payload["hub_id"]),
            advert=advert,
        )
        key = (event.hub_id, candidate.pool_alias)
        current = latest.get(key)
        if current is None or candidate.seq > current.seq:
            latest[key] = candidate
    peers_by_alias: dict[str, set[str]] = {}
    for peer_id, alias in latest:
        peers_by_alias.setdefault(alias, set()).add(peer_id)
    conflicts = {
        alias: tuple(sorted(peers))
        for alias, peers in sorted(peers_by_alias.items())
        if len(peers) > 1
    }
    return PoolAdvertFold(
        adverts=tuple(latest[key] for key in sorted(latest)),
        rejected=tuple(sorted(rejected, key=lambda item: (item.peer_id, item.seq))),
        conflicts=conflicts,
    )


@dataclass(frozen=True)
class PoolOption:
    """One advertised window and why it is, or is not, a candidate."""

    peer_id: str
    pool_alias: str
    window_ref: str
    ends_at: str
    remaining_bucket: str
    balance_evidence: str
    advert_age_seconds: float
    stale: bool
    excluded: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Return the JSON-shaped option."""
        return {
            "peer_id": self.peer_id,
            "pool_alias": self.pool_alias,
            "window_ref": self.window_ref,
            "ends_at": self.ends_at,
            "remaining_bucket": self.remaining_bucket,
            "balance_evidence": self.balance_evidence,
            "advert_age_seconds": self.advert_age_seconds,
            "stale": self.stale,
            "excluded": list(self.excluded),
        }


@dataclass(frozen=True)
class PoolAdvice:
    """Ranked candidate windows, excluded windows and fold diagnostics."""

    candidates: tuple[PoolOption, ...]
    excluded: tuple[PoolOption, ...]
    conflicts: Mapping[str, tuple[str, ...]]
    rejected: tuple[RejectedAdvertisement, ...]
    filters: Mapping[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        """Return the JSON-shaped advice, advisory notice included."""
        return {
            "advisory": ADVISORY_NOTICE,
            "filters": dict(self.filters),
            "candidates": [option.to_dict() for option in self.candidates],
            "excluded": [option.to_dict() for option in self.excluded],
            "conflicts": {alias: list(peers) for alias, peers in self.conflicts.items()},
            "rejected": [
                {"peer_id": item.peer_id, "seq": item.seq, "reason": item.reason}
                for item in self.rejected
            ],
        }


def _timestamp(value: object) -> float:
    """Return the POSIX time of an already-validated ISO-8601 string."""
    text = str(value)
    return datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text).timestamp()


def advise_pools(
    fold: PoolAdvertFold,
    *,
    now: float,
    project: str | None = None,
    capability: str | None = None,
    resource_kind: str | None = None,
    unit: str | None = None,
    max_age_seconds: float = DEFAULT_MAX_AGE_SECONDS,
) -> PoolAdvice:
    """Rank advertised windows for the given filters; exclude the rest with reasons.

    Parameters
    ----------
    fold : PoolAdvertFold
        Folded mirror advertisements.
    now : float
        POSIX evaluation time.
    project : str | None, default=None
        Required project; a window whose pool does not serve it is excluded.
    capability : str | None, default=None
        Required capability; a window whose pool does not offer it is excluded.
    resource_kind : str | None, default=None
        Required resource kind; a window whose pool has another is excluded.
    unit : str | None, default=None
        Required unit; a window whose pool counts in another is excluded.
    max_age_seconds : float, default=DEFAULT_MAX_AGE_SECONDS
        An advertisement older than this is stale and excluded.

    Returns
    -------
    PoolAdvice
        Candidates sorted by expiry, then bucket, then peer and alias; every other
        window with its exclusion reasons.

    Raises
    ------
    ValueError
        If ``max_age_seconds`` is not a positive finite number.
    """
    if not math.isfinite(max_age_seconds) or max_age_seconds <= 0:
        raise ValueError("max age must be a positive number of seconds")
    candidates: list[PoolOption] = []
    excluded: list[PoolOption] = []
    for item in fold.adverts:
        advert = item.advert
        age = max(0.0, now - _timestamp(advert["as_of"]))
        stale = age > max_age_seconds
        pool_reasons: list[str] = []
        if item.pool_alias in fold.conflicts:
            pool_reasons.append("conflicting_authority")
        if not advert["account_usable"]:
            pool_reasons.append("account_unusable")
        if stale:
            pool_reasons.append("stale")
        requirements = (
            ("project_not_eligible", project, advert["eligible_projects"]),
            ("capability_missing", capability, advert["capabilities"]),
        )
        for reason, wanted, offered in requirements:
            if wanted is not None and wanted not in cast("list[str]", offered):
                pool_reasons.append(reason)
        if resource_kind is not None and advert["resource_kind"] != resource_kind:
            pool_reasons.append("resource_kind_mismatch")
        if unit is not None and advert["unit"] != unit:
            pool_reasons.append("unit_mismatch")
        for window in cast("list[Mapping[str, object]]", advert["windows"]):
            reasons = list(pool_reasons)
            if not window["current"]:
                reasons.append("not_current")
            elif window["remaining_bucket"] == "depleted":
                reasons.append("depleted")
            option = PoolOption(
                peer_id=item.peer_id,
                pool_alias=item.pool_alias,
                window_ref=str(window["window_ref"]),
                ends_at=str(window["ends_at"]),
                remaining_bucket=str(window["remaining_bucket"]),
                balance_evidence=str(window["balance_evidence"]),
                advert_age_seconds=age,
                stale=stale,
                excluded=tuple(reasons),
            )
            (excluded if reasons else candidates).append(option)
    candidates.sort(
        key=lambda option: (
            _timestamp(option.ends_at),
            _BUCKET_RANK[option.remaining_bucket],
            option.peer_id,
            option.pool_alias,
        )
    )
    excluded.sort(key=lambda option: (option.peer_id, option.pool_alias, option.window_ref))
    filters: dict[str, object] = {"max_age_seconds": max_age_seconds}
    for name, value in (
        ("project", project),
        ("capability", capability),
        ("resource_kind", resource_kind),
        ("unit", unit),
    ):
        if value is not None:
            filters[name] = value
    return PoolAdvice(
        candidates=tuple(candidates),
        excluded=tuple(excluded),
        conflicts=fold.conflicts,
        rejected=fold.rejected,
        filters=filters,
    )


def mirrored_events(state_dir: str | Path) -> tuple[HubEvent, ...]:
    """Return the public view of the verified retained mirror.

    The mirror is the checkpoint anchors plus each peer's suffix; a row an older
    Fleet journalled raw is returned as its public view, like every other row.

    Parameters
    ----------
    state_dir : str | Path
        Sync-daemon state directory.

    Returns
    -------
    tuple[HubEvent, ...]
        The view of every retained event, tagged with the peer it was mirrored from.

    Raises
    ------
    JournalIntegrityError
        If the checkpoint or a mirrored journal fails verification, or a peer
        holds an interrupted prune that only a leased recovery may complete.
        The read takes no lease and creates or repairs nothing.
    """
    plan = read_mirror_plan(state_dir).plan
    anchors = plan.checkpoint.anchors if plan.checkpoint is not None else ()
    suffix = tuple(
        HubEvent(hub_id=peer_id, seq=event.seq, ts=event.ts, kind=event.kind, payload=event.payload)
        for peer_id, events in sorted(plan.suffixes.items())
        for event in events
    )
    return viewed_hub_events((*anchors, *suffix))


def render_pool_advice(advice: PoolAdvice) -> str:
    """Render the advice as operator text, advisory notice first.

    Parameters
    ----------
    advice : PoolAdvice
        Ranked advice.

    Returns
    -------
    str
        Human-readable text ending with a newline.
    """
    lines = [f"ADVISORY: {ADVISORY_NOTICE}", ""]
    lines.append(f"candidates ({len(advice.candidates)}):")
    for option in advice.candidates:
        lines.append(
            f"  {option.pool_alias}@{option.peer_id} window {option.window_ref} "
            f"ends {option.ends_at} remaining {option.remaining_bucket} "
            f"({option.balance_evidence})"
        )
    lines.append(f"excluded ({len(advice.excluded)}):")
    for option in advice.excluded:
        lines.append(
            f"  {option.pool_alias}@{option.peer_id} window {option.window_ref}: "
            + ", ".join(option.excluded)
        )
    for alias, peers in advice.conflicts.items():
        lines.append(f"conflict: alias {alias!r} advertised by {', '.join(peers)}")
    for item in advice.rejected:
        lines.append(f"rejected: {item.peer_id} seq {item.seq}: {item.reason}")
    return "\n".join(lines) + "\n"
