# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — peer journal-instance validation and codec
"""Validate and encode the journal instance a peer's store reports.

A peer hub's store carries a journal instance: a random identity written once,
with the sequence floor it starts from. A new journal restarts its sequence, so
a mirror that kept reading past its old cursor would silently skip every row
below it. The segment manifest and the checkpoint record the instance a peer is
bound to; this module keeps their one strict representation and the rule that
binds a mirrored peer to the first instance it reports and refuses any change:

- unbound to unbound is allowed, for a peer whose Core reports no instance;
- unbound to an instance binds once;
- an instance to the same instance is unchanged;
- an instance to a different instance, or to none, is refused.
"""

from __future__ import annotations

import re

from synapse_channel.federation_api.models import (
    JournalInstance,
)

from synapse_fleet.journal_codec import JournalIntegrityError

MAX_JOURNAL_FLOOR = 2**63 - 1
"""Largest floor a SQLite sequence can carry."""

_INSTANCE_FIELDS = frozenset({"instance", "floor"})
_INSTANCE_PATTERN = re.compile(r"[0-9a-f]{32}")


def checked_journal_instance(value: object, label: str) -> JournalInstance | None:
    """Return one validated journal instance, or ``None`` for an unbound peer.

    Parameters
    ----------
    value : object
        Candidate instance, normally from a peer fetcher or a decoded record.
    label : str
        Bounded name used in errors.

    Returns
    -------
    JournalInstance or None
        The same value once its identity and floor are proven exact.

    Raises
    ------
    JournalIntegrityError
        If the value is neither ``None`` nor a well-formed ``JournalInstance``.
    """
    if value is None:
        return None
    if not isinstance(value, JournalInstance):
        raise JournalIntegrityError(f"{label} must be a journal instance or null")
    if not isinstance(value.instance, str) or _INSTANCE_PATTERN.fullmatch(value.instance) is None:
        raise JournalIntegrityError(f"{label} identity must be 32 lowercase hexadecimal digits")
    floor = value.floor
    if isinstance(floor, bool) or not isinstance(floor, int) or not 0 <= floor <= MAX_JOURNAL_FLOOR:
        raise JournalIntegrityError(
            f"{label} floor must be an integer within 0-{MAX_JOURNAL_FLOOR}"
        )
    return value


def journal_instance_to_json(instance: JournalInstance | None) -> dict[str, object] | None:
    """Return the strict JSON mapping of one optional instance."""
    if instance is None:
        return None
    return {"instance": instance.instance, "floor": instance.floor}


def journal_instance_from_json(value: object, label: str) -> JournalInstance | None:
    """Decode one exact ``null`` or ``{"instance", "floor"}`` mapping.

    Parameters
    ----------
    value : object
        Candidate decoded JSON value.
    label : str
        Bounded name used in errors.

    Returns
    -------
    JournalInstance or None
        Validated instance, or ``None`` for an unbound peer.

    Raises
    ------
    JournalIntegrityError
        If the mapping has other keys or either field is malformed.
    """
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != _INSTANCE_FIELDS:
        raise JournalIntegrityError(f"{label} fields are invalid")
    return checked_journal_instance(
        JournalInstance(instance=value["instance"], floor=value["floor"]), label
    )


def bound_journal_instance(
    bound: JournalInstance | None,
    observed: JournalInstance | None,
    *,
    peer_id: str,
) -> JournalInstance | None:
    """Apply the binding rule and return the instance the peer stays bound to.

    Parameters
    ----------
    bound : JournalInstance or None
        Instance already recorded for the peer.
    observed : JournalInstance or None
        Instance the peer reported on its latest completed fetch.
    peer_id : str
        Peer named in the refusal.

    Returns
    -------
    JournalInstance or None
        ``observed`` when the peer was unbound, else the unchanged binding.

    Raises
    ------
    JournalIntegrityError
        If a bound peer reports another instance or stops reporting one.
    """
    if bound is None:
        return observed
    if observed is None:
        raise JournalIntegrityError(
            f"peer {peer_id!r} stopped reporting its bound journal instance {bound.instance} "
            f"(floor {bound.floor})"
        )
    if observed != bound:
        raise JournalIntegrityError(
            f"peer {peer_id!r} journal instance changed from {bound.instance} "
            f"(floor {bound.floor}) to {observed.instance} (floor {observed.floor})"
        )
    return bound
