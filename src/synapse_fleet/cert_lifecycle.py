# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — federation key/certificate lifecycle
"""Rotate and revoke a peering's certificates and signing keys.

A peering in the federation store holds a SET of accepted certificate
pins and a set of accepted signing-key ids, so rotation is
add-new-then-revoke-old with zero sync downtime: add the incoming pin
(both are accepted during the overlap), deploy the new certificate on the
peer, then remove the old pin. Every mutation here refuses to empty the
last pin or key of an active peering — a peering with no accepted
certificate can never be authorised again, so that is an explicit
revocation, not a silent lockout. Removing a pin/key from a REVOKED
peering is allowed (it grants nothing anyway).

Revocation propagation is immediate by construction: the deny-by-default
authoriser re-samples the store's ``revoked`` flag on every poll, so a
revoke takes effect at the next poll of every follower using the store.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from synapse_channel.federation_api.models import (
    FederationPeer,
    FederationRecord,
)
from synapse_channel.federation_api.peers import (
    load_store,
    save_store,
)


class CertLifecycleError(RuntimeError):
    """A lifecycle operation is invalid, unsafe, or references an absent peering."""


@dataclass(frozen=True)
class RotationState:
    """The rotation-relevant state of one peering.

    Parameters
    ----------
    domain_id : str
        Peer trust-domain id.
    certificate_pins : tuple[str, ...]
        Accepted certificate pins, sorted.
    signing_key_ids : tuple[str, ...]
        Accepted signing-key ids, sorted.
    expires_at : float | None
        Peering expiry (UNIX seconds), or ``None`` when it never expires.
    days_until_expiry : float | None
        Days until expiry from the reference time, or ``None``.
    revoked : bool
        Whether the peering is revoked.
    """

    domain_id: str
    certificate_pins: tuple[str, ...]
    signing_key_ids: tuple[str, ...]
    expires_at: float | None
    days_until_expiry: float | None
    revoked: bool


def pin_for_certfile(certfile: str | Path) -> str:
    """Return the ``sha256:<hex>`` pin of a certificate file.

    Parameters
    ----------
    certfile : str | Path
        PEM or DER certificate path.

    Returns
    -------
    str
        The pin the federation gate compares against.

    Raises
    ------
    CertLifecycleError
        If the mutual-TLS support (``cryptography``) is not installed, or
        the certificate cannot be read.
    """
    try:
        from synapse_channel.federation_api.identity import (
            certificate_sha256_pin,
        )

        return certificate_sha256_pin(certfile)
    except ModuleNotFoundError as exc:
        raise CertLifecycleError(
            "certificate pinning requires the optional 'cryptography' dependency;"
            " install synapse-channel-fleet[mtls]"
        ) from exc
    except (OSError, ValueError) as exc:
        raise CertLifecycleError(f"certificate unusable ({certfile}): {exc}") from exc


def _with_peer(record: FederationRecord, peer: FederationPeer) -> FederationRecord:
    """Return ``record`` with its peer replaced, provenance preserved."""
    return FederationRecord(peer=peer, provenance=record.provenance)


def add_certificate_pin(record: FederationRecord, pin: str) -> FederationRecord:
    """Add an accepted certificate pin (rotation step one).

    Parameters
    ----------
    record : FederationRecord
        The peering to amend.
    pin : str
        A ``sha256:<hex>`` pin.

    Returns
    -------
    FederationRecord
        The peering with ``pin`` accepted (idempotent if already present).
    """
    peer = record.peer
    updated = dataclasses.replace(peer, certificate_pins=peer.certificate_pins | {pin})
    return _with_peer(record, updated)


def remove_certificate_pin(record: FederationRecord, pin: str) -> FederationRecord:
    """Remove an accepted certificate pin (rotation step three).

    Parameters
    ----------
    record : FederationRecord
        The peering to amend.
    pin : str
        The pin to drop.

    Returns
    -------
    FederationRecord
        The peering without ``pin``.

    Raises
    ------
    CertLifecycleError
        If the pin is absent, or removing it would empty the last pin of
        an active (non-revoked) peering.
    """
    peer = record.peer
    if pin not in peer.certificate_pins:
        raise CertLifecycleError(f"pin {pin!r} is not accepted for {peer.domain_id!r}")
    remaining = peer.certificate_pins - {pin}
    if not remaining and not peer.revoked:
        raise CertLifecycleError(
            f"refusing to remove the last certificate pin of active peering"
            f" {peer.domain_id!r}; revoke it instead"
        )
    return _with_peer(record, dataclasses.replace(peer, certificate_pins=remaining))


def add_signing_key(record: FederationRecord, key_id: str) -> FederationRecord:
    """Add an accepted signing-key id (key rotation step one).

    Parameters
    ----------
    record : FederationRecord
        The peering to amend.
    key_id : str
        The signing-key id to accept.

    Returns
    -------
    FederationRecord
        The peering with ``key_id`` accepted (idempotent).
    """
    peer = record.peer
    updated = dataclasses.replace(peer, signing_key_ids=peer.signing_key_ids | {key_id})
    return _with_peer(record, updated)


def remove_signing_key(record: FederationRecord, key_id: str) -> FederationRecord:
    """Remove an accepted signing-key id (key rotation step three).

    Parameters
    ----------
    record : FederationRecord
        The peering to amend.
    key_id : str
        The signing-key id to drop.

    Returns
    -------
    FederationRecord
        The peering without ``key_id``.

    Raises
    ------
    CertLifecycleError
        If the key is absent, or removing it would empty the last key of
        an active (non-revoked) peering.
    """
    peer = record.peer
    if key_id not in peer.signing_key_ids:
        raise CertLifecycleError(f"signing key {key_id!r} is not accepted for {peer.domain_id!r}")
    remaining = peer.signing_key_ids - {key_id}
    if not remaining and not peer.revoked:
        raise CertLifecycleError(
            f"refusing to remove the last signing key of active peering"
            f" {peer.domain_id!r}; revoke it instead"
        )
    return _with_peer(record, dataclasses.replace(peer, signing_key_ids=remaining))


def set_revoked(record: FederationRecord, revoked: bool) -> FederationRecord:
    """Set or clear the peering's revocation flag.

    Parameters
    ----------
    record : FederationRecord
        The peering to amend.
    revoked : bool
        ``True`` to revoke, ``False`` to reinstate.

    Returns
    -------
    FederationRecord
        The amended peering.
    """
    return _with_peer(record, dataclasses.replace(record.peer, revoked=revoked))


def rotation_state(record: FederationRecord, *, now: float) -> RotationState:
    """Summarise a peering's rotation-relevant state.

    Parameters
    ----------
    record : FederationRecord
        The peering to inspect.
    now : float
        Reference wall-clock time for the days-until-expiry calculation.

    Returns
    -------
    RotationState
        Sorted pins/keys, expiry, and revocation.
    """
    peer = record.peer
    expires_at = peer.expires_at
    days_left = None if expires_at is None else (expires_at - now) / 86400.0
    return RotationState(
        domain_id=peer.domain_id,
        certificate_pins=tuple(sorted(peer.certificate_pins)),
        signing_key_ids=tuple(sorted(peer.signing_key_ids)),
        expires_at=expires_at,
        days_until_expiry=days_left,
        revoked=peer.revoked,
    )


def apply_to_store(
    store_path: str | Path,
    domain_id: str,
    mutation: Callable[[FederationRecord], FederationRecord],
    *,
    now: float,
) -> RotationState:
    """Apply one mutation to a named peering and persist the store.

    Parameters
    ----------
    store_path : str | Path
        Federation store file.
    domain_id : str
        The peering to mutate.
    mutation : Callable[[FederationRecord], FederationRecord]
        A pure record transform (one of the lifecycle operations above).
    now : float
        Reference wall-clock time for the returned state's expiry.

    Returns
    -------
    RotationState
        The mutated peering's state after the write.

    Raises
    ------
    CertLifecycleError
        If the store cannot be read or the domain is absent.
    """
    try:
        records = load_store(store_path)
    except Exception as exc:
        raise CertLifecycleError(f"federation store unusable: {exc}") from exc
    record = records.get(domain_id)
    if record is None:
        raise CertLifecycleError(f"no peering for domain {domain_id!r} in the store")
    records[domain_id] = mutation(record)
    save_store(store_path, list(records.values()))
    return rotation_state(records[domain_id], now=now)


def load_rotation_states(store_path: str | Path, *, now: float) -> list[RotationState]:
    """Return the rotation state of every peering, domain-sorted.

    Parameters
    ----------
    store_path : str | Path
        Federation store file.
    now : float
        Reference wall-clock time.

    Returns
    -------
    list[RotationState]
        One entry per peering.

    Raises
    ------
    CertLifecycleError
        If the store cannot be read.
    """
    try:
        records = load_store(store_path)
    except Exception as exc:
        raise CertLifecycleError(f"federation store unusable: {exc}") from exc
    return [rotation_state(records[key], now=now) for key in sorted(records)]
