# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict federation policy and certificate material
"""Validate captured federation-store and certificate bytes."""

from __future__ import annotations

import math
from collections.abc import Mapping
from hashlib import sha256
from pathlib import Path
from typing import cast

from synapse_channel.federation_api.identity import (
    certificate_sha256_pin_from_der,
)
from synapse_channel.federation_api.models import (
    FederationPeer,
)
from synapse_channel.federation_api.peers import (
    STORE_VERSION,
    FederationBundle,
    peer_from_dict,
)

from synapse_fleet.trust_config import (
    FleetTrustError,
    parse_json_object,
    require_nonempty_string,
)

_ALLOWED_STORE_RECORD_FIELDS = frozenset(
    {
        "domain_id",
        "namespaces",
        "certificate_pins",
        "signing_key_ids",
        "scope_grants",
        "expires_at",
        "revoked",
        "provenance",
    }
)
_ALLOWED_PROVENANCE_FIELDS = frozenset({"source", "imported_at", "confirmed_by"})


def _finite_number(value: object, label: str) -> float:
    """Return a finite exact JSON number, rejecting booleans and overflow."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FleetTrustError(f"{label} must be a number")
    try:
        number = float(value)
    except OverflowError as exc:
        raise FleetTrustError(f"{label} must be finite") from exc
    if not math.isfinite(number):
        raise FleetTrustError(f"{label} must be finite")
    return number


def _strict_string_list(entry: Mapping[str, object], field: str) -> None:
    """Validate an optional JSON array containing strings only."""
    value = entry.get(field, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise FleetTrustError(f"federation record field {field!r} must be a string list")


def _validate_store_record(entry: dict[str, object]) -> None:
    """Validate all version-one record types before the core parser sees them."""
    unknown = set(entry) - _ALLOWED_STORE_RECORD_FIELDS
    if unknown:
        raise FleetTrustError(f"federation record has unknown fields: {', '.join(sorted(unknown))}")
    require_nonempty_string(entry.get("domain_id"), "federation record domain_id")
    for field in ("namespaces", "certificate_pins", "signing_key_ids"):
        _strict_string_list(entry, field)
    grants = entry.get("scope_grants", [])
    if not isinstance(grants, list):
        raise FleetTrustError("federation record field 'scope_grants' must be a list")
    for grant in grants:
        if not isinstance(grant, dict) or set(grant) != {"verb", "namespace"}:
            raise FleetTrustError(
                "each federation scope grant must contain only 'verb' and 'namespace'"
            )
        require_nonempty_string(grant.get("verb"), "scope grant verb")
        require_nonempty_string(grant.get("namespace"), "scope grant namespace")
    expires_at = entry.get("expires_at")
    if expires_at is not None:
        _finite_number(expires_at, "federation record expires_at")
    revoked = entry.get("revoked", False)
    if not isinstance(revoked, bool):
        raise FleetTrustError("federation record revoked must be a boolean")
    provenance = entry.get("provenance", {})
    if not isinstance(provenance, dict):
        raise FleetTrustError("federation record provenance must be an object")
    unknown_provenance = set(provenance) - _ALLOWED_PROVENANCE_FIELDS
    if unknown_provenance:
        raise FleetTrustError(
            "federation provenance has unknown fields: " + ", ".join(sorted(unknown_provenance))
        )
    for field in ("source", "confirmed_by"):
        if not isinstance(provenance.get(field, ""), str):
            raise FleetTrustError(f"federation provenance {field} must be a string")
    _finite_number(provenance.get("imported_at", 0.0), "federation provenance imported_at")


def parse_federation_store(raw: bytes) -> tuple[FederationBundle, dict[str, FederationPeer]]:
    """Parse a strict version-one federation store.

    Parameters
    ----------
    raw : bytes
        Captured federation-store bytes.

    Returns
    -------
    tuple[FederationBundle, dict[str, FederationPeer]]
        Core policy bundle and its peers keyed by domain id.

    Raises
    ------
    FleetTrustError
        If the schema version, fields, or exact JSON types are invalid.
    """
    document = parse_json_object(raw, "federation store")
    unknown = set(document) - {"version", "records"}
    if unknown:
        raise FleetTrustError(f"federation store has unknown fields: {', '.join(sorted(unknown))}")
    version = document.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version != STORE_VERSION:
        raise FleetTrustError(f"unsupported federation store version: {version!r}")
    raw_records = document.get("records")
    if not isinstance(raw_records, list):
        raise FleetTrustError("federation store must contain a records list")
    peers: dict[str, FederationPeer] = {}
    for raw_record in raw_records:
        if not isinstance(raw_record, dict):
            raise FleetTrustError("each federation record must be an object")
        record = cast("dict[str, object]", raw_record)
        _validate_store_record(record)
        peer = peer_from_dict(record)
        if peer.domain_id in peers:
            raise FleetTrustError(f"duplicate federation domain_id: {peer.domain_id!r}")
        peers[peer.domain_id] = peer
    return FederationBundle(peers.values()), peers


def certificate_material(raw: bytes, path: Path) -> tuple[str, str]:
    """Normalise a captured certificate and compute its DER pin.

    Parameters
    ----------
    raw : bytes
        Captured PEM or DER certificate bytes.
    path : Path
        Operator-facing certificate source used in errors.

    Returns
    -------
    tuple[str, str]
        Normalised PEM and the core-compatible SHA-256 pin.

    Raises
    ------
    FleetTrustError
        If cryptography support is unavailable or the certificate is invalid.
    """
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
    except ModuleNotFoundError as exc:
        raise FleetTrustError(
            "mutual-TLS support requires the optional 'cryptography' dependency;"
            " install synapse-channel-fleet[mtls]"
        ) from exc
    try:
        try:
            certificate = x509.load_pem_x509_certificate(raw)
        except ValueError:
            certificate = x509.load_der_x509_certificate(raw)
    except ValueError as exc:
        raise FleetTrustError(f"peer certificate unusable ({path}): {exc}") from exc
    der = certificate.public_bytes(Encoding.DER)
    pem = certificate.public_bytes(Encoding.PEM).decode("ascii")
    return pem, certificate_sha256_pin_from_der(der)


def generation_digest(*payloads: bytes) -> str:
    """Hash length-delimited snapshot inputs into one generation.

    Parameters
    ----------
    *payloads : bytes
        Captured config, store, and certificate byte strings.

    Returns
    -------
    str
        Lowercase SHA-256 hexadecimal digest.
    """
    digest = sha256()
    for payload in payloads:
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)
    return digest.hexdigest()
