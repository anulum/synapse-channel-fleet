# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — signed licence and pinned certificate checks
"""Validate signed licences, token sources and pinned TLS material."""

from __future__ import annotations

from cryptography import x509

from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
from synapse_fleet.fleet_config import FleetConfig, PeerConfig
from synapse_fleet.licence_gate import LicenceError, verify_licence
from synapse_fleet.maintenance_report import MaintenanceFinding
from synapse_fleet.pinned_transport import PinnedTransportError, pinned_connector_from_pem
from synapse_fleet.token_source import TokenFileSource, TokenSourceError

CERTIFICATE_WARNING_SECONDS = 30 * 86_400
LICENCE_WARNING_SECONDS = 30 * 86_400


def _certificate_dates(material: bytes | str) -> tuple[float, float]:
    """Return the narrowest validity window of all PEM certificates supplied."""
    data = material.encode("ascii") if isinstance(material, str) else material
    marker = b"-----END CERTIFICATE-----"
    parts = data.split(marker)
    certificates = [
        x509.load_pem_x509_certificate(part + marker)
        for part in parts
        if b"-----BEGIN CERTIFICATE-----" in part
    ]
    if not certificates:
        raise ValueError("certificate chain has no PEM certificate")
    return (
        max(cert.not_valid_before_utc.timestamp() for cert in certificates),
        min(cert.not_valid_after_utc.timestamp() for cert in certificates),
    )


def _expiry_finding(
    check: str, first: float, last: float, now: float, *, peer_id: str
) -> MaintenanceFinding:
    """Classify one independently validated certificate validity window."""
    if first > now:
        return MaintenanceFinding(check, "blocked", "certificate_not_yet_valid", peer_id)
    if last <= now:
        return MaintenanceFinding(check, "blocked", "certificate_expired", peer_id)
    if last - now <= CERTIFICATE_WARNING_SECONDS:
        return MaintenanceFinding(check, "warning", "certificate_expires_soon", peer_id)
    return MaintenanceFinding(check, "ok", "certificate_valid", peer_id)


def _material_findings(config: FleetConfig, now: float, *, label: str) -> list[MaintenanceFinding]:
    """Verify signed licence, token sources, pinned trust and certificate dates."""
    findings: list[MaintenanceFinding] = []
    try:
        licence = verify_licence(
            config.licence_file,
            config.licence_trust_store,
            required_hubs=len(config.peers) + 1,
            clock=lambda: now,
        )
    except LicenceError as exc:
        reason = "licence_expired" if "expired" in str(exc) else "licence_invalid"
        findings.append(MaintenanceFinding(f"{label}_licence", "blocked", reason))
    else:
        if licence.expires_at is not None and licence.expires_at - now <= LICENCE_WARNING_SECONDS:
            findings.append(
                MaintenanceFinding(f"{label}_licence", "warning", "licence_expires_soon")
            )
        else:
            findings.append(MaintenanceFinding(f"{label}_licence", "ok", "licence_valid"))
    for peer in config.peers:
        findings.extend(_peer_material_findings(peer, now, label=label))
    return findings


def _peer_material_findings(
    peer: PeerConfig, now: float, *, label: str
) -> list[MaintenanceFinding]:
    """Check one peer's credential source and exact pinned TLS generation."""
    findings: list[MaintenanceFinding] = []
    if peer.token_file is not None:
        try:
            TokenFileSource(path=peer.token_file, peer_id=peer.peer_id).read()
        except TokenSourceError:
            findings.append(
                MaintenanceFinding(f"{label}_token", "blocked", "token_unavailable", peer.peer_id)
            )
        else:
            findings.append(
                MaintenanceFinding(f"{label}_token", "ok", "token_readable", peer.peer_id)
            )
    if peer.trust_config is None or peer.federation_store is None:
        findings.append(
            MaintenanceFinding(f"{label}_trust", "blocked", "pinned_trust_missing", peer.peer_id)
        )
        return findings
    try:
        trust = FederationTrust.load(
            federation_store=peer.federation_store,
            trust_config=peer.trust_config,
            client_certificate_file=peer.client_certificate_file,
            client_key_file=peer.client_key_file,
        )
        snapshot = trust.snapshot_for(peer.peer_id)
        pinned_connector_from_pem(
            snapshot.certificate_pem,
            source="maintenance candidate",
            client_certificate_pem=snapshot.client_certificate_pem,
            client_key_pem=snapshot.client_key_pem,
        )
        server_first, server_last = _certificate_dates(snapshot.certificate_pem)
        findings.append(
            _expiry_finding(
                f"{label}_server_certificate", server_first, server_last, now, peer_id=peer.peer_id
            )
        )
        if snapshot.client_certificate_pem is not None:
            client_first, client_last = _certificate_dates(snapshot.client_certificate_pem)
            findings.append(
                _expiry_finding(
                    f"{label}_client_certificate",
                    client_first,
                    client_last,
                    now,
                    peer_id=peer.peer_id,
                )
            )
        snapshot.require_authorised(now=now)
        findings.append(
            MaintenanceFinding(f"{label}_trust", "ok", "pinned_trust_valid", peer.peer_id)
        )
    except (FleetTrustError, PinnedTransportError, ValueError, UnicodeError):
        findings.append(
            MaintenanceFinding(f"{label}_trust", "blocked", "pinned_trust_invalid", peer.peer_id)
        )
    return findings
