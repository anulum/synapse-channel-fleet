# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — shared real trust-test material
"""Create real certificates and versioned trust inputs for focused tests."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from synapse_channel.core.federation import FederationPeer, ScopeGrant
from synapse_channel.core.federation_store import (
    FederationRecord,
    PeerProvenance,
    save_store,
)
from synapse_channel.core.tls import certificate_sha256_pin

from synapse_fleet.federation_trust import FederationTrust

DOMAIN = "hub-b"
NAMESPACE = "PROJ"
KEY_ID = "key-b"
NOW = 1_000_000.0


def make_certificate(tmp_path: Path, name: str = "peer") -> Path:
    """Create a real self-signed certificate with OpenSSL."""
    path = tmp_path / f"{name}.pem"
    key = tmp_path / f"{name}.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(path),
            "-days",
            "2",
            "-nodes",
            "-subj",
            f"/CN={DOMAIN}",
        ],
        check=True,
        capture_output=True,
    )
    return path


def make_federation_store(tmp_path: Path, certfile: Path) -> Path:
    """Write a valid versioned federation store for the real certificate."""
    peer = FederationPeer(
        domain_id=DOMAIN,
        namespaces=frozenset({NAMESPACE}),
        certificate_pins=frozenset({certificate_sha256_pin(certfile)}),
        signing_key_ids=frozenset({KEY_ID}),
        scope_grants=(ScopeGrant(verb="read", namespace=NAMESPACE),),
    )
    record = FederationRecord(
        peer=peer,
        provenance=PeerProvenance(source="test", imported_at=NOW, confirmed_by="op"),
    )
    path = tmp_path / "federation.json"
    save_store(path, [record])
    return path


def write_trust_file(
    tmp_path: Path,
    certfile: Path,
    *,
    peer_id: str = "hub-b",
    revoked: bool = False,
    drop: str | None = None,
    signing_key_ids: list[str] | None = None,
    certfiles: list[Path] | None = None,
) -> Path:
    """Write a valid versioned trust config with optional targeted changes."""
    entry: dict[str, object] = {
        "domain_id": DOMAIN,
        "namespace": NAMESPACE,
        "signing_key_ids": [KEY_ID] if signing_key_ids is None else signing_key_ids,
        "certfiles": [str(path) for path in ([certfile] if certfiles is None else certfiles)],
        "revoked": revoked,
    }
    if drop:
        entry.pop(drop)
    path = tmp_path / "trust.json"
    path.write_text(json.dumps({"version": 1, "peers": {peer_id: entry}}))
    return path


def make_live_trust(
    tmp_path: Path,
    *,
    peer_id: str = DOMAIN,
    client_certificate_file: Path | None = None,
    client_key_file: Path | None = None,
) -> FederationTrust:
    """Build a live trust loader from the fixture's real policy and credentials."""
    certificate = make_certificate(tmp_path)
    return FederationTrust.load(
        federation_store=make_federation_store(tmp_path, certificate),
        trust_config=write_trust_file(tmp_path, certificate, peer_id=peer_id),
        client_certificate_file=client_certificate_file,
        client_key_file=client_key_file,
    )
