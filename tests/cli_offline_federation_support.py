# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — isolated public federation administration
"""Exercise real owner-confirmed fixture grant rotation with no standing trust changes."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from synapse_channel.core.federation import FederationPeer, ScopeGrant
from synapse_channel.core.federation_store import (
    FederationRecord,
    PeerProvenance,
    load_store,
    save_store,
)
from synapse_channel.core.tls import certificate_sha256_pin

from cli_offline_runtime_support import Runtime, object_map, output
from synapse_fleet.journal_atomic import atomic_replace_bytes


def certificate(path: Path) -> str:
    """Write a real ephemeral self-signed certificate and return its actual Core pin."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "offline-proof")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    atomic_replace_bytes(
        path, cert.public_bytes(serialization.Encoding.PEM), label="test certificate"
    )
    return certificate_sha256_pin(path)


def federation(runtime: Runtime) -> None:
    """Persist both rotation formats and refuse removal of the final active trust anchor."""
    cert = runtime.root / "rotated.pem"
    pin = certificate(cert)
    old_pin = "sha256:" + "1" * 64
    store = runtime.root / "federation.json"
    provenance = PeerProvenance(source="test:offline", imported_at=time.time(), confirmed_by="test")
    peer = FederationPeer(
        domain_id="offline-peer",
        namespaces=frozenset({"QUALIFICATION"}),
        certificate_pins=frozenset({old_pin}),
        signing_key_ids=frozenset({"original-key"}),
        scope_grants=(ScopeGrant(verb="read", namespace="QUALIFICATION"),),
    )
    save_store(store, [FederationRecord(peer=peer, provenance=provenance)])
    listing = ["federation", "list", "--federation-store", str(store)]
    assert "expiry=never" in output(runtime.invoke(listing, 0))
    rows: object = json.loads(output(runtime.invoke([*listing, "--json"], 0)))
    assert isinstance(rows, list) and len(rows) == 1
    assert object_map(rows[0])["certificate_pins"] == [old_pin]
    suffix = ["--federation-store", str(store), "--domain", "offline-peer"]
    runtime.invoke(["federation", "add-pin", *suffix, "--certfile", str(cert)], 0)
    assert load_store(store)["offline-peer"].peer.certificate_pins == {old_pin, pin}
    runtime.invoke(["federation", "remove-pin", *suffix, "--pin", old_pin], 0)
    original = store.read_bytes()
    runtime.invoke(["federation", "remove-pin", *suffix, "--pin", pin], 1)
    assert store.read_bytes() == original
    runtime.invoke(["federation", "add-key", *suffix, "--key-id", "rotated-key"], 0)
    runtime.invoke(["federation", "remove-key", *suffix, "--key-id", "original-key"], 0)
    assert load_store(store)["offline-peer"].peer.signing_key_ids == {"rotated-key"}
    assert "REVOKED" in output(runtime.invoke(["federation", "revoke", *suffix], 0))
    assert "REVOKED" not in output(runtime.invoke(["federation", "reinstate", *suffix], 0))
    expired = FederationPeer(
        domain_id="expiring-peer",
        namespaces=peer.namespaces,
        certificate_pins=frozenset({pin}),
        signing_key_ids=frozenset({"expiry-key"}),
        scope_grants=peer.scope_grants,
        expires_at=time.time() + 3600,
    )
    record = load_store(store)["offline-peer"]
    save_store(store, [record, FederationRecord(peer=expired, provenance=provenance)])
    assert "expiry=0.0d" in output(runtime.invoke(listing, 0))
    before = store.read_bytes()
    runtime.invoke(
        ["federation", "revoke", "--federation-store", str(store), "--domain", "absent"], 1
    )
    assert store.read_bytes() == before
    assert load_store(store)["offline-peer"].provenance == provenance
