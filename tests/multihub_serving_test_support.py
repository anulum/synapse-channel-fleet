# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — isolated multi-hub serving-policy test material
"""Build explicit certificate-bound policies for Fleet's real-hub fixtures."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier
from synapse_channel.core.federation import FederationPeer, ScopeGrant
from synapse_channel.core.federation_store import (
    FederationRecord,
    PeerProvenance,
    save_store,
)
from synapse_channel.core.multihub_serving import MultiHubServingPolicy
from synapse_channel.core.multihub_serving_config import load_multihub_serving_config
from synapse_channel.core.tls import certificate_sha256_pin

from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory

NAMESPACE = "SYNAPSE-CHANNEL"
SIGNING_KEY_ID = "fleet-test-signing-key"
CLIENT_DOMAIN = "fleet-test-client"


@dataclass(frozen=True)
class MultiHubTestMaterial:
    """Task-owned TLS, serving-policy, and follower-trust paths."""

    hub_id: str
    serving_policy: Path
    server_certificate: Path
    server_key: Path
    client_certificate: Path
    client_key: Path
    client_certificate_der: bytes
    ca_certificate: Path
    fleet_trust_config: Path
    fleet_federation_store: Path


def _name(common_name: str) -> x509.Name:
    """Build the explicit subject name for one owned test certificate."""
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _certificate(
    *,
    common_name: str,
    subject_key: rsa.RSAPrivateKey,
    issuer: x509.Certificate,
    issuer_key: rsa.RSAPrivateKey,
    usage: ObjectIdentifier,
    validity_days: int = 1,
) -> x509.Certificate:
    """Issue a bounded client or server certificate under the test authority."""
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(common_name))
        .issuer_name(issuer.subject)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    )
    if usage == ExtendedKeyUsageOID.SERVER_AUTH:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
    return builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())


def _self_signed_server_certificate(
    key: rsa.RSAPrivateKey,
    *,
    validity_days: int = 1,
) -> x509.Certificate:
    """Return the exact self-signed leaf used by Fleet's pin-as-anchor transport."""
    now = datetime.now(timezone.utc)
    name = _name("localhost")
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(private_key=key, algorithm=hashes.SHA256())
    )


def _write_private(path: Path, payload: bytes) -> None:
    """Publish owner-protected fixture bytes through the qualified native filesystem."""
    atomic_replace_bytes(path, payload, label="owned multihub test material")


def _record(domain_id: str, certificate: Path) -> FederationRecord:
    """Bind a test domain and its certificate pin to an explicit read grant."""
    return FederationRecord(
        FederationPeer(
            domain_id=domain_id,
            namespaces=frozenset({NAMESPACE}),
            certificate_pins=frozenset({certificate_sha256_pin(certificate)}),
            signing_key_ids=frozenset({SIGNING_KEY_ID}),
            scope_grants=(ScopeGrant("read", NAMESPACE),),
        ),
        PeerProvenance(source="fleet-test", imported_at=1.0, confirmed_by="test-operator"),
    )


def write_multihub_test_material(
    tmp_path: Path,
    *,
    hub_id: str,
    senders: tuple[str, ...],
    validity_days: int = 1,
    identity_key_id: str | None = None,
) -> MultiHubTestMaterial:
    """Create one private loopback CA, server/client identity, and strict policy.

    ``identity_key_id``, when given, is named by every grant, so a sender the hub's
    identity trust bundle binds to that key is served without a client certificate.
    """
    if validity_days <= 0:
        raise ValueError("test certificate validity must be positive")
    root = tmp_path / f"multihub-{hub_id}"
    if root.exists():
        raise FileExistsError("owned multihub fixture already exists")
    ensure_owner_directory(root, label="owned multihub fixture")

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    ca_name = _name(f"{hub_id}-test-ca")
    ca_certificate = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_certificate = _self_signed_server_certificate(server_key, validity_days=validity_days)
    client_certificate = _certificate(
        common_name=CLIENT_DOMAIN,
        subject_key=client_key,
        issuer=ca_certificate,
        issuer_key=ca_key,
        usage=ExtendedKeyUsageOID.CLIENT_AUTH,
        validity_days=validity_days,
    )

    ca_path = root / "ca.pem"
    server_certificate_path = root / "server.pem"
    server_key_path = root / "server.key"
    client_certificate_path = root / "client.pem"
    client_key_path = root / "client.key"
    _write_private(ca_path, ca_certificate.public_bytes(serialization.Encoding.PEM))
    _write_private(
        server_certificate_path,
        server_certificate.public_bytes(serialization.Encoding.PEM),
    )
    _write_private(
        server_key_path,
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    _write_private(
        client_certificate_path,
        client_certificate.public_bytes(serialization.Encoding.PEM),
    )
    _write_private(
        client_key_path,
        client_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )

    serving_store = root / "serving-federation.json"
    save_store(serving_store, [_record(CLIENT_DOMAIN, client_certificate_path)])
    _write_private(serving_store, serving_store.read_bytes())
    serving_policy = root / "serving-policy.json"
    _write_private(
        serving_policy,
        json.dumps(
            {
                "version": 1,
                "federation_store": str(serving_store),
                "client_ca_file": str(ca_path),
                "grants": [
                    {
                        "sender": sender,
                        "domain_id": CLIENT_DOMAIN,
                        "namespace": NAMESPACE,
                        "signing_key_id": SIGNING_KEY_ID,
                        **({} if identity_key_id is None else {"identity_key_id": identity_key_id}),
                    }
                    for sender in senders
                ],
            }
        ).encode("utf-8"),
    )

    fleet_store = root / "fleet-federation.json"
    save_store(fleet_store, [_record(hub_id, server_certificate_path)])
    _write_private(fleet_store, fleet_store.read_bytes())
    fleet_trust_config = root / "fleet-trust.json"
    _write_private(
        fleet_trust_config,
        json.dumps(
            {
                "version": 1,
                "peers": {
                    hub_id: {
                        "domain_id": hub_id,
                        "namespace": NAMESPACE,
                        "signing_key_ids": [SIGNING_KEY_ID],
                        "certfiles": [str(server_certificate_path)],
                    }
                },
            }
        ).encode("utf-8"),
    )

    return MultiHubTestMaterial(
        hub_id=hub_id,
        serving_policy=serving_policy,
        server_certificate=server_certificate_path,
        server_key=server_key_path,
        client_certificate=client_certificate_path,
        client_key=client_key_path,
        client_certificate_der=client_certificate.public_bytes(serialization.Encoding.DER),
        ca_certificate=ca_path,
        fleet_trust_config=fleet_trust_config,
        fleet_federation_store=fleet_store,
    )


def injected_serving_policy(material: MultiHubTestMaterial) -> MultiHubServingPolicy:
    """Load the real policy while injecting its task-owned peer certificate."""
    loaded = load_multihub_serving_config(material.serving_policy)
    return replace(
        loaded.policy,
        cert_source=lambda _websocket: material.client_certificate_der,
    )
