# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator trust config
"""Build real deny-by-default authorisers from a real cert + store."""

import json
import subprocess  # nosec B404
from dataclasses import replace

import pytest
from synapse_channel.core.federation import FederationPeer, ScopeGrant
from synapse_channel.core.federation_store import (
    FederationRecord,
    PeerProvenance,
    load_store,
    save_store,
)
from synapse_channel.core.tls import certificate_sha256_pin

from synapse_fleet.federation_trust import FederationTrust, FleetTrustError

DOMAIN = "hub-b"
NAMESPACE = "PROJ"
KEY_ID = "key-b"
NOW = 1_000_000.0


@pytest.fixture()
def certfile(tmp_path):
    path = tmp_path / "peer.pem"
    key = tmp_path / "peer.key"
    subprocess.run(  # nosec B603 B607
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


@pytest.fixture()
def federation_store(tmp_path, certfile):
    pin = certificate_sha256_pin(certfile)
    peer = FederationPeer(
        domain_id=DOMAIN,
        namespaces=frozenset({NAMESPACE}),
        certificate_pins=frozenset({pin}),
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


def _trust_file(tmp_path, certfile, *, peer_id="hub-b", revoked=False, drop=None):
    entry = {
        "domain_id": DOMAIN,
        "namespace": NAMESPACE,
        "signing_key_id": KEY_ID,
        "certfile": str(certfile),
        "revoked": revoked,
    }
    if drop:
        entry.pop(drop)
    path = tmp_path / "trust.json"
    path.write_text(json.dumps({"peers": {peer_id: entry}}))
    return path


def test_authoriser_allows_a_correctly_pinned_peer(tmp_path, certfile, federation_store):
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=_trust_file(tmp_path, certfile),
    )
    decision = trust.authoriser_for("hub-b", lambda: NOW)()
    assert decision.allowed is True


def test_authoriser_rechecks_epoch_expiry_on_every_call(tmp_path, certfile, federation_store):
    record = load_store(federation_store)[DOMAIN]
    save_store(
        federation_store,
        [replace(record, peer=replace(record.peer, expires_at=NOW + 10.0))],
    )
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=_trust_file(tmp_path, certfile),
    )
    current = [NOW]
    authorise = trust.authoriser_for("hub-b", lambda: current[0])

    assert authorise().allowed is True
    current[0] = NOW + 10.0
    decision = authorise()
    assert decision.allowed is False
    assert decision.reason == "expired_peering"


def test_authoriser_denies_when_pin_mismatches(tmp_path, certfile, federation_store):
    other = tmp_path / "other.pem"
    key = tmp_path / "other.key"
    subprocess.run(  # nosec B603 B607
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(other),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=impostor",
        ],
        check=True,
        capture_output=True,
    )
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=_trust_file(tmp_path, other),
    )
    decision = trust.authoriser_for("hub-b", lambda: NOW)()
    assert decision.allowed is False


def test_unconfigured_peer_is_refused_fail_closed(tmp_path, certfile, federation_store):
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=_trust_file(tmp_path, certfile),
    )
    with pytest.raises(FleetTrustError, match="not in the trust config"):
        trust.authoriser_for("hub-unknown", lambda: NOW)


def test_certfile_for_returns_the_pinned_path(tmp_path, certfile, federation_store):
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=_trust_file(tmp_path, certfile),
    )
    assert trust.certfile_for("hub-b") == str(certfile)
    assert trust.certfile_for("hub-unknown") is None


def test_revoked_peer_is_refused(tmp_path, certfile, federation_store):
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=_trust_file(tmp_path, certfile, revoked=True),
    )
    with pytest.raises(FleetTrustError, match="revoked"):
        trust.authoriser_for("hub-b", lambda: NOW)


def test_missing_certificate_file_is_reported(tmp_path, federation_store):
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=_trust_file(tmp_path, tmp_path / "does-not-exist.pem"),
    )
    with pytest.raises(FleetTrustError, match="certificate unusable"):
        trust.authoriser_for("hub-b", lambda: NOW)


def test_trust_config_not_found(tmp_path, federation_store):
    with pytest.raises(FleetTrustError, match="not found"):
        FederationTrust.load(federation_store=federation_store, trust_config=tmp_path / "nope.json")


def test_trust_config_not_json(tmp_path, federation_store):
    bad = tmp_path / "trust.json"
    bad.write_text("{not json")
    with pytest.raises(FleetTrustError, match="not valid JSON"):
        FederationTrust.load(federation_store=federation_store, trust_config=bad)


def test_trust_config_without_peers(tmp_path, federation_store):
    bad = tmp_path / "trust.json"
    bad.write_text('{"peers": {}}')
    with pytest.raises(FleetTrustError, match="non-empty 'peers'"):
        FederationTrust.load(federation_store=federation_store, trust_config=bad)


def test_peer_entry_missing_field(tmp_path, certfile, federation_store):
    with pytest.raises(FleetTrustError, match="missing fields: signing_key_id"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=_trust_file(tmp_path, certfile, drop="signing_key_id"),
        )


def test_peer_entry_not_an_object(tmp_path, federation_store):
    bad = tmp_path / "trust.json"
    bad.write_text('{"peers": {"hub-b": "not-an-object"}}')
    with pytest.raises(FleetTrustError, match="must be an object"):
        FederationTrust.load(federation_store=federation_store, trust_config=bad)


def test_missing_cryptography_is_reported(tmp_path, certfile, federation_store, monkeypatch):
    import synapse_channel.core.tls as core_tls

    def raise_missing(_certfile):
        raise ModuleNotFoundError("No module named 'cryptography'")

    monkeypatch.setattr(core_tls, "certificate_sha256_pin", raise_missing)
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=_trust_file(tmp_path, certfile),
    )
    with pytest.raises(FleetTrustError, match=r"synapse-channel-fleet\[mtls\]"):
        trust.authoriser_for("hub-b", lambda: NOW)


def test_unusable_federation_store_is_reported(tmp_path, certfile):
    bad_store = tmp_path / "fed.json"
    bad_store.write_text("{not json")
    with pytest.raises(FleetTrustError, match="federation store unusable"):
        FederationTrust.load(
            federation_store=bad_store, trust_config=_trust_file(tmp_path, certfile)
        )
