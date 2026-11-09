# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the key/certificate lifecycle
"""Add-new-then-revoke-old rotation on a real federation store."""

import subprocess  # nosec B404

import pytest
from synapse_channel.core.federation import FederationPeer, ScopeGrant
from synapse_channel.core.federation_store import (
    FederationRecord,
    PeerProvenance,
    load_store,
    save_store,
)

from synapse_fleet.cert_lifecycle import (
    CertLifecycleError,
    add_certificate_pin,
    add_signing_key,
    apply_to_store,
    load_rotation_states,
    pin_for_certfile,
    remove_certificate_pin,
    remove_signing_key,
    rotation_state,
    set_revoked,
)

NOW = 1_000_000.0


def _make_cert(path, cn):
    key = path.with_suffix(".key")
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
            f"/CN={cn}",
        ],
        check=True,
        capture_output=True,
    )
    return path


def _peering(domain="hub-b", pins=("sha256:old",), keys=("k-old",), revoked=False, expires=None):
    return FederationRecord(
        peer=FederationPeer(
            domain_id=domain,
            namespaces=frozenset({"PROJ"}),
            certificate_pins=frozenset(pins),
            signing_key_ids=frozenset(keys),
            scope_grants=(ScopeGrant(verb="read", namespace="PROJ"),),
            expires_at=expires,
            revoked=revoked,
        ),
        provenance=PeerProvenance(source="op", imported_at=NOW, confirmed_by="ops"),
    )


@pytest.fixture()
def store(tmp_path):
    path = tmp_path / "federation.json"
    save_store(path, [_peering()])
    return path


def test_pin_for_certfile_matches_the_core(tmp_path):
    from synapse_channel.core.tls import certificate_sha256_pin

    cert = _make_cert(tmp_path / "peer.pem", "hub-b")
    assert pin_for_certfile(cert) == certificate_sha256_pin(cert)


def test_missing_cryptography_is_reported(tmp_path, monkeypatch):
    # Patch the name where Fleet looks it up: the federation interface.
    from synapse_channel import federation_api

    def raise_missing(_certfile):
        raise ModuleNotFoundError("No module named 'cryptography'")

    monkeypatch.setattr(federation_api, "certificate_sha256_pin", raise_missing)
    with pytest.raises(CertLifecycleError, match=r"synapse-channel-fleet\[mtls\]"):
        pin_for_certfile(tmp_path / "peer.pem")


def test_unreadable_certificate_is_reported(tmp_path):
    with pytest.raises(CertLifecycleError, match="certificate unusable"):
        pin_for_certfile(tmp_path / "nope.pem")


def test_zero_downtime_rotation_add_then_remove(store):
    # Step 1: accept the new pin — both are now valid (overlap).
    after_add = apply_to_store(
        store, "hub-b", lambda r: add_certificate_pin(r, "sha256:new"), now=NOW
    )
    assert set(after_add.certificate_pins) == {"sha256:old", "sha256:new"}
    # Step 3: drop the old pin — only the new remains.
    after_remove = apply_to_store(
        store, "hub-b", lambda r: remove_certificate_pin(r, "sha256:old"), now=NOW
    )
    assert set(after_remove.certificate_pins) == {"sha256:new"}
    assert set(load_store(store)["hub-b"].peer.certificate_pins) == {"sha256:new"}


def test_removing_the_last_pin_of_active_peering_is_refused(store):
    with pytest.raises(CertLifecycleError, match="last certificate pin of active"):
        apply_to_store(store, "hub-b", lambda r: remove_certificate_pin(r, "sha256:old"), now=NOW)


def test_removing_the_last_pin_of_revoked_peering_is_allowed(tmp_path):
    path = tmp_path / "fed.json"
    save_store(path, [_peering(revoked=True)])
    result = apply_to_store(
        path, "hub-b", lambda r: remove_certificate_pin(r, "sha256:old"), now=NOW
    )
    assert result.certificate_pins == ()


def test_removing_an_absent_pin_is_reported(store):
    with pytest.raises(CertLifecycleError, match="not accepted"):
        apply_to_store(store, "hub-b", lambda r: remove_certificate_pin(r, "sha256:ghost"), now=NOW)


def test_signing_key_rotation(store):
    apply_to_store(store, "hub-b", lambda r: add_signing_key(r, "k-new"), now=NOW)
    result = apply_to_store(store, "hub-b", lambda r: remove_signing_key(r, "k-old"), now=NOW)
    assert set(result.signing_key_ids) == {"k-new"}


def test_removing_the_last_key_of_active_peering_is_refused(store):
    with pytest.raises(CertLifecycleError, match="last signing key of active"):
        apply_to_store(store, "hub-b", lambda r: remove_signing_key(r, "k-old"), now=NOW)


def test_removing_an_absent_key_is_reported(store):
    with pytest.raises(CertLifecycleError, match="not accepted"):
        apply_to_store(store, "hub-b", lambda r: remove_signing_key(r, "k-ghost"), now=NOW)


def test_revoke_and_reinstate(store):
    revoked = apply_to_store(store, "hub-b", lambda r: set_revoked(r, True), now=NOW)
    assert revoked.revoked is True
    assert load_store(store)["hub-b"].peer.revoked is True
    reinstated = apply_to_store(store, "hub-b", lambda r: set_revoked(r, False), now=NOW)
    assert reinstated.revoked is False


def test_apply_to_absent_domain_is_reported(store):
    with pytest.raises(CertLifecycleError, match="no peering for domain"):
        apply_to_store(store, "hub-z", lambda r: set_revoked(r, True), now=NOW)


def test_apply_to_unusable_store_is_reported(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(CertLifecycleError, match="store unusable"):
        apply_to_store(bad, "hub-b", lambda r: set_revoked(r, True), now=NOW)


def test_rotation_state_expiry_days(tmp_path):
    record = _peering(expires=NOW + 10 * 86400.0)
    state = rotation_state(record, now=NOW)
    assert state.days_until_expiry == pytest.approx(10.0)
    assert state.expires_at == NOW + 10 * 86400.0


def test_rotation_state_no_expiry(store):
    (state,) = load_rotation_states(store, now=NOW)
    assert state.expires_at is None
    assert state.days_until_expiry is None


def test_load_rotation_states_is_domain_sorted(tmp_path):
    path = tmp_path / "fed.json"
    save_store(path, [_peering(domain="hub-z"), _peering(domain="hub-a")])
    states = load_rotation_states(path, now=NOW)
    assert [s.domain_id for s in states] == ["hub-a", "hub-z"]


def test_load_states_from_unusable_store_is_reported(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(CertLifecycleError, match="store unusable"):
        load_rotation_states(bad, now=NOW)


def test_provenance_is_preserved_through_mutation(store):
    apply_to_store(store, "hub-b", lambda r: set_revoked(r, True), now=NOW)
    provenance = load_store(store)["hub-b"].provenance
    assert provenance.source == "op"
    assert provenance.confirmed_by == "ops"
