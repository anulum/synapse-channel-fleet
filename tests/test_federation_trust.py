# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — live trust snapshot orchestration tests
"""Exercise immutable live snapshots against real certificates and stores."""

import json
from dataclasses import replace

import pytest
from synapse_channel.core.federation_store import load_store, save_store

from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
from trust_test_support import (
    DOMAIN,
    NOW,
    make_certificate,
    make_federation_store,
    write_trust_file,
)


@pytest.fixture()
def certfile(tmp_path):
    return make_certificate(tmp_path)


@pytest.fixture()
def federation_store(tmp_path, certfile):
    return make_federation_store(tmp_path, certfile)


def test_authoriser_allows_a_correctly_pinned_peer(tmp_path, certfile, federation_store):
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=write_trust_file(tmp_path, certfile),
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
        trust_config=write_trust_file(tmp_path, certfile),
    )
    current = [NOW]
    authorise = trust.authoriser_for("hub-b", lambda: current[0])

    assert authorise().allowed is True
    current[0] = NOW + 10.0
    decision = authorise()
    assert decision.allowed is False
    assert decision.reason == "expired_peering"


def test_authoriser_reloads_store_revocation_and_reinstatement(
    tmp_path, certfile, federation_store
):
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=write_trust_file(tmp_path, certfile),
    )
    authorise = trust.authoriser_for("hub-b", lambda: NOW)
    assert authorise().allowed is True

    record = load_store(federation_store)[DOMAIN]
    save_store(
        federation_store,
        [replace(record, peer=replace(record.peer, revoked=True))],
    )
    revoked = authorise()
    assert revoked.allowed is False
    assert revoked.reason == "revoked_peering"

    save_store(federation_store, [record])
    assert authorise().allowed is True


def test_snapshot_cache_reuses_exact_bytes_and_changes_with_config(
    tmp_path, certfile, federation_store
):
    trust_config = write_trust_file(tmp_path, certfile)
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=trust_config,
    )

    first = trust.snapshot_for("hub-b")
    assert trust.snapshot_for("hub-b") is first
    document = json.loads(trust_config.read_text())
    trust_config.write_text(json.dumps(document, indent=2))
    second = trust.snapshot_for("hub-b")

    assert second is not first
    assert second.generation != first.generation
    assert second.certificate_pins == first.certificate_pins
    assert trust.federation_store_path == federation_store
    assert trust.trust_config_path == trust_config


def test_client_identity_is_hidden_and_part_of_the_live_generation(
    tmp_path, certfile, federation_store
):
    client_key = certfile.with_suffix(".key")
    certfile.chmod(0o600)
    client_key.chmod(0o600)
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=write_trust_file(tmp_path, certfile),
        client_certificate_file=certfile,
        client_key_file=client_key,
    )

    first = trust.snapshot_for("hub-b")
    assert first.client_certificate_pem == certfile.read_bytes()
    assert first.client_key_pem == client_key.read_bytes()
    assert client_key.read_text().splitlines()[1] not in repr(first)

    original_key = client_key.read_bytes()
    client_key.write_bytes(original_key + b"\n")
    client_key.chmod(0o600)
    second = trust.snapshot_for("hub-b")
    assert second.generation != first.generation
    assert second.client_key_pem == original_key + b"\n"


@pytest.mark.parametrize("which", ["certificate", "key"])
def test_client_identity_refuses_unsafe_permissions_and_symlinks(
    tmp_path, certfile, federation_store, which
):
    client_key = certfile.with_suffix(".key")
    certfile.chmod(0o600)
    client_key.chmod(0o600)
    selected = certfile if which == "certificate" else client_key
    selected.chmod(0o644)
    with pytest.raises(FleetTrustError, match="0400 or 0600"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(tmp_path, certfile),
            client_certificate_file=certfile,
            client_key_file=client_key,
        )

    selected.chmod(0o600)
    link = tmp_path / f"client-{which}.link"
    link.symlink_to(selected)
    with pytest.raises(FleetTrustError, match="symlink|unavailable"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(tmp_path, certfile),
            client_certificate_file=link if which == "certificate" else certfile,
            client_key_file=link if which == "key" else client_key,
        )


def test_client_identity_paths_must_be_paired(tmp_path, certfile, federation_store):
    with pytest.raises(FleetTrustError, match="configured together"):
        FederationTrust.load(
            federation_store=federation_store,
            trust_config=write_trust_file(tmp_path, certfile),
            client_certificate_file=certfile,
        )


def test_invalid_update_never_falls_back_to_cached_allow_snapshot(
    tmp_path, certfile, federation_store
):
    trust_config = write_trust_file(tmp_path, certfile)
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=trust_config,
    )
    cached = trust.snapshot_for("hub-b")
    valid = trust_config.read_bytes()
    trust_config.write_text("{")

    with pytest.raises(FleetTrustError, match="not valid JSON"):
        trust.snapshot_for("hub-b")

    trust_config.write_bytes(valid)
    assert trust.snapshot_for("hub-b") is cached


def test_authoriser_denies_when_pin_mismatches(tmp_path, certfile, federation_store):
    other = make_certificate(tmp_path, "other")
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=write_trust_file(tmp_path, other),
    )

    with pytest.raises(FleetTrustError, match="no configured certificate accepted"):
        trust.authoriser_for("hub-b", lambda: NOW)


@pytest.mark.parametrize(
    "field,value,reason",
    [
        ("domain_id", "unregistered", "is absent from the federation store"),
        ("signing_key_ids", ["retired-key"], "no configured signing key accepted"),
    ],
)
def test_snapshot_requires_policy_domain_and_signing_key_overlap(
    tmp_path,
    certfile,
    federation_store,
    field,
    value,
    reason,
):
    trust_config = write_trust_file(tmp_path, certfile)
    document = json.loads(trust_config.read_text())
    document["peers"]["hub-b"][field] = value
    trust_config.write_text(json.dumps(document))
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=trust_config,
    )

    with pytest.raises(FleetTrustError, match=reason):
        trust.snapshot_for("hub-b")


def test_unconfigured_peer_is_refused_fail_closed(tmp_path, certfile, federation_store):
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=write_trust_file(tmp_path, certfile),
    )

    with pytest.raises(FleetTrustError, match="not in the trust config"):
        trust.authoriser_for("hub-unknown", lambda: NOW)


def test_certificate_path_accessors_reflect_the_current_config(
    tmp_path, certfile, federation_store
):
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=write_trust_file(tmp_path, certfile),
    )

    assert trust.certfile_for("hub-b") == str(certfile)
    assert trust.certfile_for("hub-unknown") is None
    assert trust.certfiles_for("hub-b") == (str(certfile),)
    assert trust.certfiles_for("hub-unknown") == ()


def test_relative_certificate_paths_resolve_from_the_trust_config(
    tmp_path, certfile, federation_store
):
    trust_config = write_trust_file(tmp_path, certfile)
    document = json.loads(trust_config.read_text())
    document["peers"]["hub-b"]["certfiles"] = [certfile.name]
    trust_config.write_text(json.dumps(document))
    trust = FederationTrust.load(
        federation_store=federation_store,
        trust_config=trust_config,
    )

    assert trust.certfiles_for("hub-b") == (str(certfile),)
    assert trust.snapshot_for("hub-b").peer.certfiles == (str(certfile),)


def test_operator_revocation_and_missing_certificate_refuse_the_peer(
    tmp_path, certfile, federation_store
):
    revoked = FederationTrust.load(
        federation_store=federation_store,
        trust_config=write_trust_file(tmp_path, certfile, revoked=True),
    )
    with pytest.raises(FleetTrustError, match="revoked"):
        revoked.authoriser_for("hub-b", lambda: NOW)

    missing = FederationTrust.load(
        federation_store=federation_store,
        trust_config=write_trust_file(tmp_path, tmp_path / "does-not-exist.pem"),
    )
    with pytest.raises(FleetTrustError, match="certificate unreadable"):
        missing.authoriser_for("hub-b", lambda: NOW)
