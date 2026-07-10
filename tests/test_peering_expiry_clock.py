# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — peering expiry must be judged in epoch time (FBL-FLEET-01)
"""Peering expiry is judged against the wall clock, not process uptime.

Peering ``expires_at`` values are persisted as UNIX epoch seconds. The
production fetcher factory must therefore hand the authoriser an epoch
clock (``time.time``): a monotonic clock reads process uptime — a value
orders of magnitude below any real epoch expiry — so an expired peering
would stay authorised for the life of the process. These tests pin the
production default with realistic epoch-scale values and prove the deny
fires before any socket opens.
"""

import asyncio
import json
import subprocess  # nosec B404
import time

import pytest
from synapse_channel.core.federation import FederationPeer, ScopeGrant
from synapse_channel.core.federation_store import (
    FederationRecord,
    PeerProvenance,
    save_store,
)
from synapse_channel.core.multihub_transport import MultiHubFetchError
from synapse_channel.core.tls import certificate_sha256_pin

from synapse_fleet.cli import _default_fetcher_factory
from synapse_fleet.federation_trust import FederationTrust
from synapse_fleet.sync_daemon import PeerLink

DOMAIN = "hub-b"
NAMESPACE = "PROJ"
KEY_ID = "key-b"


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
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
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


def _store_with_expiry(tmp_path, certfile, expires_at):
    """Persist a real federation store whose one peering expires at ``expires_at``."""
    peer = FederationPeer(
        domain_id=DOMAIN,
        namespaces=frozenset({NAMESPACE}),
        certificate_pins=frozenset({certificate_sha256_pin(certfile)}),
        signing_key_ids=frozenset({KEY_ID}),
        scope_grants=(ScopeGrant(verb="read", namespace=NAMESPACE),),
        expires_at=expires_at,
    )
    record = FederationRecord(
        peer=peer,
        provenance=PeerProvenance(source="test", imported_at=1.0, confirmed_by="op"),
    )
    path = tmp_path / "federation.json"
    save_store(path, [record])
    return path


def _trust_config(tmp_path, certfile):
    path = tmp_path / "trust.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "peers": {
                    DOMAIN: {
                        "domain_id": DOMAIN,
                        "namespace": NAMESPACE,
                        "signing_key_ids": [KEY_ID],
                        "certfiles": [str(certfile)],
                    }
                },
            }
        )
    )
    return path


def _trust_with_expiry(tmp_path, certfile, expires_at):
    return FederationTrust.load(
        federation_store=_store_with_expiry(tmp_path, certfile, expires_at),
        trust_config=_trust_config(tmp_path, certfile),
    )


def test_an_epoch_expired_peering_is_denied_before_any_socket_opens(tmp_path, certfile):
    # Realistic value: a real UNIX timestamp one hour in the past — the exact
    # shape lifecycle commands persist. The PRODUCTION factory (default clock,
    # nothing injected) must deny it. Nothing listens on the URI: had the gate
    # wrongly authorised (the monotonic regression), the fetch would surface a
    # connection failure instead of the authorisation refusal asserted here.
    trust = _trust_with_expiry(tmp_path, certfile, time.time() - 3600.0)
    factory = _default_fetcher_factory("fleet-a", None, trust=trust)
    fetch = factory(PeerLink(peer_id=DOMAIN, uri="ws://127.0.0.1:1"))
    with pytest.raises(MultiHubFetchError, match="not authorised"):
        asyncio.run(fetch(0))


def test_a_future_epoch_expiry_is_allowed(tmp_path, certfile):
    trust = _trust_with_expiry(tmp_path, certfile, time.time() + 3600.0)
    decision = trust.authoriser_for(DOMAIN, time.time)()
    assert decision.allowed is True


def test_expiry_flips_as_the_clock_passes_it_in_one_process(tmp_path, certfile):
    # The authoriser re-samples its clock per call, so one long-running
    # process must flip from allowed to denied when the wall clock crosses
    # the persisted expiry. Injected clock; realistic epoch magnitudes.
    expiry = 1_783_600_000.0
    now = {"value": expiry - 10.0}
    trust = _trust_with_expiry(tmp_path, certfile, expiry)
    authoriser = trust.authoriser_for(DOMAIN, lambda: now["value"])
    assert authoriser().allowed is True
    now["value"] = expiry + 10.0
    assert authoriser().allowed is False


def test_a_none_expiry_never_expires(tmp_path, certfile):
    trust = _trust_with_expiry(tmp_path, certfile, None)
    decision = trust.authoriser_for(DOMAIN, lambda: 4_000_000_000.0)()
    assert decision.allowed is True


def test_a_monotonic_clock_would_wrongly_authorise_the_expired_peering(tmp_path, certfile):
    # Documents the defect class this surface guards: process uptime is far
    # below any real epoch expiry, so a monotonic clock never sees expiry
    # arrive. This is exactly why the production default must be time.time.
    trust = _trust_with_expiry(tmp_path, certfile, time.time() - 3600.0)
    assert trust.authoriser_for(DOMAIN, time.monotonic)().allowed is True
    assert trust.authoriser_for(DOMAIN, time.time)().allowed is False
