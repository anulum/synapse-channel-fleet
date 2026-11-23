# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — doctor --config probes each peer through its own trust
"""DOCTOR-CONFIG-PEER-TRUST: a configured peer's own trust pair and client identity win.

Before the fix, ``doctor --config`` probed every peer through the global
``--trust-config`` pair only, so an mTLS peer reached by ``sync run`` looked
unreachable to the doctor. The packaged end-to-end proof is
``tests/test_forward_backlog_doctor.py::test_doctor_config_probes_a_packaged_tls_hub_through_its_pin``.
"""

import json

from multihub_serving_test_support import write_multihub_test_material
from synapse_fleet import doctor_cli
from synapse_fleet.federation_trust import FederationTrust
from synapse_fleet.fleet_config import parse_fleet_config
from synapse_fleet.sync_daemon import PeerLink


def _peer(peer_id, material=None, *, identity=False):
    entry = {
        "id": peer_id,
        "uri": f"wss://localhost:{8800 + len(peer_id)}",
        "interval": 1,
        "limit": 1,
    }
    if material is not None:
        entry["trust"] = {
            "config": str(material.fleet_trust_config),
            "federation_store": str(material.fleet_federation_store),
        }
    if identity:
        entry["client_certificate_file"] = str(material.client_certificate)
        entry["client_key_file"] = str(material.client_key)
    return entry


def test_a_configured_trust_pair_wins_and_the_global_pair_covers_the_rest(tmp_path):
    own = write_multihub_test_material(tmp_path, hub_id="hub-a", senders=("fleet-a",))
    shared = write_multihub_test_material(tmp_path, hub_id="hub-b", senders=("fleet-a",))
    unselected = write_multihub_test_material(tmp_path, hub_id="hub-c", senders=("fleet-a",))
    document = {
        "version": 2,
        "local_id": "fleet-a",
        "state_dir": "state",
        "licence_file": "licence.json",
        "licence_trust_store": "licence-trust.json",
        "scheduler": {"max_concurrency": 1, "max_pages": 1, "max_events": 1, "max_peer_seconds": 1},
        "peers": [
            _peer("hub-a", own, identity=True),
            _peer("hub-b"),
            _peer("hub-c", unselected, identity=True),
        ],
    }
    config = parse_fleet_config(json.dumps(document).encode(), tmp_path / "fleet.json")
    global_trust = FederationTrust.load(
        federation_store=shared.fleet_federation_store, trust_config=shared.fleet_trust_config
    )
    links = [
        PeerLink(peer_id="hub-a", uri="wss://localhost:8805"),
        PeerLink(peer_id="hub-b", uri="wss://localhost:8805"),
    ]

    trust_by_peer = doctor_cli._doctor_trust_by_peer(links, global_trust, config)

    assert set(trust_by_peer) == {"hub-a", "hub-b"}
    assert trust_by_peer["hub-b"] is global_trust
    configured = trust_by_peer["hub-a"].snapshot_for("hub-a")
    assert configured.client_certificate_pem is not None
    assert configured.client_key_pem is not None
    assert doctor_cli._doctor_trust_by_peer(links, None, None) == {}
    only_config = doctor_cli._doctor_trust_by_peer(links, None, config)
    assert set(only_config) == {"hub-a"}
