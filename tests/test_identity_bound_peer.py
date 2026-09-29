# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — syncing from a Core 0.99.31 hub that requires provisioned identity
"""F06-IDENTITY-GATE: a hub that binds identity still serves its granted Fleet peer.

Core 0.99.31 makes an off-loopback hub require provisioned identity. Fleet's
follower registers under its serving-grant id without an identity signature; the
hub accepts that id because its grant is proven by the peer certificate. A name
with no grant still has to present an enrolled signature and is refused.
"""

import asyncio
import socket
import time

from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.identity_binding import (
    enroll_identity_key,
    load_identity_trust_bundle,
)
from synapse_channel.core.identity_keys import generate_signing_key, public_key_b64
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import EventStore

from multihub_serving_test_support import (
    injected_serving_policy,
    write_multihub_test_material,
)
from synapse_fleet.cli import _default_fetcher_factory
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import BackoffPolicy, PeerLink, SyncDaemon


def _free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


async def _await_listening(port):
    deadline = asyncio.get_running_loop().time() + 5.0
    while asyncio.get_running_loop().time() < deadline:
        try:
            _reader, writer = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            await asyncio.sleep(0.01)
            continue
        writer.close()
        await writer.wait_closed()
        return
    raise TimeoutError(f"nothing listening on {port}")


def _identity_bound_hub(tmp_path):
    trust = tmp_path / "identity-trust.json"
    enroll_identity_key(
        trust,
        key_id="seat-1",
        public_key_b64=public_key_b64(generate_signing_key()),
        senders=["SYNAPSE-CHANNEL/seat"],
    )
    store = EventStore(tmp_path / "peer.db")
    store.append(
        EventKind.LEDGER_PROGRESS,
        {
            "task_id": "T1",
            "author": "SYNAPSE-CHANNEL/seat",
            "kind": "note",
            "text": "seed",
            "posted_at": time.time(),
        },
        durable=True,
    )
    serving = write_multihub_test_material(
        tmp_path, hub_id="syn-peer-serving", senders=("fleet-a",)
    )
    hub = SynapseHub(
        hub_id="syn-peer",
        journal=store,
        multihub_serving_policy=injected_serving_policy(serving),
        identity_trust_bundle=load_identity_trust_bundle(trust),
        require_identity_binding=True,
    )
    return store, hub


def _daemon(tmp_path, local_id, uri, name):
    link = PeerLink(peer_id="syn-peer", uri=uri, poll_interval=1.0)
    return SyncDaemon(
        local_id=local_id,
        links=[link],
        journal=PeerJournal(tmp_path / name),
        fetcher_factory=_default_fetcher_factory(local_id, None),
        backoff=BackoffPolicy(initial=1.0, maximum=1.0),
    )


async def test_a_granted_peer_syncs_and_an_ungranted_name_is_refused(tmp_path):
    store, hub = _identity_bound_hub(tmp_path)
    port = _free_port()
    serve_task = asyncio.create_task(hub.serve("127.0.0.1", port))
    try:
        await _await_listening(port)
        uri = f"ws://127.0.0.1:{port}"
        granted = await _daemon(tmp_path, "fleet-a", uri, "state-a").run_cycle()
        refused = await _daemon(tmp_path, "fleet-x", uri, "state-x").run_cycle()
    finally:
        serve_task.cancel()
        await asyncio.gather(serve_task, return_exceptions=True)
        store.close()
    assert granted.peers[0].consecutive_failures == 0
    assert granted.peers[0].cursor == 1
    assert refused.peers[0].cursor == 0
    assert refused.peers[0].consecutive_failures == 1
