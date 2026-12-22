# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — syncing from a Core 0.99.31 hub that requires provisioned identity
"""A hub that binds identity still serves its granted Fleet peer.

Core 0.99.31 makes an off-loopback hub require provisioned identity. Fleet's
follower registers under its serving-grant id without an identity signature; the
hub accepts that id because its grant is proven by the peer certificate. A name
with no grant still has to present an enrolled signature and is refused.

The first test runs the hub in process and injects the peer certificate at the
serving policy's certificate source. The second runs the packaged ``synapse hub``
with a declared multi-seat profile, so the start-up identity gate applies, and the
packaged ``synapse-fleet sync run`` over real mutual TLS.
"""

import asyncio
import socket
import subprocess
import time

from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.identity_binding import (
    enroll_identity_key,
    load_identity_trust_bundle,
)
from synapse_channel.core.identity_keys import (
    generate_signing_key,
    public_key_b64,
    write_signing_key,
)
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import EventStore

from hang_guard import HANG_GUARD_SECONDS
from multihub_serving_test_support import (
    injected_serving_policy,
    write_multihub_test_material,
)
from otel_test_support import (
    FLEET_BIN,
    ROOT,
    SYNAPSE_BIN,
    free_port,
    running_hub,
    write_live_fleet_config,
)
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.peer_transport_selection import default_fetcher_factory
from synapse_fleet.sync_daemon import BackoffPolicy, PeerLink, SyncDaemon
from synapse_fleet.sync_status import read_status


def _free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


async def _await_listening(port):
    deadline = asyncio.get_running_loop().time() + HANG_GUARD_SECONDS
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


def _enrolled_trust(tmp_path):
    trust = tmp_path / "identity-trust.json"
    enroll_identity_key(
        trust,
        key_id="seat-1",
        public_key_b64=public_key_b64(generate_signing_key()),
        senders=["SYNAPSE-CHANNEL/seat"],
    )
    return trust


def _seeded_store(path):
    store = EventStore(path)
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
    return store


def _identity_bound_hub(tmp_path):
    trust = _enrolled_trust(tmp_path)
    store = _seeded_store(tmp_path / "peer.db")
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
        fetcher_factory=default_fetcher_factory(local_id),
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


def test_a_multi_seat_hub_refuses_to_start_without_provisioned_identity(tmp_path):
    started = subprocess.run(
        [
            str(SYNAPSE_BIN),
            "hub",
            "--host",
            "127.0.0.1",
            "--port",
            str(free_port()),
            "--db",
            str(tmp_path / "hub.db"),
            "--expect-multi-seat",
        ],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert started.returncode != 0
    assert "declares a multi-seat profile without provisioned identity" in (
        started.stdout + started.stderr
    )


def test_fleet_syncs_a_multi_seat_identity_bound_hub_over_mutual_tls(tmp_path):
    hub_id = "hub-bound"
    _seeded_store(tmp_path / f"{hub_id}.db").close()
    trust = _enrolled_trust(tmp_path)
    state_dir = tmp_path / "fleet-state"
    identity_flags = (
        "--expect-multi-seat",
        "--identity-trust",
        str(trust),
        "--require-identity-binding",
    )
    with running_hub(tmp_path, hub_id, hub_arguments=identity_flags) as hub:
        config = write_live_fleet_config(tmp_path, state_dir=state_dir, hubs=(hub,))
        synced = subprocess.run(
            [str(FLEET_BIN), "sync", "run", "--config", str(config), "--once"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )
    assert synced.returncode == 0, synced.stdout + synced.stderr
    assert PeerJournal(state_dir).cursor(hub_id) == 1
    status = read_status(state_dir)
    assert status is not None
    assert [peer["consecutive_failures"] for peer in status["peers"]] == [0]


def test_fleet_syncs_with_its_config_identity_key_and_no_client_certificate(tmp_path):
    """The follower proves its id with the configured key, as behind a TLS proxy.

    The packaged hub requires identity binding, and its serving grant names the
    follower's identity key (Core 0.99.34). The packaged ``synapse-fleet sync run``
    presents no client certificate. With the config's ``identity`` block it mirrors
    the hub; without it, the hub refuses the registration.
    """
    hub_id = "hub-keyed"
    _seeded_store(tmp_path / f"{hub_id}.db").close()
    trust = _enrolled_trust(tmp_path)
    follower_key = generate_signing_key()
    key_file = tmp_path / "fleet-identity.pem"
    write_signing_key(key_file, follower_key)
    enroll_identity_key(
        trust,
        key_id="fleet-otel-e2e-key",
        public_key_b64=public_key_b64(follower_key),
        senders=["fleet-otel-e2e"],
    )
    identity_flags = (
        "--expect-multi-seat",
        "--identity-trust",
        str(trust),
        "--require-identity-binding",
    )
    keyed_state = tmp_path / "keyed-state"
    bare_state = tmp_path / "bare-state"
    with running_hub(
        tmp_path, hub_id, hub_arguments=identity_flags, identity_key_id="fleet-otel-e2e-key"
    ) as hub:
        results = []
        for state_dir, identity in (
            (keyed_state, {"key_file": str(key_file), "key_id": "fleet-otel-e2e-key"}),
            (bare_state, None),
        ):
            config_dir = tmp_path / state_dir.name
            config_dir.mkdir()
            config = write_live_fleet_config(
                config_dir,
                state_dir=state_dir,
                hubs=(hub,),
                identity=identity,
                client_certificate=False,
            )
            results.append(
                subprocess.run(
                    [str(FLEET_BIN), "sync", "run", "--config", str(config), "--once"],
                    cwd=ROOT,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=HANG_GUARD_SECONDS,
                )
            )
    keyed, bare = results
    assert keyed.returncode == 0, keyed.stdout + keyed.stderr
    assert PeerJournal(keyed_state).cursor(hub_id) == 1
    assert PeerJournal(bare_state).cursor(hub_id) == 0
    bare_status = read_status(bare_state)
    assert bare_status is not None
    assert [peer["consecutive_failures"] for peer in bare_status["peers"]] == [1]
