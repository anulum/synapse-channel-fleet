# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — owners advertise on real hubs, Fleet mirrors and ranks
"""Real hubs journal signed owners' advertisements; the packaged CLI ranks the mirror.

Two in-process Core hubs require identity binding and grant their owner the
``entitlement-advertise`` ACL permission. Each owner, signing with an enrolled key,
sends advertisements built by Core's own builder. The Fleet sync daemon pulls both
journals over the real transport. The packaged ``synapse-fleet pools`` command then
ranks them: latest per alias, a conflict for the alias both hubs claim, staleness,
and survival across a checkpoint and prune of the mirror.
"""

import asyncio
import contextlib
import json
import socket
import subprocess

from synapse_channel.client.agent import SynapseAgent
from synapse_channel.core.acl import ENTITLEMENT_ADVERTISE, AclPolicy, AclRule
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.identity_binding import enroll_identity_key, load_identity_trust_bundle
from synapse_channel.core.identity_keys import (
    generate_signing_key,
    public_key_b64,
    write_signing_key,
)
from synapse_channel.core.multihub_transport import network_fetcher
from synapse_channel.core.persistence import EventStore
from synapse_channel.core.protocol import MessageType

from hang_guard import HANG_GUARD_SECONDS
from multihub_serving_test_support import injected_serving_policy, write_multihub_test_material
from otel_test_support import FLEET_BIN, ROOT
from pool_advert_support import advert
from synapse_fleet import cli
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon

OWNER = "OPS/owner"


def _free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _owner_hub(tmp_path, hub_id):
    key = generate_signing_key()
    key_file = tmp_path / f"{hub_id}-owner.pem"
    write_signing_key(key_file, key)
    trust = tmp_path / f"{hub_id}-trust.json"
    enroll_identity_key(
        trust, key_id=f"{hub_id}-owner", public_key_b64=public_key_b64(key), senders=[OWNER]
    )
    store = EventStore(tmp_path / f"{hub_id}.db")
    serving = write_multihub_test_material(tmp_path, hub_id=hub_id, senders=("fleet-a",))
    hub = SynapseHub(
        hub_id=hub_id,
        journal=store,
        identity_trust_bundle=load_identity_trust_bundle(trust),
        require_identity_binding=True,
        acl_policy=AclPolicy([AclRule(ENTITLEMENT_ADVERTISE, "pool-alias", "gpu-*", "OPS", "x")]),
        multihub_serving_policy=injected_serving_policy(serving),
    )
    signing = {"identity_key_path": str(key_file), "identity_key_id": f"{hub_id}-owner"}
    return store, hub, signing


async def _advertise(uri, signing, adverts):
    """Send each advertisement as the signed owner and return the hub's verdicts."""
    verdicts: asyncio.Queue = asyncio.Queue()

    async def on_message(message):
        if message.get("type") == MessageType.ENTITLEMENT_ADVERT_RESULT:
            await verdicts.put(message)

    agent = SynapseAgent(
        OWNER, on_message, uri=uri, verbose=False, machine_identity=False, **signing
    )
    task = asyncio.create_task(agent.connect())
    try:
        assert await agent.wait_until_ready(timeout=HANG_GUARD_SECONDS)
        results = []
        for body in adverts:
            await agent.send_message(MessageType.ENTITLEMENT_ADVERT, target="System", advert=body)
            results.append(await asyncio.wait_for(verdicts.get(), timeout=HANG_GUARD_SECONDS))
        return results
    finally:
        agent.running = False
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


def _fleet(*arguments):
    return subprocess.run(
        [str(FLEET_BIN), *arguments],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )


def _ageless(document):
    """Drop the wall-clock advert ages, which differ between two runs."""
    for section in ("candidates", "excluded"):
        for option in document[section]:
            option.pop("advert_age_seconds")
    return document


def _pools(state, *extra):
    result = _fleet("pools", "--state-dir", str(state), "--json", *extra)
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout)


async def test_owners_advertise_and_fleet_ranks_the_mirror(tmp_path):
    hubs = [_owner_hub(tmp_path, "hub-a"), _owner_hub(tmp_path, "hub-b")]
    ports = [_free_port(), _free_port()]
    serving = [
        asyncio.create_task(hub.serve("127.0.0.1", port))
        for (_, hub, _), port in zip(hubs, ports, strict=True)
    ]
    state = tmp_path / "fleet-state"
    try:
        await asyncio.sleep(0.3)
        uris = [f"ws://127.0.0.1:{port}" for port in ports]
        verdicts_a = await _advertise(
            uris[0],
            hubs[0][2],
            [advert("gpu-a", remaining="80"), advert("gpu-a", remaining="5"), advert("cpu-x")],
        )
        verdicts_b = await _advertise(uris[1], hubs[1][2], [advert("gpu-a"), advert("gpu-b")])
        daemon = SyncDaemon(
            local_id="fleet-a",
            links=[
                PeerLink(peer_id=f"hub-{name}", uri=uri)
                for name, uri in zip("ab", uris, strict=True)
            ],
            journal=PeerJournal(state),
            fetcher_factory=lambda link: network_fetcher(
                link.uri, local_id="fleet-a", limit=link.batch_limit
            ),
        )
        status = await daemon.run_cycle()
    finally:
        for task in serving:
            task.cancel()
        await asyncio.gather(*serving, return_exceptions=True)
        for store, _hub, _signing in hubs:
            store.close()

    assert [v["applied"] for v in verdicts_a] == [True, True, False]  # cpu-x: no ACL grant
    assert [v["applied"] for v in verdicts_b] == [True, True]
    assert [peer.consecutive_failures for peer in status.peers] == [0, 0]

    fresh = _pools(state, "--max-age", "1e9")
    assert fresh["conflicts"] == {"gpu-a": ["hub-a", "hub-b"]}
    assert [(o["pool_alias"], o["peer_id"]) for o in fresh["candidates"]] == [("gpu-b", "hub-b")]
    excluded = {(o["pool_alias"], o["peer_id"], o["remaining_bucket"]) for o in fresh["excluded"]}
    assert ("gpu-a", "hub-a", "<10%") in excluded  # the latest of hub-a's two adverts
    assert ("gpu-a", "hub-a", ">50%") not in excluded
    assert fresh["rejected"] == []

    stale = _pools(state)  # the adverts' as_of is fixed in the past
    assert stale["candidates"] == []
    assert all("stale" in option["excluded"] for option in stale["excluded"])

    assert _fleet("journal", "checkpoint", "--state-dir", str(state)).returncode == 0
    pruned = _fleet("journal", "prune", "--state-dir", str(state), "--before-checkpoint")
    assert pruned.returncode == 0, pruned.stdout + pruned.stderr
    assert _ageless(_pools(state, "--max-age", "1e9")) == _ageless(fresh)

    text = _fleet("pools", "--state-dir", str(state), "--max-age", "1e9")
    assert "gpu-b@hub-b window" in text.stdout


def test_the_pools_command_refuses_a_bad_age_or_an_unreadable_mirror(tmp_path, capsys):
    state = tmp_path / "state"
    assert cli.main(["pools", "--state-dir", str(state), "--max-age", "-1"]) == 2
    assert "positive number" in capsys.readouterr().err
    assert cli.main(["pools", "--state-dir", str(state)]) == 0
    assert "candidates (0):" in capsys.readouterr().out
    blocked = tmp_path / "state-file"
    blocked.write_text("not a directory", encoding="utf-8")
    assert cli.main(["pools", "--state-dir", str(blocked)]) == 1
    assert capsys.readouterr().err.startswith("error:")
