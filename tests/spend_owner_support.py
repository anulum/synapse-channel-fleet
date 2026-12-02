# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real pool owner hubs and a lossy proxy for the spend-client tests
"""A real Core owner hub with a spend ledger, pool documents, and a proxy that loses frames."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.identity_binding import enroll_identity_key, load_identity_trust_bundle
from synapse_channel.core.identity_keys import (
    generate_signing_key,
    public_key_b64,
    write_signing_key,
)
from synapse_channel.core.multihub_serving_config import load_multihub_serving_config
from synapse_channel.core.peer_identity import PeerRegistrationSigner
from synapse_channel.core.spend_ledger import SpendLedger
from websockets.asyncio.client import connect
from websockets.asyncio.server import ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from multihub_serving_test_support import write_multihub_test_material

FOLLOWER = "fleet-a"
OWNER = "owner-hub"
OPERATOR_KEY = generate_signing_key()
OPERATOR_KEYS = {"operator-1": public_key_b64(OPERATOR_KEY)}


def pool(**overrides: Any) -> dict[str, Any]:
    """A USD pool granted to ``FOLLOWER`` for project PROJ, with a current window."""
    now = datetime.now(UTC)
    document: dict[str, Any] = {
        "pool_id": "pool-a",
        "owner_hub_id": OWNER,
        "epoch": 1,
        "account_ref": "acct-1",
        "billing_surface": "api",
        "unit": "USD",
        "window_starts_at": (now - timedelta(days=1)).isoformat(),
        "window_ends_at": (now + timedelta(days=1)).isoformat(),
        "price_revision": "price-1",
        "hard_bound": "50",
        "cost_basis": {"tax": "pre_tax", "fixed_fee": "0", "minimum_charge": "0"},
        "limits": {"max_depth": 3, "max_agents": 10, "max_wall_seconds": 3600},
        "grantees": [{"hub": FOLLOWER, "project": "PROJ"}],
        "cause": "fleet test pool",
        "revocation_keys": [
            {"key_id": key_id, "public_key": key} for key_id, key in OPERATOR_KEYS.items()
        ],
    }
    document.update(overrides)
    return document


def reservation(**overrides: Any) -> dict[str, Any]:
    """A reservation request for PROJ/alice in ``pool-a``."""
    document: dict[str, Any] = {
        "pool_id": "pool-a",
        "seat": "PROJ/alice",
        "project": "PROJ",
        "task": "t1",
        "operation": "call",
        "key": "k1",
        "unit": "USD",
        "tax": "pre_tax",
        "price_revision": "price-1",
        "upper_bound": "20",
        "depth": 1,
        "wall_seconds": 600,
    }
    document.update(overrides)
    return document


def ledger(tmp_path: Path, owner: str = OWNER) -> SpendLedger:
    """An owner-only ledger holding ``pool()``."""
    home = tmp_path / "owner-spend"
    home.mkdir(mode=0o700)
    spend = SpendLedger(home / "ledger.sqlite3", owner_hub_id=owner)
    spend.configure(pool(owner_hub_id=owner), now=datetime.now(UTC))
    return spend


def owner_hub(tmp_path: Path, spend: SpendLedger) -> tuple[SynapseHub, PeerRegistrationSigner]:
    """An identity-bound owner hub whose serving grant names the follower's key."""
    key = generate_signing_key()
    write_signing_key(tmp_path / "fleet-a-identity.pem", key)  # the follower's config key
    trust = tmp_path / "owner-trust.json"
    enroll_identity_key(
        trust, key_id="fleet-a-key", public_key_b64=public_key_b64(key), senders=[FOLLOWER]
    )
    material = write_multihub_test_material(
        tmp_path, hub_id=OWNER, senders=(FOLLOWER,), identity_key_id="fleet-a-key"
    )
    hub = SynapseHub(
        hub_id=OWNER,
        identity_trust_bundle=load_identity_trust_bundle(trust),
        require_identity_binding=True,
        multihub_serving_policy=load_multihub_serving_config(material.serving_policy).policy,
        spend_ledger=spend,
    )
    return hub, PeerRegistrationSigner(key, "fleet-a-key")


@contextlib.asynccontextmanager
async def served(hub: SynapseHub) -> AsyncIterator[str]:
    """Serve ``hub`` on a free loopback port and yield its URI."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    task = asyncio.create_task(hub.serve("127.0.0.1", port))
    try:
        deadline = asyncio.get_running_loop().time() + 5.0
        while True:
            try:
                _reader, writer = await asyncio.open_connection("127.0.0.1", port)
            except OSError:
                assert asyncio.get_running_loop().time() < deadline, "owner hub did not start"
                await asyncio.sleep(0.02)
                continue
            writer.close()
            await writer.wait_closed()
            break
        yield f"ws://127.0.0.1:{port}"
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


@contextlib.asynccontextmanager
async def lossy_proxy(
    backend: str, *, lose_replies: int = 0, lose_requests: int = 0, delay_replies: float = 0.0
) -> AsyncIterator[str]:
    """A real websocket proxy that loses the first replies or requests, then relays.

    ``lose_replies`` connections deliver their request but never see the answer;
    ``lose_requests`` connections never deliver their request at all; every relayed
    reply is held back ``delay_replies`` seconds.
    """
    connections = 0

    async def handler(client: ServerConnection) -> None:
        nonlocal connections
        index = connections
        connections += 1
        drop_request = index < lose_requests
        drop_reply = lose_requests <= index < lose_requests + lose_replies
        async with connect(backend) as upstream:

            async def forward(source: Any, sink: Any, drop: bool, delay: float) -> None:
                with contextlib.suppress(ConnectionClosed):
                    async for frame in source:
                        if not drop:
                            await asyncio.sleep(delay)
                            await sink.send(frame)

            tasks = [
                asyncio.create_task(forward(client, upstream, drop_request, 0.0)),
                asyncio.create_task(forward(upstream, client, drop_reply, delay_replies)),
            ]
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async with serve(handler, "127.0.0.1", 0) as server:
        yield f"ws://127.0.0.1:{next(iter(server.sockets)).getsockname()[1]}"


def write_json(path: Path, document: object) -> Path:
    """Write ``document`` as an owner-only JSON file."""
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(0o600)
    return path


def enable_spend(config: Path, store: Path, keys: dict[str, str] | None = None) -> Path:
    """Turn a Fleet config into version 3 with a spend section pinning ``keys``.

    The store directory is created owner-only when it does not exist yet.
    """
    store.mkdir(mode=0o700, exist_ok=True)
    document = json.loads(config.read_text(encoding="utf-8"))
    document["version"] = 3
    document["spend"] = {
        "revocation_store": str(store),
        "revocation_keys": dict(OPERATOR_KEYS if keys is None else keys),
    }
    return write_json(config, document)
