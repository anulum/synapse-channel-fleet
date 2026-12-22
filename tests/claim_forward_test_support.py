# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — live claim-forwarding test support
"""Run live hubs and establish the owner policy used by claim acceptance."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import subprocess
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, cast

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from synapse_channel.core.federation import FederationBundle, FederationPeer, ScopeGrant
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.multihub_serving import MultiHubServingGrant, MultiHubServingPolicy
from synapse_channel.core.protocol import MessageType
from synapse_channel.core.tls import (
    MTLSPeerTrustBundle,
    MTLSTrustedPeer,
    certificate_sha256_pin,
)
from websockets.asyncio.client import ClientConnection, connect

from hang_guard import HANG_GUARD_SECONDS

NAMESPACE = "OWNED"
OWNER = "syn-owner"
EDGE = "syn-edge"
CLI = "syn-cli"
ALICE = "OWNED/alice"
BOB = "OWNED/bob"
TOKEN = "owner-token"

_DOMAIN = "domain-owner"
_SIGNING_KEY = "OWNED:main:2026-06"


def _free_port() -> int:
    """Reserve and return one loopback TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


async def _await_listening(port: int) -> None:
    """Wait until a hub accepts loopback connections."""
    deadline = asyncio.get_running_loop().time() + HANG_GUARD_SECONDS
    while asyncio.get_running_loop().time() < deadline:
        try:
            _reader, writer = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            await asyncio.sleep(0.01)
            continue
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        return
    raise TimeoutError(f"hub did not listen on port {port}")


@asynccontextmanager
async def running_hub(hub: SynapseHub) -> AsyncIterator[str]:
    """Serve one real hub until the surrounding acceptance step completes."""
    port = _free_port()
    task = asyncio.create_task(hub.serve("127.0.0.1", port))
    try:
        await _await_listening(port)
        yield f"ws://127.0.0.1:{port}"
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


async def _read_message(websocket: ClientConnection) -> dict[str, Any]:
    """Read and decode one bounded JSON frame."""
    raw = await asyncio.wait_for(websocket.recv(), timeout=HANG_GUARD_SECONDS)
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    return cast("dict[str, Any]", json.loads(raw))


async def read_until(websocket: ClientConnection, message_type: str) -> dict[str, Any]:
    """Read bounded frames until one carries ``message_type``."""
    for _ in range(30):
        message = await _read_message(websocket)
        if message.get("type") == message_type:
            return message
    raise TimeoutError(f"message type {message_type!r} did not arrive")


async def send(websocket: ClientConnection, **payload: object) -> None:
    """Send one JSON object to a live hub."""
    await websocket.send(json.dumps(payload))


async def connect_client(uri: str, name: str, *, token: str | None = None) -> ClientConnection:
    """Open and bind one raw client connection."""
    websocket = await connect(uri)
    if token is None:
        await read_until(websocket, MessageType.WELCOME)
        await send(websocket, sender=name, type=MessageType.HEARTBEAT)
    else:
        await send(websocket, sender=name, type=MessageType.HEARTBEAT, token=token)
        await read_until(websocket, MessageType.WELCOME)
    return websocket


async def claim(
    websocket: ClientConnection,
    sender: str,
    task_id: str,
    note: str,
    expected: str,
) -> dict[str, Any]:
    """Submit one claim frame and return its owner verdict."""
    await send(
        websocket,
        sender=sender,
        type=MessageType.CLAIM,
        task_id=task_id,
        note=note,
        ttl=60.0,
    )
    for _ in range(30):
        message = await _read_message(websocket)
        message_type = message.get("type")
        if message_type in {MessageType.CLAIM_GRANTED, MessageType.CLAIM_DENIED}:
            if message_type != expected:
                raise AssertionError(f"expected {expected!r}, received {message!r}")
            return message
    raise TimeoutError("claim verdict did not arrive")


def write_peer_certificate(tmp_path: Path) -> tuple[str, bytes]:
    """Create the live edge certificate identity trusted by the owner."""
    certfile = tmp_path / "edge-cert.pem"
    keyfile = tmp_path / "edge-key.pem"
    # Fixed test-only OpenSSL command; shell expansion is disabled.
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=syn-edge",
            "-keyout",
            str(keyfile),
            "-out",
            str(certfile),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    certificate = x509.load_pem_x509_certificate(certfile.read_bytes())
    return certificate_sha256_pin(certfile), certificate.public_bytes(serialization.Encoding.DER)


def owner_policy(pin: str, certificate: bytes) -> MultiHubServingPolicy:
    """Authorise the edge's live claim-forward protocol identity."""
    return MultiHubServingPolicy(
        federation=FederationBundle(
            [
                FederationPeer(
                    domain_id=_DOMAIN,
                    namespaces=frozenset({NAMESPACE}),
                    certificate_pins=frozenset({pin}),
                    signing_key_ids=frozenset({_SIGNING_KEY}),
                    scope_grants=(ScopeGrant(verb="claim", namespace=NAMESPACE),),
                )
            ]
        ),
        mtls=MTLSPeerTrustBundle(
            peers={
                _DOMAIN: MTLSTrustedPeer(
                    peer_id=_DOMAIN,
                    certificate_pins=frozenset({pin}),
                    signing_key_ids=frozenset({_SIGNING_KEY}),
                    projects=frozenset({NAMESPACE}),
                )
            }
        ),
        grants={
            EDGE: MultiHubServingGrant(
                domain_id=_DOMAIN,
                namespace=NAMESPACE,
                signing_key_id=_SIGNING_KEY,
            ),
            CLI: MultiHubServingGrant(
                domain_id=_DOMAIN,
                namespace=NAMESPACE,
                signing_key_id=_SIGNING_KEY,
            ),
        },
        clock=lambda: 0.0,
        cert_source=lambda _websocket: certificate,
    )
