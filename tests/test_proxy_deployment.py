# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — C3 NAT/proxy deployment validation
"""The sync daemon pulls a hub through a TLS-terminating reverse proxy.

The production NAT/proxy deployment terminates ``wss://`` at a reverse proxy
(Caddy in the runbook) that presents a pinned certificate and forwards
plaintext WebSocket frames to a hub listening on loopback. These tests stand
up that exact shape with real parts — a live core hub, a real TLS-terminating
WebSocket proxy, and the fleet's pinned transport — and prove the sync pull
works end to end through the middlebox, that the clock-skew record survives
proxying, and that a wrong pin fails the handshake closed.
"""

import asyncio
import socket
import ssl
import subprocess
import time
from contextlib import AbstractAsyncContextManager
from pathlib import Path
from typing import cast

import pytest
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.identity_binding import (
    enroll_identity_key,
    load_identity_trust_bundle,
)
from synapse_channel.core.identity_keys import generate_signing_key, public_key_b64
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_serving_config import load_multihub_serving_config
from synapse_channel.core.multihub_transport import network_fetcher
from synapse_channel.core.peer_identity import PeerRegistrationSigner
from synapse_channel.core.persistence import EventStore
from websockets.asyncio.client import ClientConnection
from websockets.asyncio.client import connect as ws_connect
from websockets.asyncio.server import Server, ServerConnection
from websockets.asyncio.server import serve as ws_serve
from websockets.exceptions import ConnectionClosed

from hang_guard import HANG_GUARD_SECONDS
from multihub_serving_test_support import (
    injected_serving_policy,
    write_multihub_test_material,
)
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.pinned_transport import pinned_connector
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon


def _make_cert(tmp_path: Path, name: str) -> tuple[Path, Path]:
    """Generate one self-signed EC cert with loopback SANs."""
    cert = tmp_path / f"{name}.pem"
    key = tmp_path / f"{name}.key"
    subprocess.run(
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
            str(cert),
            "-days",
            "2",
            "-nodes",
            "-subj",
            f"/CN={name}",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def _free_port() -> int:
    """Return an available loopback TCP port."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


async def _await_listening(port: int) -> None:
    """Wait until the actual hub accepts a loopback connection."""
    deadline = time.monotonic() + HANG_GUARD_SECONDS
    while time.monotonic() < deadline:
        try:
            _reader, writer = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            await asyncio.sleep(0.05)
        else:
            writer.close()
            await writer.wait_closed()
            return
    raise TimeoutError(f"nothing listening on {port}")


async def _tls_terminating_proxy(
    certfile: Path, keyfile: Path, backend_uri: str
) -> tuple[Server, int]:
    """Serve a real TLS-terminating WebSocket reverse proxy on a free port.

    The same shape Caddy provides in production: the proxy owns the TLS
    session (presenting the pinned certificate) and pipes WebSocket frames
    both ways to the plaintext backend hub.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile, keyfile)

    async def handler(client: ServerConnection) -> None:
        """Relay a live TLS client to the plaintext backend."""
        async with ws_connect(backend_uri) as backend:

            async def pump(
                source: ServerConnection | ClientConnection,
                sink: ServerConnection | ClientConnection,
            ) -> None:
                """Relay frames and preserve a peer refusal close code."""
                # Forward frames, and forward a close code as a real proxy does
                # (a hub refusing identity closes with 4013).
                try:
                    async for frame in source:
                        await sink.send(frame)
                except ConnectionClosed as closed:
                    received = closed.rcvd
                    await sink.close(
                        code=received.code if received is not None else 1011,
                        reason=received.reason if received is not None else "",
                    )

            upstream = asyncio.create_task(pump(client, backend))
            downstream = asyncio.create_task(pump(backend, client))
            _done, pending = await asyncio.wait(
                {upstream, downstream}, return_when=asyncio.FIRST_COMPLETED
            )
            for task in pending:
                task.cancel()
            for task in pending:
                with pytest.raises(asyncio.CancelledError):
                    await task

    port = _free_port()
    server = await ws_serve(handler, "127.0.0.1", port, ssl=context)
    return server, port


def _seeded_store(tmp_path: Path) -> EventStore:
    """Open a journal carrying two mirrorable events without allocating a hub."""
    store = EventStore(tmp_path / "peer.db")
    store.append(
        EventKind.LEDGER_TASK,
        {
            "task_id": "T1",
            "title": "wire the edge",
            "status": "open",
            "created_at": 1.0,
            "updated_at": 1.0,
        },
        ts=1.0,
        durable=True,
    )
    store.append(
        EventKind.LEDGER_PROGRESS,
        {
            "task_id": "T1",
            "author": "fleet-a",
            "kind": "note",
            "text": "go",
            "posted_at": 2.0,
        },
        ts=2.0,
        durable=True,
    )
    return store


def _seeded_hub(tmp_path: Path) -> tuple[EventStore, SynapseHub]:
    """Create the single hub whose serve task owns its checkpoint lifecycle."""
    store = _seeded_store(tmp_path)
    serving = write_multihub_test_material(
        tmp_path,
        hub_id="syn-peer",
        senders=("fleet-a",),
    )
    return store, SynapseHub(
        hub_id="syn-peer",
        journal=store,
        multihub_serving_policy=injected_serving_policy(serving),
    )


def _daemon_through_proxy(
    tmp_path: Path,
    proxy_port: int,
    certfile: Path,
    *,
    signer: PeerRegistrationSigner | None = None,
    state: str = "state",
) -> SyncDaemon:
    """Build a follower using the actual proxy certificate and optional signed identity."""
    link = PeerLink(peer_id="syn-peer", uri=f"wss://localhost:{proxy_port}")
    pinned = pinned_connector(certfile)

    def connector(uri: str) -> AbstractAsyncContextManager[ClientConnection]:
        """Expose the real pinned WebSocket client to the Core fetcher contract."""
        return cast(AbstractAsyncContextManager[ClientConnection], pinned(uri))

    return SyncDaemon(
        local_id="fleet-a",
        links=[link],
        journal=PeerJournal(tmp_path / state),
        fetcher_factory=lambda lnk: network_fetcher(
            lnk.uri,
            local_id="fleet-a",
            limit=lnk.batch_limit,
            connector=connector,
            signer=signer,
        ),
    )


async def test_sync_pulls_a_hub_behind_a_tls_terminating_proxy(tmp_path: Path) -> None:
    """Drain the real journal through the pinned TLS proxy."""
    proxy_cert, proxy_key = _make_cert(tmp_path, "edge-proxy")
    store, hub = _seeded_hub(tmp_path)
    hub_port = _free_port()
    serve_task = asyncio.create_task(hub.serve("127.0.0.1", hub_port))
    proxy = None
    try:
        await _await_listening(hub_port)
        proxy, proxy_port = await _tls_terminating_proxy(
            proxy_cert, proxy_key, f"ws://127.0.0.1:{hub_port}"
        )
        daemon = _daemon_through_proxy(tmp_path, proxy_port, proxy_cert)
        status = await daemon.run_cycle()
    finally:
        if proxy is not None:
            proxy.close()
            await proxy.wait_closed()
        serve_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await serve_task
        store.close()

    peer = status.peers[0]
    assert peer.consecutive_failures == 0
    assert peer.cursor == 2
    assert peer.clock_skew_seconds is not None
    assert abs(peer.clock_skew_seconds) < 5.0


async def test_a_mispinned_proxy_certificate_fails_the_pull_closed(tmp_path: Path) -> None:
    """Refuse a real proxy presenting a certificate outside the follower pin."""
    proxy_cert, proxy_key = _make_cert(tmp_path, "edge-proxy")
    impostor_cert, _impostor_key = _make_cert(tmp_path, "impostor")
    store, hub = _seeded_hub(tmp_path)
    hub_port = _free_port()
    serve_task = asyncio.create_task(hub.serve("127.0.0.1", hub_port))
    proxy = None
    try:
        await _await_listening(hub_port)
        proxy, proxy_port = await _tls_terminating_proxy(
            proxy_cert, proxy_key, f"ws://127.0.0.1:{hub_port}"
        )
        daemon = _daemon_through_proxy(tmp_path, proxy_port, impostor_cert)
        status = await daemon.run_cycle()
    finally:
        if proxy is not None:
            proxy.close()
            await proxy.wait_closed()
        serve_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await serve_task
        store.close()

    peer = status.peers[0]
    assert peer.consecutive_failures == 1
    assert peer.cursor == 0
    assert peer.last_error is not None
    assert "certificate" in peer.last_error.lower() or "ssl" in peer.last_error.lower()
    assert peer.clock_skew_seconds is None


async def test_an_identity_bound_hub_behind_the_proxy_admits_only_a_signing_follower(
    tmp_path: Path,
) -> None:
    """TLS ends at the proxy, so only the follower's identity signature arrives.

    The hub reads certificates with the production reader and never sees one. Its
    serving grant for ``fleet-a`` names the follower's identity key (Core 0.99.34).
    An unsigned follower is refused at registration; a follower signing with that
    key is admitted and drains the journal; one signing with another key enrolled
    for the same id is admitted but served nothing.
    """
    proxy_cert, proxy_key = _make_cert(tmp_path, "edge-proxy")
    trust = tmp_path / "identity-trust.json"
    enroll_identity_key(
        trust,
        key_id="seat-1",
        public_key_b64=public_key_b64(generate_signing_key()),
        senders=["SYNAPSE-CHANNEL/seat"],
    )
    follower_key = generate_signing_key()
    enroll_identity_key(
        trust,
        key_id="fleet-a-key",
        public_key_b64=public_key_b64(follower_key),
        senders=["fleet-a"],
    )
    spare_key = generate_signing_key()
    enroll_identity_key(
        trust,
        key_id="fleet-a-spare",
        public_key_b64=public_key_b64(spare_key),
        senders=["fleet-a"],
    )
    signer = PeerRegistrationSigner(follower_key, "fleet-a-key")
    spare = PeerRegistrationSigner(spare_key, "fleet-a-spare")
    serving = write_multihub_test_material(
        tmp_path, hub_id="syn-peer-proxied", senders=("fleet-a",), identity_key_id="fleet-a-key"
    )
    store = _seeded_store(tmp_path)
    hub = SynapseHub(
        hub_id="syn-peer",
        journal=store,
        identity_trust_bundle=load_identity_trust_bundle(trust),
        require_identity_binding=True,
        multihub_serving_policy=load_multihub_serving_config(serving.serving_policy).policy,
    )
    hub_port = _free_port()
    serve_task = asyncio.create_task(hub.serve("127.0.0.1", hub_port))
    proxy = None
    try:
        await _await_listening(hub_port)
        proxy, proxy_port = await _tls_terminating_proxy(
            proxy_cert, proxy_key, f"ws://127.0.0.1:{hub_port}"
        )
        unsigned = await _daemon_through_proxy(tmp_path, proxy_port, proxy_cert).run_cycle()
        signed = await _daemon_through_proxy(
            tmp_path, proxy_port, proxy_cert, signer=signer, state="signed-state"
        ).run_cycle()
        other_key = await _daemon_through_proxy(
            tmp_path, proxy_port, proxy_cert, signer=spare, state="spare-state"
        ).run_cycle()
    finally:
        if proxy is not None:
            proxy.close()
            await proxy.wait_closed()
        serve_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await serve_task
        store.close()

    refused = unsigned.peers[0]
    assert refused.consecutive_failures == 1
    assert refused.cursor == 0
    assert refused.last_error is not None
    assert "identity binding failed" in refused.last_error
    admitted = signed.peers[0]
    assert admitted.consecutive_failures == 0
    assert admitted.last_error is None
    assert admitted.cursor == 2
    not_granted = other_key.peers[0]
    assert not_granted.consecutive_failures == 0
    assert not_granted.cursor == 0


def test_nat_proxy_doctor_example_pairs_trust_config_with_federation_store() -> None:
    guide = Path("docs/nat-proxy-deployment.md").read_text(encoding="utf-8")
    doctor_block = guide.split("synapse-fleet doctor \\", maxsplit=1)[1].split("```", maxsplit=1)[0]

    assert "--trust-config /etc/synapse-fleet/trust.json" in doctor_block
    assert "--federation-store /etc/synapse-fleet/federation.json" in doctor_block
