# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real runtime trust reload acceptance
"""Prove live revocation and key/certificate rotation without daemon restart."""

import asyncio
import json
import os
import socket
import ssl
import subprocess
import time

import pytest
from synapse_channel.core.federation import FederationPeer, ScopeGrant
from synapse_channel.core.federation_store import (
    FederationRecord,
    PeerProvenance,
    save_store,
)
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import EventStore
from synapse_channel.core.tls import certificate_sha256_pin
from websockets.asyncio.client import connect as ws_connect
from websockets.asyncio.server import serve as ws_serve

from hang_guard import HANG_GUARD_SECONDS
from multihub_serving_test_support import (
    injected_serving_policy,
    write_multihub_test_material,
)
from synapse_fleet import cli
from synapse_fleet.federation_trust import FederationTrust
from synapse_fleet.live_trust_fetcher import LiveTrustFetcher
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.peer_transport_selection import default_fetcher_factory
from synapse_fleet.sync_daemon import BackoffPolicy, PeerLink, SyncDaemon


def _make_cert(tmp_path, name):
    """Create a localhost certificate and key with the real OpenSSL CLI."""
    certfile = tmp_path / f"{name}.pem"
    keyfile = tmp_path / f"{name}.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(keyfile),
            "-out",
            str(certfile),
            "-days",
            "30",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    return certfile, keyfile


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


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


async def _await_name_released(hub, name):
    """Wait for the disposable proxy's upstream socket to leave the hub."""
    deadline = asyncio.get_running_loop().time() + HANG_GUARD_SECONDS
    while asyncio.get_running_loop().time() < deadline:
        if hub.clients.agent_sockets.get(name) is None:
            return
        await asyncio.sleep(0.001)
    raise TimeoutError(f"hub did not release disposable identity {name!r}")


async def _tls_terminating_proxy(certfile, keyfile, backend_uri, *, port=None):
    """Serve a TLS-terminating WebSocket proxy on a selected local port."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile, keyfile)

    async def handler(client):
        async with ws_connect(backend_uri) as upstream:

            async def relay(source, target):
                async for message in source:
                    await target.send(message)

            tasks = {
                asyncio.create_task(relay(client, upstream)),
                asyncio.create_task(relay(upstream, client)),
            }
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            for task in done:
                task.result()
            for task in pending:
                with pytest.raises(asyncio.CancelledError):
                    await task

    selected_port = _free_port() if port is None else port
    server = await ws_serve(handler, "127.0.0.1", selected_port, ssl=context)
    return server, selected_port


def _seeded_hub(tmp_path):
    store = EventStore(tmp_path / "peer.db")
    store.append(
        EventKind.LEDGER_TASK,
        {
            "task_id": "T1",
            "title": "live trust reload",
            "status": "open",
            "created_at": time.time(),
            "updated_at": time.time(),
        },
        durable=True,
    )
    store.append(
        EventKind.LEDGER_PROGRESS,
        {
            "task_id": "T1",
            "author": "fleet-a",
            "kind": "note",
            "text": "seed",
            "posted_at": time.time(),
        },
        durable=True,
    )
    serving = write_multihub_test_material(
        tmp_path,
        hub_id="syn-peer-serving",
        senders=("fleet-a",),
    )
    return store, SynapseHub(
        hub_id="syn-peer",
        journal=store,
        multihub_serving_policy=injected_serving_policy(serving),
    )


def _write_trust_config(path, certfiles, signing_key_ids):
    """Atomically replace the versioned operator trust config."""
    temporary = path.with_suffix(".new")
    temporary.write_text(
        json.dumps(
            {
                "version": 1,
                "peers": {
                    "syn-peer": {
                        "domain_id": "syn-peer",
                        "namespace": "SYNAPSE-CHANNEL",
                        "signing_key_ids": list(signing_key_ids),
                        "certfiles": [str(certfile) for certfile in certfiles],
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    os.replace(temporary, path)


def _write_federation_store(path, certfile, signing_key_id):
    """Write the initial policy consumed by the live reload scenario."""
    peer = FederationPeer(
        domain_id="syn-peer",
        namespaces=frozenset({"SYNAPSE-CHANNEL"}),
        certificate_pins=frozenset({certificate_sha256_pin(certfile)}),
        signing_key_ids=frozenset({signing_key_id}),
        scope_grants=(ScopeGrant("read", "SYNAPSE-CHANNEL"),),
    )
    save_store(
        path,
        [
            FederationRecord(
                peer,
                PeerProvenance(source="live-test", imported_at=1.0, confirmed_by="operator"),
            )
        ],
    )


def _append_progress(store, marker):
    """Append one uniquely observable event to the live peer hub."""
    return store.append(
        EventKind.LEDGER_PROGRESS,
        {
            "task_id": "T1",
            "author": "fleet-a",
            "kind": "note",
            "text": marker,
            "posted_at": time.time(),
        },
        durable=True,
    )


def _run_federation_command(store_path, action, *arguments):
    """Run the real lifecycle CLI and require a successful mutation."""
    assert (
        cli.main(
            [
                "federation",
                action,
                "--federation-store",
                str(store_path),
                "--domain",
                "syn-peer",
                *arguments,
            ]
        )
        == 0
    )


async def _replace_proxy(proxy, certfile, keyfile, backend_uri, port):
    """Replace the live proxy certificate without restarting the daemon."""
    proxy.close()
    await proxy.wait_closed()
    replacement, replacement_port = await _tls_terminating_proxy(
        certfile,
        keyfile,
        backend_uri,
        port=port,
    )
    assert replacement_port == port
    return replacement


async def test_running_daemon_reloads_revocation_keys_certificates_and_bad_updates(tmp_path):
    old_cert, old_key = _make_cert(tmp_path, "old-edge")
    new_cert, new_key = _make_cert(tmp_path, "new-edge")
    federation_store = tmp_path / "federation.json"
    trust_config = tmp_path / "trust.json"
    old_signing_key = "ed25519:old"
    new_signing_key = "ed25519:new"
    _write_federation_store(federation_store, old_cert, old_signing_key)
    _write_trust_config(trust_config, [old_cert], [old_signing_key])

    store, hub = _seeded_hub(tmp_path)
    hub_port = _free_port()
    hub_uri = f"ws://127.0.0.1:{hub_port}"
    serve_task = asyncio.create_task(hub.serve("127.0.0.1", hub_port))
    proxy = None
    clock = [time.time()]
    try:
        await _await_listening(hub_port)
        proxy, proxy_port = await _tls_terminating_proxy(old_cert, old_key, hub_uri)
        link = PeerLink(
            peer_id="syn-peer",
            uri=f"wss://localhost:{proxy_port}",
            poll_interval=1.0,
        )
        trust = FederationTrust.load(
            federation_store=federation_store,
            trust_config=trust_config,
        )
        fetcher = default_fetcher_factory(
            "fleet-a",
            trust=trust,
            clock=lambda: clock[0],
        )(link)
        assert isinstance(fetcher, LiveTrustFetcher)
        daemon = SyncDaemon(
            local_id="fleet-a",
            links=[link],
            journal=PeerJournal(tmp_path / "state-live-reload"),
            fetcher_factory=lambda _link: fetcher,
            backoff=BackoffPolicy(initial=1.0, maximum=1.0),
            clock=lambda: clock[0],
            elapsed_clock=lambda: clock[0],
        )

        async def run_due_cycle():
            # The daemon's production loop waits a real poll interval. This
            # test advances only its virtual clock, so synchronize with the
            # disposable TLS proxy's upstream teardown before reconnecting.
            await _await_name_released(hub, "fleet-a")
            clock[0] += 2.0
            return await daemon.run_cycle()

        initial = await daemon.run_cycle()
        assert initial.peers[0].cursor == 2
        assert initial.peers[0].consecutive_failures == 0
        initial_generation = fetcher.generation
        assert initial_generation is not None

        _append_progress(store, "revoked")
        _run_federation_command(federation_store, "revoke")
        revoked = await run_due_cycle()
        assert revoked.peers[0].cursor == 2
        assert revoked.peers[0].consecutive_failures == 1
        assert "revoked_peering" in str(revoked.peers[0].last_error)
        revoked_generation = fetcher.generation
        assert revoked_generation is not None
        assert revoked_generation != initial_generation

        clock[0] += 2.0
        _run_federation_command(federation_store, "reinstate")
        reinstated = await run_due_cycle()
        assert reinstated.peers[0].cursor == 3
        assert reinstated.peers[0].consecutive_failures == 0
        assert fetcher.generation == initial_generation

        _run_federation_command(federation_store, "add-pin", "--certfile", str(new_cert))
        _run_federation_command(federation_store, "add-key", "--key-id", new_signing_key)
        _write_trust_config(
            trust_config,
            [old_cert, new_cert],
            [old_signing_key, new_signing_key],
        )
        _append_progress(store, "overlap-old-certificate")
        overlap_old = await run_due_cycle()
        assert overlap_old.peers[0].cursor == 4
        assert overlap_old.peers[0].consecutive_failures == 0

        proxy = await _replace_proxy(proxy, new_cert, new_key, hub_uri, proxy_port)
        _append_progress(store, "overlap-new-certificate")
        overlap_new = await run_due_cycle()
        assert overlap_new.peers[0].cursor == 5
        assert overlap_new.peers[0].consecutive_failures == 0

        _run_federation_command(federation_store, "remove-pin", "--certfile", str(old_cert))
        _run_federation_command(federation_store, "remove-key", "--key-id", old_signing_key)
        _append_progress(store, "retired-material-removed")
        retired = await run_due_cycle()
        assert retired.peers[0].cursor == 6
        assert retired.peers[0].consecutive_failures == 0

        proxy = await _replace_proxy(proxy, old_cert, old_key, hub_uri, proxy_port)
        _append_progress(store, "retired-certificate-refused")
        retired_certificate = await run_due_cycle()
        assert retired_certificate.peers[0].cursor == 6
        assert retired_certificate.peers[0].consecutive_failures == 1
        assert "certificate" in str(retired_certificate.peers[0].last_error).lower()

        clock[0] += 2.0
        proxy = await _replace_proxy(proxy, new_cert, new_key, hub_uri, proxy_port)
        _write_trust_config(trust_config, [new_cert], [old_signing_key])
        retired_key = await run_due_cycle()
        assert retired_key.peers[0].cursor == 6
        assert retired_key.peers[0].consecutive_failures == 2
        assert "no configured signing key" in str(retired_key.peers[0].last_error)

        clock[0] += 2.0
        _write_trust_config(trust_config, [new_cert], [new_signing_key])
        recovered_key = await run_due_cycle()
        assert recovered_key.peers[0].cursor == 7
        assert recovered_key.peers[0].consecutive_failures == 0

        _append_progress(store, "corrupt-config-refused")
        valid_config = trust_config.read_bytes()
        trust_config.write_text("{", encoding="utf-8")
        generation_before_corruption = fetcher.generation
        corrupt = await run_due_cycle()
        assert corrupt.peers[0].cursor == 7
        assert corrupt.peers[0].consecutive_failures == 1
        assert "not valid JSON" in str(corrupt.peers[0].last_error)
        assert fetcher.generation == generation_before_corruption

        clock[0] += 2.0
        trust_config.write_bytes(valid_config)
        recovered_config = await run_due_cycle()
        assert recovered_config.peers[0].cursor == 8
        assert recovered_config.peers[0].consecutive_failures == 0

        _append_progress(store, "unreadable-config-refused")
        trust_config.chmod(0o000)
        try:
            unreadable = await run_due_cycle()
        finally:
            trust_config.chmod(0o600)
        assert unreadable.peers[0].cursor == 8
        assert unreadable.peers[0].consecutive_failures == 1
        assert "unreadable" in str(unreadable.peers[0].last_error)

        clock[0] += 2.0
        recovered_permissions = await run_due_cycle()
        assert recovered_permissions.peers[0].cursor == 9
        assert recovered_permissions.peers[0].consecutive_failures == 0
    finally:
        if proxy is not None:
            proxy.close()
            await proxy.wait_closed()
        serve_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await serve_task
        store.close()
