# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — owned live diagnostic process fixtures
"""Serve real certificate-bound Core reads while joining actual Fleet CLI children."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import socket
import ssl
import subprocess
import sys
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path

from synapse_channel.core.auth import TokenAuthenticator
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.multihub_serving_config import load_multihub_serving_config
from synapse_channel.core.persistence import EventStore

from cli_offline_runtime_support import object_map, receipt
from licence_test_support import write_licence_material
from multihub_serving_test_support import MultiHubTestMaterial, write_multihub_test_material
from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory
from synapse_fleet.pinned_transport import pinned_ssl_context_from_pem

LOCAL_ID = "fleet-doctor-live"
PEER_ID = "doctor-live-peer"


@dataclass
class LiveDiagnostic:
    """Retain one owned endpoint, material, journal and joined CLI observations."""

    root: Path
    uri: str
    material: MultiHubTestMaterial
    events: EventStore
    config: Path
    calls: list[dict[str, object]] = field(default_factory=list)

    @property
    def state(self) -> Path:
        """Return the sole owned daemon state directory."""
        return self.root / "state"

    def doctor_args(self) -> list[str]:
        """Bind actual CLI diagnostics to this configuration and endpoint."""
        return [
            "doctor",
            "--local-id",
            LOCAL_ID,
            "--state-dir",
            str(self.state),
            "--peer",
            PEER_ID + "=" + self.uri,
            "--config",
            str(self.config),
            "--federation-store",
            str(self.material.fleet_federation_store),
            "--trust-config",
            str(self.material.fleet_trust_config),
        ]

    async def invoke(self, args: list[str], expected: int) -> dict[str, object]:
        """Join one real child under a deadline while the Core server loop remains live."""
        executable = Path(sys.prefix) / (
            "Scripts/synapse-fleet.exe" if os.name == "nt" else "bin/synapse-fleet"
        )
        argv = [str(executable), *args]
        environment = os.environ.copy()
        environment.pop("PYTHONPATH", None)
        child = await asyncio.create_subprocess_exec(
            *argv,
            env=environment,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        expired = False
        try:
            stdout, stderr = await asyncio.wait_for(child.communicate(), timeout=12)
        except asyncio.TimeoutError:
            expired = True
            if child.returncode is None:
                if os.name == "nt":
                    killed = subprocess.run(
                        ["taskkill.exe", "/PID", str(child.pid), "/T", "/F"],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    assert killed.returncode == 0
                else:
                    child.kill()
            stdout, stderr = await asyncio.wait_for(child.communicate(), timeout=5)
        result: dict[str, object] = {
            "argv": argv,
            "owned_pid": child.pid,
            "joined": child.returncode is not None,
            "deadline_exceeded": expired,
            "exit_code": child.returncode,
            "stdout": stdout.decode(),
            "stderr": stderr.decode(),
        }
        receipt(self.root / f"command-{child.pid}.json", result)
        self.calls.append(result)
        assert not expired and child.returncode == expected, result
        assert "Traceback" not in stderr.decode()
        return result


@contextlib.asynccontextmanager
async def live_diagnostic(
    root: Path, *, authenticator: TokenAuthenticator | None = None
) -> AsyncIterator[LiveDiagnostic]:
    """Own one real loopback TLS/mTLS hub and close its task and journal on every outcome.

    Parameters
    ----------
    root : Path
        Fresh, exclusively owned fixture directory.
    authenticator : TokenAuthenticator | None
        Optional real token gate in addition to the required client certificate.
    """
    assert not root.exists()
    ensure_owner_directory(root, label="owned live doctor fixture")
    licence = write_licence_material(root, hub_limit=2)
    material = write_multihub_test_material(
        root,
        hub_id=PEER_ID,
        senders=(LOCAL_ID,),
        validity_days=60,
    )
    loaded = load_multihub_serving_config(material.serving_policy)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(material.server_certificate, material.server_key)
    context.load_verify_locations(cadata=loaded.client_ca_data.decode())
    context.verify_mode = ssl.CERT_REQUIRED
    client = pinned_ssl_context_from_pem(
        material.server_certificate.read_text(),
        source="owned live doctor pin",
        client_certificate_pem=material.client_certificate.read_bytes(),
        client_key_pem=material.client_key.read_bytes(),
    )
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    events = EventStore(":memory:")
    hub = SynapseHub(
        hub_id=PEER_ID,
        journal=events,
        enable_metrics=True,
        multihub_serving_policy=loaded.policy,
        authenticator=authenticator,
    )
    task = asyncio.create_task(hub.serve("127.0.0.1", port, ssl_context=context))
    try:
        deadline = asyncio.get_running_loop().time() + 5
        while True:
            if task.done():
                await task
                raise AssertionError("owned Core server stopped before readiness")
            try:
                _, writer = await asyncio.open_connection(
                    "127.0.0.1",
                    port,
                    ssl=client,
                    server_hostname="127.0.0.1",
                )
            except OSError:
                assert asyncio.get_running_loop().time() < deadline
                await asyncio.sleep(0.01)
            else:
                writer.close()
                await writer.wait_closed()
                break
        config = root / "fleet.json"
        body = {
            "version": 2,
            "local_id": LOCAL_ID,
            "state_dir": str(root / "state"),
            "licence_file": str(licence.licence_path),
            "licence_trust_store": str(licence.trust_path),
            "scheduler": {
                "max_concurrency": 1,
                "max_pages": 10,
                "max_events": 1000,
                "max_peer_seconds": 5,
            },
            "peers": [
                {
                    "id": PEER_ID,
                    "uri": f"wss://127.0.0.1:{port}",
                    "interval": 0.1,
                    "limit": 100,
                    "health": {},
                    "client_certificate_file": str(material.client_certificate),
                    "client_key_file": str(material.client_key),
                    "trust": {
                        "config": str(material.fleet_trust_config),
                        "federation_store": str(material.fleet_federation_store),
                    },
                }
            ],
        }
        atomic_replace_bytes(config, json.dumps(body).encode(), label="owned live doctor config")
        yield LiveDiagnostic(root, f"wss://127.0.0.1:{port}", material, events, config)
    finally:
        task.cancel()
        try:
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=5)
        finally:
            events.close()


def peer_finding(result: dict[str, object]) -> tuple[dict[str, object], dict[str, object]]:
    """Validate actual JSON diagnostics before asserting operator findings."""
    stdout = result["stdout"]
    assert isinstance(stdout, str)
    report = object_map(json.loads(stdout))
    peers = report["peers"]
    assert isinstance(peers, list) and len(peers) == 1
    return report, object_map(peers[0])
