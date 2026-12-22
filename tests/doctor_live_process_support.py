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
import ssl
import subprocess
import sys
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from synapse_channel.core.auth import TokenAuthenticator
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.multihub_serving_config import load_multihub_serving_config
from synapse_channel.core.persistence import EventStore

from cli_offline_runtime_support import object_map, receipt
from hang_guard import HANG_GUARD_SECONDS
from licence_test_support import write_licence_material
from multihub_serving_test_support import MultiHubTestMaterial, write_multihub_test_material
from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory

LOCAL_ID = "fleet-doctor-live"
PEER_ID = "doctor-live-peer"
STARTUP_HANG_GUARD_SECONDS = 60.0
EXCHANGE_DEADLINE_SECONDS = 12.0


def executable_for_prefix(prefix: Path, os_name: str) -> Path:
    """Return the installed ``synapse-fleet`` console path for ``os_name``.

    Parameters
    ----------
    prefix : Path
        Python virtual-environment prefix.
    os_name : str
        ``os.name`` identifier (``"nt"`` or ``"posix"``).

    Returns
    -------
    Path
        Path to the installed ``synapse-fleet`` executable.
    """
    relative = "Scripts/synapse-fleet.exe" if os_name == "nt" else "bin/synapse-fleet"
    return prefix / relative


def terminate_expired_child(child: asyncio.subprocess.Process, *, os_name: str = os.name) -> None:
    """Forcibly terminate a timed-out CLI child process if it is still running.

    Parameters
    ----------
    child : asyncio.subprocess.Process
        Owned child process handle.
    os_name : str, optional
        Operating-system family name; defaults to ``os.name``.
    """
    if child.returncode is not None:
        return
    if os_name == "nt":
        killed = subprocess.run(
            ["taskkill.exe", "/PID", str(child.pid), "/T", "/F"],
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
            check=False,
        )
        assert killed.returncode == 0
    else:
        child.kill()


async def await_hub_ready(
    hub: SynapseHub,
    serve_task: asyncio.Task[None],
    *,
    startup_timeout: float = STARTUP_HANG_GUARD_SECONDS,
) -> tuple[str, int]:
    """Wait on the hub's own serving signal or expose an early server stop.

    Parameters
    ----------
    hub : SynapseHub
        In-process Core hub being started by ``serve_task``.
    serve_task : asyncio.Task[None]
        Task running ``hub.serve(...)``.
    startup_timeout : float, optional
        Hang guard in seconds while waiting for the hub bind signal.

    Returns
    -------
    tuple[str, int]
        Bound host and port reported by ``hub.wait_until_serving``.
    """
    serving_task = asyncio.create_task(hub.wait_until_serving(timeout=startup_timeout))
    try:
        done, _ = await asyncio.wait(
            {serve_task, serving_task}, return_when=asyncio.FIRST_COMPLETED
        )
        if serve_task in done:
            await serve_task
            raise AssertionError("owned Core server stopped before readiness")
        return await serving_task
    finally:
        if not serving_task.done():
            serving_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await serving_task


@dataclass
class LiveDiagnostic:
    """Retain one owned endpoint, material, journal and joined CLI observations."""

    root: Path
    uri: str
    material: MultiHubTestMaterial
    events: EventStore
    config: Path
    peer_contact: asyncio.Event = field(default_factory=asyncio.Event)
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

    async def invoke(
        self,
        args: Sequence[str],
        expected: int,
        *,
        command: Sequence[str] | None = None,
        startup_timeout: float = STARTUP_HANG_GUARD_SECONDS,
        exchange_deadline: float = EXCHANGE_DEADLINE_SECONDS,
    ) -> dict[str, object]:
        """Run one CLI child and measure its exchange deadline from first hub contact.

        Cold interpreter and coverage startup is bounded separately by
        ``startup_timeout`` until the child either exits locally or reaches the
        hub's TLS listener; once ``peer_contact`` fires, ``exchange_deadline``
        bounds the live exchange itself with zero retries.

        Parameters
        ----------
        args : Sequence[str]
            Arguments passed to ``synapse-fleet`` when ``command`` is omitted.
        expected : int
            Expected process exit status.
        command : Sequence[str] or None, optional
            Explicit command vector overriding the default ``synapse-fleet`` path.
        startup_timeout : float, optional
            Maximum seconds before first hub contact or local exit.
        exchange_deadline : float, optional
            Maximum seconds after first hub contact for the child to exit.

        Returns
        -------
        dict[str, object]
            Recorded process observation written to ``command-<pid>.json``.
        """
        argv = (
            [str(executable_for_prefix(Path(sys.prefix), os.name)), *args]
            if command is None
            else list(command)
        )
        environment = os.environ.copy()
        environment.pop("PYTHONPATH", None)
        self.peer_contact.clear()
        child = await asyncio.create_subprocess_exec(
            *argv,
            env=environment,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        communicate_task = asyncio.create_task(child.communicate())
        contact_task = asyncio.create_task(self.peer_contact.wait())
        expired = False
        stdout = b""
        stderr = b""
        try:
            done, _ = await asyncio.wait(
                {communicate_task, contact_task},
                timeout=startup_timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not done:
                expired = True
            elif communicate_task in done:
                stdout, stderr = await communicate_task
            else:
                try:
                    stdout, stderr = await asyncio.wait_for(
                        asyncio.shield(communicate_task), timeout=exchange_deadline
                    )
                except TimeoutError:
                    expired = True
        finally:
            if not contact_task.done():
                contact_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await contact_task
        if expired:
            terminate_expired_child(child)
            stdout, stderr = await asyncio.wait_for(communicate_task, timeout=HANG_GUARD_SECONDS)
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
    peer_contact = asyncio.Event()

    def _note_tls_contact(
        _ssl_object: object,
        _server_name: str | None,
        _ssl_context: object,
    ) -> int | None:
        peer_contact.set()
        return None

    context.set_servername_callback(_note_tls_contact)
    events = EventStore(":memory:")
    hub = SynapseHub(
        hub_id=PEER_ID,
        journal=events,
        enable_metrics=True,
        multihub_serving_policy=loaded.policy,
        authenticator=authenticator,
    )
    task = asyncio.create_task(hub.serve("127.0.0.1", 0, ssl_context=context))
    try:
        _, port = await await_hub_ready(hub, task)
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
        yield LiveDiagnostic(
            root,
            f"wss://127.0.0.1:{port}",
            material,
            events,
            config,
            peer_contact=peer_contact,
        )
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
