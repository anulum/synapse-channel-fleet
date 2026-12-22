# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real per-peer credential acceptance
"""Run a config-driven process against two differently secured live hubs."""

import asyncio
import json
import socket
import sys
import time
from pathlib import Path

import pytest
from synapse_channel.core.auth import TokenAuthenticator
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.persistence import EventStore

from hang_guard import HANG_GUARD_SECONDS
from licence_test_support import write_licence_material
from multihub_serving_test_support import (
    injected_serving_policy,
    write_multihub_test_material,
)


def _free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


async def _wait_for_listener(port):
    deadline = time.monotonic() + HANG_GUARD_SECONDS
    while time.monotonic() < deadline:
        try:
            _reader, writer = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            await asyncio.sleep(0.01)
        else:
            writer.close()
            await writer.wait_closed()
            return
    pytest.fail(f"listener on port {port} did not become ready")


async def _wait_for_two_cursors(status_path):
    deadline = time.monotonic() + HANG_GUARD_SECONDS
    while time.monotonic() < deadline:
        try:
            status = json.loads(status_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            await asyncio.sleep(0.02)
            continue
        if {peer["peer_id"]: peer["cursor"] for peer in status["peers"]} == {
            "hub-b": 1,
            "hub-c": 1,
        }:
            return status
        await asyncio.sleep(0.02)
    pytest.fail("both secured peer cursors did not advance")


async def test_real_process_uses_distinct_tokens_without_argv_status_or_log_leak(tmp_path):
    tokens = {"hub-b": "B-ONLY-ULTRA-SECRET", "hub-c": "C-ONLY-ULTRA-SECRET"}
    stores = {peer_id: EventStore(tmp_path / f"{peer_id}.db") for peer_id in ("hub-b", "hub-c")}
    ports = {peer_id: _free_port() for peer_id in stores}
    hubs = {
        peer_id: SynapseHub(
            hub_id=peer_id,
            journal=stores[peer_id],
            authenticator=TokenAuthenticator([tokens[peer_id]]),
            multihub_serving_policy=injected_serving_policy(
                write_multihub_test_material(
                    tmp_path,
                    hub_id=peer_id,
                    senders=("fleet-process",),
                )
            ),
        )
        for peer_id in stores
    }
    for peer_id, store in stores.items():
        store.append("task_update", {"task_id": f"from-{peer_id}"})
    hub_tasks = {
        peer_id: asyncio.create_task(hubs[peer_id].serve("127.0.0.1", ports[peer_id]))
        for peer_id in hubs
    }
    process = None
    try:
        await asyncio.gather(*(_wait_for_listener(port) for port in ports.values()))
        peers = []
        for peer_id in ("hub-b", "hub-c"):
            token_path = tmp_path / f"{peer_id}.token"
            token_path.write_text(tokens[peer_id], encoding="utf-8")
            token_path.chmod(0o600)
            peers.append(
                {
                    "id": peer_id,
                    "uri": f"ws://127.0.0.1:{ports[peer_id]}",
                    "token_file": str(token_path),
                    "interval": 0.1,
                    "limit": 10,
                }
            )
        state_dir = tmp_path / "state"
        licence = write_licence_material(tmp_path, hub_limit=3)
        config_path = tmp_path / "fleet.json"
        config_path.write_text(
            json.dumps(
                {
                    "version": 2,
                    "local_id": "fleet-process",
                    "state_dir": str(state_dir),
                    "licence_file": str(licence.licence_path),
                    "licence_trust_store": str(licence.trust_path),
                    "scheduler": {
                        "max_concurrency": 2,
                        "max_pages": 4,
                        "max_events": 100,
                        "max_peer_seconds": 1.0,
                    },
                    "peers": peers,
                }
            ),
            encoding="utf-8",
        )
        executable = Path(sys.executable).with_name("synapse-fleet")
        process = await asyncio.create_subprocess_exec(
            str(executable),
            "sync",
            "run",
            "--config",
            str(config_path),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        status = await _wait_for_two_cursors(state_dir / "status.json")
        command_line = Path(f"/proc/{process.pid}/cmdline").read_bytes()
        status_bytes = json.dumps(status).encode()
        config_bytes = config_path.read_bytes()

        process.terminate()
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=HANG_GUARD_SECONDS)
        process = None

        combined = command_line + status_bytes + config_bytes + stdout + stderr
        for secret in tokens.values():
            assert secret.encode() not in combined
        assert b"--config" in command_line
        assert b"--token" not in command_line
        assert all(peer["consecutive_failures"] == 0 for peer in status["peers"])
    finally:
        if process is not None:
            process.kill()
            await process.wait()
        for task in hub_tasks.values():
            task.cancel()
        for task in hub_tasks.values():
            with pytest.raises(asyncio.CancelledError):
                await task
        for store in stores.values():
            store.close()
