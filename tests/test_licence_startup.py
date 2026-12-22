# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real daemon licence-startup acceptance
"""Run the Fleet process through signed admission and refusal boundaries."""

import asyncio
import json
import socket
import sys
import time
from pathlib import Path

import pytest
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.persistence import EventStore

from hang_guard import HANG_GUARD_SECONDS
from licence_test_support import sign_document, trust_document, write_json, write_licence_material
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


def _write_config(tmp_path, material, uri, *, token_file=None):
    peer = {"id": "hub-b", "uri": uri, "interval": 0.1, "limit": 10}
    if token_file is not None:
        peer["token_file"] = str(token_file)
    path = tmp_path / "fleet.json"
    path.write_text(
        json.dumps(
            {
                "version": 2,
                "local_id": "fleet-licence-e2e",
                "state_dir": str(tmp_path / "state"),
                "licence_file": str(material.licence_path),
                "licence_trust_store": str(material.trust_path),
                "scheduler": {
                    "max_concurrency": 1,
                    "max_pages": 2,
                    "max_events": 10,
                    "max_peer_seconds": 1.0,
                },
                "peers": [peer],
            }
        ),
        encoding="utf-8",
    )
    return path


async def _run_fleet(config_path):
    executable = Path(sys.executable).with_name("synapse-fleet")
    process = await asyncio.create_subprocess_exec(
        str(executable),
        "sync",
        "run",
        "--config",
        str(config_path),
        "--once",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=HANG_GUARD_SECONDS)
    return process.returncode, stdout, stderr


async def test_valid_licence_admits_a_real_cli_process_and_live_hub_pull(tmp_path):
    material = write_licence_material(tmp_path, hub_limit=2)
    store = EventStore(tmp_path / "hub.db")
    port = _free_port()
    serving = write_multihub_test_material(
        tmp_path,
        hub_id="hub-b",
        senders=("fleet-licence-e2e",),
    )
    hub = SynapseHub(
        hub_id="hub-b",
        journal=store,
        multihub_serving_policy=injected_serving_policy(serving),
    )
    store.append("task_update", {"task_id": "licence-e2e"})
    hub_task = asyncio.create_task(hub.serve("127.0.0.1", port))
    try:
        await _wait_for_listener(port)
        config_path = _write_config(tmp_path, material, f"ws://127.0.0.1:{port}")

        returncode, stdout, stderr = await _run_fleet(config_path)

        assert returncode == 0, stderr.decode()
        assert stdout == stderr == b""
        status = json.loads((tmp_path / "state/status.json").read_text(encoding="utf-8"))
        assert status["peers"][0]["cursor"] == 1
        rendered = json.dumps(status)
        assert "licensee-test" not in rendered
        assert material.key_id not in rendered
    finally:
        hub_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await hub_task
        store.close()


async def test_invalid_licence_refuses_before_peer_credentials_or_network(tmp_path):
    material = write_licence_material(tmp_path, hub_limit=2)
    tampered = dict(material.document)
    tampered["hub_limit"] = 99
    write_json(material.licence_path, tampered, 0o600)
    missing_token = tmp_path / "missing.token"
    config_path = _write_config(tmp_path, material, "ws://127.0.0.1:1", token_file=missing_token)

    returncode, stdout, stderr = await _run_fleet(config_path)

    assert returncode == 2
    assert stdout == b""
    diagnostic = stderr.decode()
    assert "licence signature does not verify" in diagnostic
    assert "token file" not in diagnostic
    assert not (tmp_path / "state").exists()


async def test_trust_revocation_is_enforced_on_the_next_process_start(tmp_path):
    material = write_licence_material(tmp_path, hub_limit=2)
    config_path = _write_config(tmp_path, material, "ws://127.0.0.1:1")
    expired = dict(material.document)
    now = int(time.time())
    expired.update(issued_at=now - 7200, not_before=now - 7200, expires_at=now - 3600)
    write_json(material.licence_path, sign_document(expired, material.private_key), 0o600)

    returncode, _stdout, stderr = await _run_fleet(config_path)
    assert returncode == 2
    assert b"licence has expired" in stderr

    write_json(material.licence_path, material.document, 0o600)
    write_json(material.trust_path, trust_document(material.private_key, revoked=True), 0o644)
    returncode, _stdout, stderr = await _run_fleet(config_path)
    assert returncode == 2
    assert b"licence signature key is revoked" in stderr
