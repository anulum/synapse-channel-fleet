# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — restartable real hubs and real processes for the operations acceptance
"""Real Core hubs that stop and start again, the real daemon, and the real ``ops`` command.

A :class:`HubService` keeps its port, journal, certificates and serving policy across
a restart, so a Fleet configuration written once follows the same hub through an
outage. Every wait is bounded by an assertion inside its loop, and every process this
module starts is stopped by the context that started it.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess  # nosec B404 - fixed argument vectors of the packaged commands
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from multihub_serving_test_support import MultiHubTestMaterial, write_multihub_test_material
from ops_activity_client import NAMESPACE
from otel_test_support import FLEET_BIN, ROOT, SYNAPSE_BIN, LiveHub, free_port, isolated_environment

ACTIVITY_CLIENT = Path(__file__).with_name("ops_activity_client.py")
"""The real client process that leaves participant, delivery and operation evidence."""

LOCAL_ID = "fleet-ops-acceptance"
"""The Fleet daemon's identity towards both hubs."""

WAIT_SECONDS = 30.0
"""Bound on every wait for a hub, the daemon or a snapshot."""


def wait_until(condition: Callable[[], bool], what: str) -> None:
    """Return once ``condition`` holds; fail after :data:`WAIT_SECONDS`."""
    deadline = time.monotonic() + WAIT_SECONDS
    while not condition():
        assert time.monotonic() < deadline, f"{what} did not happen within {WAIT_SECONDS:g} s"
        time.sleep(0.05)


def _accepts(port: int) -> bool:
    """Return whether something accepts a TCP connection on the loopback ``port``."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
            return True
    except OSError:
        return False


def _stop(process: subprocess.Popen[str], stop: signal.Signals) -> int:
    """Send ``stop`` to an owned process, wait for it, and kill it if it lingers."""
    try:
        process.send_signal(stop)
        return process.wait(timeout=10)
    finally:
        process.kill()  # a no-op once the process has been reaped
        process.wait()


@dataclass
class HubService:
    """One real packaged Core hub that keeps its port, journal and certificates."""

    hub_id: str
    root: Path
    port: int
    material: MultiHubTestMaterial
    acl_policy: Path
    process: subprocess.Popen[str] | None = field(default=None, repr=False)

    @property
    def home(self) -> Path:
        """Return the hub's isolated home directory."""
        return self.root / f"{self.hub_id}-home"

    @property
    def live(self) -> LiveHub:
        """Return the hub as the Fleet configuration writer and Core commands expect it."""
        return LiveHub(
            hub_id=self.hub_id,
            uri=f"wss://localhost:{self.port}",
            db_path=self.root / f"{self.hub_id}.db",
            ca_certificate=self.material.server_certificate,
            client_certificate=self.material.client_certificate,
            client_key=self.material.client_key,
            fleet_trust_config=self.material.fleet_trust_config,
            fleet_federation_store=self.material.fleet_federation_store,
            home=self.home,
        )

    def start(self) -> None:
        """Start the hub on its port and journal; return once it accepts connections."""
        with (self.root / f"{self.hub_id}.log").open("a", encoding="utf-8") as log:
            self.process = subprocess.Popen(  # nosec B603
                [
                    str(SYNAPSE_BIN),
                    "hub",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(self.port),
                    "--hub-id",
                    self.hub_id,
                    "--db",
                    str(self.live.db_path),
                    "--tls-certfile",
                    str(self.material.server_certificate),
                    "--tls-keyfile",
                    str(self.material.server_key),
                    "--multihub-serving-policy",
                    str(self.material.serving_policy),
                    "--acl-policy",
                    str(self.acl_policy),
                ],
                cwd=ROOT,
                env=isolated_environment(self.home),
                stdout=log,
                stderr=subprocess.STDOUT,
                text=True,
            )
        wait_until(lambda: _accepts(self.port), f"hub {self.hub_id} accepting connections")

    def stop(self) -> None:
        """Stop the hub this service started and check that its port is free again.

        Stopping a hub that has already stopped changes nothing: signalling, killing
        and waiting for a reaped process are no-ops.
        """
        assert self.process is not None, f"hub {self.hub_id} was not started"
        _stop(self.process, signal.SIGTERM)
        wait_until(lambda: not _accepts(self.port), f"hub {self.hub_id} closing its port")

    def leave_activity(self, workdir: Path) -> dict[str, object]:
        """Run the real activity client against the hub and return the hub's answers."""
        workdir.mkdir()
        environment = isolated_environment(self.root / f"{self.hub_id}-client-home")
        environment["SSL_CERT_FILE"] = str(self.material.server_certificate)
        result = subprocess.run(  # nosec B603
            [
                sys.executable,
                str(ACTIVITY_CLIENT),
                "--uri",
                self.live.uri,
                "--workdir",
                str(workdir),
            ],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        answers: dict[str, object] = json.loads(result.stdout)
        return answers


@contextmanager
def hub_service(root: Path, hub_id: str) -> Iterator[HubService]:
    """Create one hub's certificates, policy and evidence grant; run it; stop it at the end.

    The grant lets the activity client's identities (namespace :data:`NAMESPACE`) report
    the outcome and the verification of their operations.
    """
    material = write_multihub_test_material(root, hub_id=hub_id, senders=(LOCAL_ID,))
    acl_policy = root / f"{hub_id}-acl.json"
    acl_policy.write_text(
        json.dumps(
            {
                "rules": [
                    {
                        "permission": "operation-evidence",
                        "target_kind": "claim",
                        "target_pattern": "*",
                        "namespace": NAMESPACE,
                        "reason": "the acceptance's agents report their operations",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    service = HubService(hub_id, root, free_port(), material, acl_policy)
    service.start()
    try:
        yield service
    finally:
        service.stop()


@contextmanager
def fleet_daemon(config: Path, home: Path) -> Iterator[subprocess.Popen[str]]:
    """Run the real ``synapse-fleet sync run`` daemon; kill it if the body did not stop it."""
    with (home.parent / "daemon.log").open("a", encoding="utf-8") as log:
        process = subprocess.Popen(  # nosec B603
            [str(FLEET_BIN), "sync", "run", "--config", str(config)],
            cwd=ROOT,
            env=isolated_environment(home),
            stdout=log,
            stderr=subprocess.STDOUT,
            text=True,
        )
    try:
        yield process
    finally:
        process.kill()  # a no-op once the body has stopped and reaped it
        process.wait()


def stop_daemon(process: subprocess.Popen[str]) -> int:
    """Deliver the operator's stop signal to the daemon and return its exit status."""
    return _stop(process, signal.SIGTERM)


def ops(config: Path, *extra: str) -> tuple[int, dict[str, Any]]:
    """Run the real ``synapse-fleet ops --json`` command and return its exit and document."""
    result = subprocess.run(  # nosec B603
        [str(FLEET_BIN), "ops", "--config", str(config), "--json", *extra],
        cwd=ROOT,
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.stderr == "", result.stderr
    document: dict[str, Any] = json.loads(result.stdout)
    return result.returncode, document
