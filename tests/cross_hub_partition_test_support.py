# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real hub and TCP-link support for the cross-hub partition drill
"""Run dedicated Core hubs, a stoppable TCP relay, and the shipped cross-hub script."""

from __future__ import annotations

import json
import multiprocessing
import select
import socket
import socketserver
import subprocess
import sys
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import cast

from synapse_channel.core.tls import certificate_sha256_pin

from hang_guard import HANG_GUARD_SECONDS
from licence_test_support import write_licence_material
from multihub_serving_test_support import MultiHubTestMaterial

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "demos" / "cross-hub" / "partition_drill.sh"
BASH_BIN = Path("/usr/bin/bash")
SYNAPSE_BIN = Path(sys.executable).with_name("synapse")
FLEET_BIN = Path(sys.executable).with_name("synapse-fleet")
NAMESPACE = "CROSS-HUB-PARTITION"
EDGE_HUB = "hub-a"
PEER_HUB = "hub-b"
RUN_ID = "cross-hub-partition-test"


def free_port() -> int:
    """Return one currently unused loopback TCP port."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _wait_for_port(
    process: subprocess.Popen[str] | multiprocessing.Process,
    port: int,
    label: str,
    log_path: Path | None = None,
) -> None:
    deadline = time.monotonic() + HANG_GUARD_SECONDS
    while time.monotonic() < deadline:
        alive = (
            process.poll() is None if isinstance(process, subprocess.Popen) else process.is_alive()
        )
        if not alive:
            detail = log_path.read_text(encoding="utf-8") if log_path is not None else ""
            raise AssertionError(f"{label} exited before readiness\n{detail}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"{label} did not become ready")


def _terminate(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=HANG_GUARD_SECONDS)


@contextmanager
def running_peer_hub(
    tmp_path: Path,
    *,
    db_path: Path,
    advertised_host: str | None = None,
    serving: MultiHubTestMaterial | None = None,
) -> Iterator[str]:
    """Run the dedicated peer hub and yield its direct URI."""
    port = free_port()
    log_path = tmp_path / "peer-hub.log"
    advertised_args = () if advertised_host is None else ("--advertised-host", advertised_host)
    serving_args = (
        ()
        if serving is None
        else (
            "--tls-certfile",
            str(serving.server_certificate),
            "--tls-keyfile",
            str(serving.server_key),
            "--multihub-serving-policy",
            str(serving.serving_policy),
        )
    )
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            [
                str(SYNAPSE_BIN),
                "hub",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--hub-id",
                PEER_HUB,
                "--db",
                str(db_path),
                *advertised_args,
                *serving_args,
            ],
            cwd=ROOT,
            stdout=log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            _wait_for_port(process, port, "peer hub", log_path)
            scheme = "wss" if serving is not None else "ws"
            yield f"{scheme}://127.0.0.1:{port}"
        finally:
            _terminate(process)


@contextmanager
def running_edge_hub(
    tmp_path: Path,
    *,
    db_path: Path,
    peer_uri: str,
    watch_material: MultiHubTestMaterial | None = None,
) -> Iterator[str]:
    """Run the edge hub with a real standing watch through ``peer_uri``."""
    port = free_port()
    log_path = tmp_path / "edge-hub.log"
    watch_security_args = (
        ()
        if watch_material is None
        else (
            "--multihub-watch-pin",
            f"{PEER_HUB}={certificate_sha256_pin(watch_material.server_certificate)}",
            "--multihub-client-certfile",
            str(watch_material.client_certificate),
            "--multihub-client-keyfile",
            str(watch_material.client_key),
        )
    )
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            [
                str(SYNAPSE_BIN),
                "hub",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--hub-id",
                EDGE_HUB,
                "--db",
                str(db_path),
                "--namespace-owner",
                f"{NAMESPACE}={EDGE_HUB}",
                "--multihub-watch",
                f"{PEER_HUB}={peer_uri}",
                "--multihub-watch-interval",
                "1",
                *watch_security_args,
            ],
            cwd=ROOT,
            stdout=log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            _wait_for_port(process, port, "edge hub", log_path)
            yield f"ws://127.0.0.1:{port}"
        finally:
            _terminate(process)


class _RelayServer(socketserver.ThreadingTCPServer):
    """TCP server carrying the fixed upstream port for its handlers."""

    allow_reuse_address = True
    daemon_threads = True
    target_port: int


class _RelayHandler(socketserver.BaseRequestHandler):
    """Copy bytes bidirectionally between one client and the peer hub."""

    def handle(self) -> None:
        server = cast("_RelayServer", self.server)
        try:
            upstream = socket.create_connection(
                ("127.0.0.1", server.target_port), timeout=HANG_GUARD_SECONDS
            )
        except OSError:
            return
        with upstream:
            endpoints = (self.request, upstream)
            while True:
                ready, _, _ = select.select(endpoints, (), (), 1.0)
                for source in ready:
                    try:
                        data = source.recv(65_536)
                    except OSError:
                        return
                    if not data:
                        return
                    target = upstream if source is self.request else self.request
                    try:
                        target.sendall(data)
                    except OSError:
                        return


def _serve_relay(listen_port: int, target_port: int) -> None:
    with _RelayServer(("127.0.0.1", listen_port), _RelayHandler) as server:
        server.target_port = target_port
        server.serve_forever(poll_interval=0.1)


class TcpRelay:
    """A real loopback TCP link that tests can stop and restart on one port."""

    def __init__(self, listen_port: int, target_port: int, *, secure: bool = False) -> None:
        self.listen_port = listen_port
        self.target_port = target_port
        self.secure = secure
        self._process: multiprocessing.Process | None = None

    @property
    def uri(self) -> str:
        """Return the stable WebSocket URI clients use through the relay."""
        scheme = "wss" if self.secure else "ws"
        return f"{scheme}://127.0.0.1:{self.listen_port}"

    def start(self) -> None:
        """Start the relay on its stable listening port."""
        if self._process is not None and self._process.is_alive():
            raise RuntimeError("relay is already running")
        process = multiprocessing.Process(
            target=_serve_relay,
            args=(self.listen_port, self.target_port),
            daemon=True,
        )
        process.start()
        self._process = process
        _wait_for_port(process, self.listen_port, "TCP relay")

    def stop(self) -> None:
        """Stop the relay and every forwarded connection."""
        process = self._process
        if process is None:
            return
        if process.is_alive():
            process.terminate()
            process.join(timeout=HANG_GUARD_SECONDS)
        if process.is_alive():
            process.kill()
            process.join(timeout=HANG_GUARD_SECONDS)
        self._process = None

    def __enter__(self) -> TcpRelay:
        """Start and return the relay."""
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        """Stop the relay on context exit."""
        self.stop()


def git_repo(tmp_path: Path) -> Path:
    """Create a committed one-file Git worktree without user hooks."""
    repo = tmp_path / "repo"
    subprocess.run(
        ["git", "init", "-b", "main", str(repo)],
        check=True,
        capture_output=True,
        text=True,
    )
    (repo / "probe.txt").write_text("partition drill\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo), "add", "probe.txt"],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "user.name=cross-hub Test",
            "-c",
            "user.email=cross-hub@example.invalid",
            "-C",
            str(repo),
            "commit",
            "-m",
            "test fixture",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return repo


def write_config(
    tmp_path: Path,
    *,
    state_dir: Path,
    peer_uri: str,
    serving: MultiHubTestMaterial | None = None,
) -> Path:
    """Write a signed-licence, one-peer Fleet version-two configuration."""
    material = write_licence_material(tmp_path, hub_limit=2)
    config = tmp_path / "fleet.json"
    peer: dict[str, object] = {
        "id": PEER_HUB,
        "uri": peer_uri,
        "interval": 1,
        "limit": 500,
    }
    if serving is not None:
        peer.update(
            {
                "client_certificate_file": str(serving.client_certificate),
                "client_key_file": str(serving.client_key),
                "trust": {
                    "config": str(serving.fleet_trust_config),
                    "federation_store": str(serving.fleet_federation_store),
                },
            }
        )
    document = {
        "version": 2,
        "local_id": "fleet-cross-hub-partition-test",
        "state_dir": str(state_dir),
        "licence_file": str(material.licence_path),
        "licence_trust_store": str(material.trust_path),
        "scheduler": {
            "max_concurrency": 1,
            "max_pages": 10,
            "max_events": 10_000,
            "max_peer_seconds": 5,
        },
        "peers": [peer],
    }
    config.write_text(json.dumps(document), encoding="utf-8")
    config.chmod(0o600)
    return config


def common_live_args(*, host_label: str, output: Path) -> tuple[str, ...]:
    """Return identifiers, host label, output, and exact executable overrides."""
    return (
        "--run-id",
        RUN_ID,
        "--namespace",
        NAMESPACE,
        "--edge-hub",
        EDGE_HUB,
        "--peer-hub",
        PEER_HUB,
        "--host-label",
        host_label,
        "--out",
        str(output),
        "--synapse-bin",
        str(SYNAPSE_BIN),
        "--python-bin",
        sys.executable,
        "--timeout-seconds",
        "15",
    )


def edge_args(
    *,
    edge_uri: str,
    config: Path,
    state_dir: Path,
    repo: Path,
    host_label: str,
    output: Path,
) -> tuple[str, ...]:
    """Return the common edge-side live phase arguments."""
    return (
        *common_live_args(host_label=host_label, output=output),
        "--fleet-bin",
        str(FLEET_BIN),
        "--edge-uri",
        edge_uri,
        "--fleet-config",
        str(config),
        "--state-dir",
        str(state_dir),
        "--repo",
        str(repo),
        "--path",
        "probe.txt",
    )


def run_phase(phase: str, arguments: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Run one shipped ceremony phase and capture its complete result."""
    return subprocess.run(
        [str(BASH_BIN), str(SCRIPT), phase, *arguments],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=90,
    )


def read_json(path: Path) -> Mapping[str, object]:
    """Read one test-produced JSON object."""
    value: object = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, Mapping):
        raise AssertionError(f"expected JSON object at {path}")
    return cast("Mapping[str, object]", value)
