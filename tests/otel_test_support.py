# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real journal fixtures for federated OTel tests
"""Build complete two-hub logs, Fleet state, projections, and receipts."""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from hang_guard import HANG_GUARD_SECONDS
from licence_test_support import write_licence_material
from multihub_serving_test_support import write_multihub_test_material
from synapse_fleet.federated_otel import FederatedOtelBatch, build_federated_otel_projection
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.otel_journal import FederatedJournalSnapshot, load_federated_journal
from synapse_fleet.otel_receipt import OtelExportReceipt, build_export_receipt
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status

NOW = 10_000.0
HUB_A = "hub-a"
HUB_B = "hub-b"
SERVICE_NAME = "fleet-otel-test"
COLLECTOR_BASE = "http://127.0.0.1:4318"
TRACE_ENDPOINT = f"{COLLECTOR_BASE}/v1/traces"
ROOT = Path(__file__).resolve().parents[1]
SYNAPSE_BIN = Path(sys.executable).with_name("synapse")
FLEET_BIN = Path(sys.executable).with_name("synapse-fleet")


@dataclass(frozen=True)
class LiveHub:
    """One dedicated test hub and its durable database."""

    hub_id: str
    uri: str
    db_path: Path
    ca_certificate: Path
    client_certificate: Path
    client_key: Path
    fleet_trust_config: Path
    fleet_federation_store: Path
    pid: int = 0
    home: Path | None = None


@dataclass(frozen=True)
class CollectorCapture:
    """One loopback OTLP receiver and its captured request map."""

    base_url: str
    requests: dict[str, tuple[str, bytes]]


@contextmanager
def capturing_collector(capture_path: Path | None = None) -> Iterator[CollectorCapture]:
    """Run an HTTP receiver that retains exact OTLP request bytes."""
    requests: dict[str, tuple[str, bytes]] = {}

    class Collector(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(length) if length else b""
            requests[self.path] = (str(self.headers.get("Content-Type")), body)
            if capture_path is not None and self.path == "/v1/traces":
                capture_path.write_bytes(body)
                capture_path.chmod(0o600)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, _format: str, *_args: Any) -> None:
            return None

    receiver = ThreadingHTTPServer(("127.0.0.1", free_port()), Collector)
    thread = threading.Thread(target=receiver.serve_forever, daemon=True)
    thread.start()
    try:
        port = int(receiver.server_address[1])
        yield CollectorCapture(base_url=f"http://127.0.0.1:{port}", requests=requests)
    finally:
        receiver.shutdown()
        receiver.server_close()
        thread.join(timeout=HANG_GUARD_SECONDS)


def stored(seq: int, ts: float, kind: str, **payload: object) -> StoredEvent:
    """Return one persisted coordination event."""
    return StoredEvent(seq=seq, ts=ts, kind=kind, payload=dict(payload))


def federated_logs() -> dict[str, tuple[StoredEvent, ...]]:
    """Return a cross-hub dependency with equal local sequence numbers."""
    return {
        HUB_A: (
            stored(
                1,
                NOW - 20,
                EventKind.LEDGER_TASK,
                task_id="producer",
                status="open",
                title="producer",
            ),
            stored(
                2,
                NOW - 19,
                EventKind.CLAIM,
                task_id="producer",
                owner="agent-a",
                status="claimed",
                paths=["src/a.py"],
                worktree="main",
            ),
            stored(
                3,
                NOW - 18,
                EventKind.LEDGER_TASK,
                task_id="producer",
                status="done",
            ),
            stored(4, NOW - 17, EventKind.RELEASE, task_id="producer"),
        ),
        HUB_B: (
            stored(
                1,
                NOW - 16,
                EventKind.LEDGER_TASK,
                task_id="consumer",
                status="open",
                depends_on=["producer"],
            ),
            stored(
                2,
                NOW - 15,
                EventKind.CLAIM,
                task_id="consumer",
                owner="agent-b",
                status="claimed",
                paths=["src/b.py"],
                worktree="main",
            ),
            stored(3, NOW - 14, EventKind.RELEASE, task_id="consumer"),
        ),
    }


def write_federated_state(
    state_dir: Path,
    *,
    logs: Mapping[str, Sequence[StoredEvent]] | None = None,
    written_at: float = NOW - 1,
    last_success_at: float = NOW - 2,
    caught_up: bool = True,
    failures: int = 0,
    skews: Mapping[str, float | None] | None = None,
    policy: JournalPolicy | None = None,
) -> PeerJournal:
    """Persist real peer journals and a matching daemon status snapshot."""
    selected = federated_logs() if logs is None else logs
    journal = PeerJournal(state_dir, policy=policy or JournalPolicy())
    for hub_id, events in selected.items():
        journal.append_events(hub_id, list(events))
    clock_skews = {HUB_A: 0.25, HUB_B: -0.5} if skews is None else dict(skews)
    write_status(
        state_dir,
        SyncStatus(
            local_id="fleet-observer",
            written_at=written_at,
            peers=[
                PeerSyncStatus(
                    peer_id=hub_id,
                    cursor=journal.cursor(hub_id),
                    last_success_at=last_success_at,
                    consecutive_failures=failures,
                    clock_skew_seconds=clock_skews.get(hub_id),
                    caught_up=caught_up,
                    last_cycle_pages=1,
                    last_cycle_events=len(events),
                    last_cycle_elapsed_seconds=0.1,
                )
                for hub_id, events in sorted(selected.items())
            ],
        ),
    )
    return journal


def sample_snapshot(state_dir: Path) -> FederatedJournalSnapshot:
    """Return one verified snapshot from real Fleet files."""
    write_federated_state(state_dir)
    return load_federated_journal(state_dir, clock=lambda: NOW)


def sample_batch(snapshot: FederatedJournalSnapshot) -> FederatedOtelBatch:
    """Project one sample snapshot."""
    return build_federated_otel_projection(snapshot.logs(), service_name=SERVICE_NAME)


def sample_receipt(state_dir: Path) -> OtelExportReceipt:
    """Return a valid semantic receipt over real journal evidence."""
    snapshot = sample_snapshot(state_dir)
    return build_export_receipt(
        snapshot,
        sample_batch(snapshot),
        generated_at=NOW,
        collector_base=COLLECTOR_BASE,
        collector_traces_endpoint=TRACE_ENDPOINT,
    )


def isolated_environment(home: Path | None) -> dict[str, str]:
    """Return the process environment with every per-user default path in ``home``.

    A spawned hub or client otherwise reads the developer's own files, such as
    ``~/synapse/identity-pins.json``; a hosted runner has none, so a test would
    pass there and fail locally. Every inherited ``SYN_*`` and ``SYNAPSE_*``
    variable is dropped as well: Core reads its coordination home, client token
    and ambient seat identity from them, and none of the developer's may reach a
    test hub or client. ``None`` keeps the inherited environment.
    """
    environment = os.environ.copy()
    if home is None:
        return environment
    for variable in [name for name in environment if name.startswith(("SYN_", "SYNAPSE_"))]:
        del environment[variable]
    for variable, relative in (
        ("HOME", "."),
        ("XDG_CONFIG_HOME", ".config"),
        ("XDG_STATE_HOME", ".local/state"),
        ("XDG_DATA_HOME", ".local/share"),
        ("XDG_CACHE_HOME", ".cache"),
    ):
        directory = home / relative
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        environment[variable] = str(directory.resolve())
    return environment


def free_port() -> int:
    """Return one currently unused loopback TCP port."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


@contextmanager
def running_hub(
    tmp_path: Path,
    hub_id: str,
    *,
    hub_arguments: Sequence[str] = (),
    identity_key_id: str | None = None,
    senders: Sequence[str] = ("fleet-otel-e2e",),
    validity_days: int = 1,
) -> Iterator[LiveHub]:
    """Run one real packaged Core hub and yield its URI and database.

    ``hub_arguments`` are appended to the ``synapse hub`` command line.
    ``identity_key_id`` makes the Fleet serving grant name that identity key.
    ``validity_days`` controls the real test certificates' expiry interval.
    """
    db_path = tmp_path / f"{hub_id}.db"
    home = tmp_path / f"{hub_id}-home"
    log_path = tmp_path / f"{hub_id}.log"
    serving = write_multihub_test_material(
        tmp_path,
        hub_id=hub_id,
        senders=tuple(senders),
        identity_key_id=identity_key_id,
        validity_days=validity_days,
    )
    ready_re = re.compile(r"Synapse Hub running on wss://127\.0\.0\.1:(\d+)\b")
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            [
                str(SYNAPSE_BIN),
                "hub",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--hub-id",
                hub_id,
                "--db",
                str(db_path),
                "--tls-certfile",
                str(serving.server_certificate),
                "--tls-keyfile",
                str(serving.server_key),
                "--multihub-serving-policy",
                str(serving.serving_policy),
                *hub_arguments,
            ],
            cwd=ROOT,
            env=isolated_environment(home),
            stdout=log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            deadline = time.monotonic() + 60.0
            port = 0
            while True:
                detail = log_path.read_text(encoding="utf-8")
                match = ready_re.search(detail)
                if match is not None:
                    port = int(match.group(1))
                    break
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise AssertionError(f"hub {hub_id} did not become ready\n{detail}")
                time.sleep(0.02)
            yield LiveHub(
                hub_id=hub_id,
                uri=f"wss://localhost:{port}",
                db_path=db_path,
                ca_certificate=serving.server_certificate,
                client_certificate=serving.client_certificate,
                client_key=serving.client_key,
                fleet_trust_config=serving.fleet_trust_config,
                fleet_federation_store=serving.fleet_federation_store,
                pid=process.pid,
                home=home,
            )
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=HANG_GUARD_SECONDS)


def run_synapse(hub: LiveHub, name: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    """Run one packaged Core command against ``hub``."""
    environment = isolated_environment(hub.home)
    environment["SSL_CERT_FILE"] = str(hub.ca_certificate)
    return subprocess.run(
        [str(SYNAPSE_BIN), *arguments, "--uri", hub.uri, "--name", name],
        cwd=ROOT,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )


def run_lock(
    hub: LiveHub,
    name: str,
    task_id: str,
    path: str,
) -> subprocess.CompletedProcess[str]:
    """Run one real lock/release lifecycle around ``true``."""
    environment = isolated_environment(hub.home)
    environment["SSL_CERT_FILE"] = str(hub.ca_certificate)
    return subprocess.run(
        [
            str(SYNAPSE_BIN),
            "lock",
            task_id,
            "--paths",
            path,
            "--uri",
            hub.uri,
            "--name",
            name,
            "--",
            "/usr/bin/true",
        ],
        cwd=ROOT,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )


def seed_cross_hub_dependency(hub_a: LiveHub, hub_b: LiveHub) -> None:
    """Record one real producer completion and dependent consumer claim.

    The seats are ``PROJECT/name`` identities: since Core 0.99.69 a bare task id
    may be scoped only to its caller's own project, so a bare caller cannot
    scope ``producer`` to ``fleet-otel``.
    """
    commands = (
        run_synapse(
            hub_a,
            "fleet-otel/agent-a",
            "task",
            "declare",
            "producer",
            "--project",
            "fleet-otel",
            "--title",
            "producer",
        ),
        run_lock(hub_a, "fleet-otel/agent-a", "producer", "src/a.py"),
        run_synapse(
            hub_a,
            "fleet-otel/agent-a",
            "task",
            "update",
            "producer",
            "--status",
            "done",
        ),
        run_synapse(
            hub_b,
            "fleet-otel/agent-b",
            "task",
            "declare",
            "consumer",
            "--project",
            "fleet-otel",
            "--title",
            "consumer",
            "--depends-on",
            "producer",
        ),
        run_lock(hub_b, "fleet-otel/agent-b", "consumer", "src/b.py"),
    )
    for command in commands:
        if command.returncode:
            raise AssertionError(command.stdout + command.stderr)


def write_live_fleet_config(
    tmp_path: Path,
    *,
    state_dir: Path,
    hubs: Sequence[LiveHub],
    identity: dict[str, str] | None = None,
    client_certificate: bool = True,
    local_id: str = "fleet-otel-e2e",
) -> Path:
    """Write a signed-licence Fleet config following every supplied hub.

    ``identity`` becomes the config's follower identity-key block, and
    ``client_certificate=False`` leaves out the peers' client certificates.
    """
    material = write_licence_material(tmp_path, hub_limit=len(hubs) + 1)
    config = tmp_path / "fleet.json"
    document = {
        "version": 2,
        "local_id": local_id,
        "state_dir": str(state_dir),
        "licence_file": str(material.licence_path),
        "licence_trust_store": str(material.trust_path),
        "scheduler": {
            "max_concurrency": len(hubs),
            "max_pages": 10,
            "max_events": 10_000,
            "max_peer_seconds": 5,
        },
        "peers": [
            {
                "id": hub.hub_id,
                "uri": hub.uri,
                **(
                    {
                        "client_certificate_file": str(hub.client_certificate),
                        "client_key_file": str(hub.client_key),
                    }
                    if client_certificate
                    else {}
                ),
                "trust": {
                    "config": str(hub.fleet_trust_config),
                    "federation_store": str(hub.fleet_federation_store),
                },
                "interval": 1,
                "limit": 500,
            }
            for hub in hubs
        ],
    }
    if identity is not None:
        document["identity"] = identity
    config.write_text(json.dumps(document), encoding="utf-8")
    config.chmod(0o600)
    return config
