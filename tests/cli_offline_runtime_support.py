# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual installed offline command qualification
"""Prepare owned durable inputs and invoke the actual registered operator CLI."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory
from synapse_fleet.peer_journal import PeerJournal


@dataclass
class Runtime:
    """Keep one isolated proof root, real registered executable and original results."""

    root: Path
    calls: list[dict[str, object]] = field(default_factory=list)
    reservation: socket.socket | None = field(default=None, repr=False)

    @property
    def state(self) -> Path:
        """Return the single explicitly owned journal fixture location."""
        return self.root / "state"

    def reserved_uri(self) -> str:
        """Keep an exclusively owned nonlistening loopback endpoint until proof exit."""
        assert self.reservation is None
        self.reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if os.name == "nt":
            exclusive = vars(socket)["SO_EXCLUSIVEADDRUSE"]
            assert isinstance(exclusive, int)
            self.reservation.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        self.reservation.bind(("127.0.0.1", 0))
        return f"ws://127.0.0.1:{self.reservation.getsockname()[1]}"

    def close(self) -> None:
        """Release only this proof's own reserved socket on every outcome."""
        if self.reservation is not None:
            self.reservation.close()

    def invoke(self, args: list[str], expected: int) -> dict[str, object]:
        """Join one real CLI child under a deadline and retain its unmodified output."""
        executable = Path(sys.prefix) / (
            "Scripts/synapse-fleet.exe" if os.name == "nt" else "bin/synapse-fleet"
        )
        environment = os.environ.copy()
        environment.pop("PYTHONPATH", None)
        child = subprocess.Popen(
            [str(executable), *args],
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        expired = False
        try:
            stdout, stderr = child.communicate(timeout=12)
        except subprocess.TimeoutExpired:
            expired = True
            if child.poll() is None:
                if os.name == "nt":
                    terminated = subprocess.run(
                        ["taskkill.exe", "/PID", str(child.pid), "/T", "/F"],
                        capture_output=True,
                        text=True,
                        timeout=HANG_GUARD_SECONDS,
                        check=False,
                    )
                    assert terminated.returncode == 0
                else:
                    child.kill()
            stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
        result: dict[str, object] = {
            "argv": [str(executable), *args],
            "owned_pid": child.pid,
            "joined": True,
            "deadline_exceeded": expired,
            "exit_code": child.returncode,
            "stdout": stdout,
            "stderr": stderr,
        }
        receipt(self.root / f"command-{child.pid}.json", result)
        self.calls.append(result)
        assert not expired and child.returncode == expected, result
        assert "Traceback" not in stderr and "PRIVATE_" not in stderr
        return result


def output(result: dict[str, object]) -> str:
    """Require an actual textual stdout before inspecting an operator response."""
    value = result["stdout"]
    assert isinstance(value, str)
    return value


def document(result: dict[str, object]) -> dict[str, object]:
    """Require a JSON object response rather than assuming its decoded shape."""
    return object_map(json.loads(output(result)))


def journal_fixture(runtime: Runtime) -> PeerJournal:
    """Persist one actual observed task and live claim without starting a hub."""
    now = time.time()
    journal = PeerJournal(runtime.state)
    journal.append_events(
        "offline-peer",
        [
            StoredEvent(
                1,
                now,
                EventKind.LEDGER_TASK,
                {"task_id": "offline-task", "status": "open", "title": "retained task"},
            ),
            StoredEvent(
                2,
                now,
                EventKind.CLAIM,
                {"task_id": "offline-task", "owner": "offline-owner", "expires_at": now + 600},
            ),
        ],
    )
    return journal


def config_fixture(runtime: Runtime, licence: Path, trust: Path) -> Path:
    """Write a strict configuration using only an explicitly reserved peer endpoint."""
    body: dict[str, object] = {
        "version": 2,
        "local_id": "offline-cli-proof",
        "state_dir": str(runtime.state),
        "licence_file": str(licence),
        "licence_trust_store": str(trust),
        "scheduler": {
            "max_concurrency": 1,
            "max_pages": 1,
            "max_events": 4,
            "max_peer_seconds": 1.0,
        },
        "peers": [
            {"id": "offline-peer", "uri": runtime.reserved_uri(), "interval": 0.1, "limit": 4}
        ],
    }
    path = runtime.root / "fleet.json"
    atomic_replace_bytes(path, json.dumps(body).encode(), label="offline command configuration")
    return path


def prepare_root(root: Path) -> Runtime:
    """Refuse an existing proof namespace and create it with actual owner protections."""
    assert not root.exists()
    ensure_owner_directory(root, label="actual offline operator qualification")
    return Runtime(root)


def object_map(value: object) -> dict[str, object]:
    """Require actual string-key JSON objects before interpreting CLI responses."""
    assert isinstance(value, dict) and all(isinstance(key, str) for key in value)
    return cast(dict[str, object], value)


def receipt(path: Path, document: dict[str, object]) -> None:
    """Retain original process observations without overwriting earlier evidence."""
    with path.open("x", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
