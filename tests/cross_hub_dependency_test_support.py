# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — cross-hub dependency-unblock live test infrastructure
"""Provide real hub, Git, and ceremony subprocess fixtures for the cross-hub tests."""

from __future__ import annotations

import hashlib
import json
import socket
import subprocess  # nosec B404
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from synapse_channel.core.persistence import EventStore

from otel_test_support import isolated_environment

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "demos" / "cross-hub" / "dependency_unblock.sh"
_SYNAPSE_BIN = Path(sys.executable).with_name("synapse")


def _free_port() -> int:
    """Reserve and return one currently unused loopback TCP port."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _wait_for_hub(process: subprocess.Popen[str], port: int, log_path: Path) -> None:
    """Wait until a hub accepts TCP connections or expose its early failure."""
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(log_path.read_text(encoding="utf-8"))
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"hub did not become ready on port {port}")


@contextmanager
def running_hub(
    tmp_path: Path,
    *,
    hub_id: str,
    db_path: Path,
    token_file: Path,
) -> Iterator[str]:
    """Run one token-protected Core hub with a distinct durable store."""
    port = _free_port()
    log_path = tmp_path / f"{hub_id}.log"
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(  # nosec B603
            [
                str(_SYNAPSE_BIN),
                "hub",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--hub-id",
                hub_id,
                "--db",
                str(db_path),
                "--token-file",
                str(token_file),
            ],
            cwd=ROOT,
            env=isolated_environment(tmp_path / f"{hub_id}-home"),
            stdout=log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            _wait_for_hub(process, port, log_path)
            yield f"ws://127.0.0.1:{port}"
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def run(
    phase: str,
    *args: str,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run one shipped ceremony phase in the current isolated environment."""
    return subprocess.run(  # nosec B603
        [
            "bash",
            str(SCRIPT),
            phase,
            *args,
            "--synapse-bin",
            str(_SYNAPSE_BIN),
            "--python-bin",
            sys.executable,
            "--timeout-seconds",
            "12",
        ],
        cwd=ROOT,
        env=env,
        check=False,
        capture_output=True,
        text=True,
        timeout=40,
    )


def git_repo(tmp_path: Path) -> Path:
    """Create a real committed two-file worktree without invoking user hooks."""
    repo = tmp_path / "repo"
    subprocess.run(  # nosec B603 B607 -- fixed test-only Git commands
        ["git", "init", "-b", "main", str(repo)],
        check=True,
        capture_output=True,
        text=True,
    )
    (repo / "producer.txt").write_text("producer\n", encoding="utf-8")
    (repo / "consumer.txt").write_text("consumer\n", encoding="utf-8")
    subprocess.run(  # nosec B603 B607
        ["git", "-C", str(repo), "add", "producer.txt", "consumer.txt"],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(  # nosec B603 B607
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


def event_rows(db_path: Path) -> list[tuple[str, str, str]]:
    """Read the durable kind, task id, and status sequence from one hub."""
    store = EventStore(db_path)
    try:
        return [
            (
                event.kind,
                str(event.payload.get("task_id") or ""),
                str(event.payload.get("status") or ""),
            )
            for event in store.read_all()
        ]
    finally:
        store.close()


def assert_release_commit(db_path: Path, *, task_id: str, owner: str) -> int:
    """Verify both durable release witnesses and return the committed journal cursor."""
    store = EventStore(db_path)
    try:
        release, commit = store.read_all()[-2:]
        assert release.kind == "release" and release.payload["task_id"] == task_id
        assert commit.kind == "idempotency" and commit.seq == release.seq + 1
        payload = commit.payload
        response = payload["response"]
        assert response["sender"] == "SynapseHub" and response["type"] == "release_granted"
        assert response["task_id"] == task_id and response["owner"] == owner
        assert response["receipt"]["released"] is True
        assert response["receipt"]["task_id"] == task_id
        assert response["receipt"]["owner"] == owner
        assert payload["key"] == f"{owner}\0release\0{response['release_operation_id']}"
        assert payload["request_digest"] == response["request_digest"]
        assert payload["first_event_seq"] == release.seq and payload["commit_seq"] == commit.seq
        digest = hashlib.sha256(
            json.dumps(response, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode(
                "ascii"
            )
        ).hexdigest()
        assert payload["response_sha256"] == digest
        operation = store.get_operation(payload["key"])
        assert operation is not None and operation.response == response
        assert operation.first_event_seq == release.seq and operation.commit_seq == commit.seq
        assert operation.request_digest == payload["request_digest"]
        assert operation.response_sha256 == digest
        return commit.seq
    finally:
        store.close()


def live_args(
    *,
    uri: str,
    db_path: Path,
    hub_id: str,
    run_id: str,
    name: str,
    repo: Path,
    claim_path: str,
    token_file: Path,
) -> tuple[str, ...]:
    """Return the shared live-phase argument vector."""
    return (
        "--uri",
        uri,
        "--db",
        str(db_path),
        "--hub-id",
        hub_id,
        "--run-id",
        run_id,
        "--name",
        name,
        "--repo",
        str(repo),
        "--path",
        claim_path,
        "--token-file",
        str(token_file),
    )


def offline_args(
    *,
    producer_db: Path,
    consumer_db: Path,
    run_id: str,
    output: Path,
) -> tuple[str, ...]:
    """Return the warning-free two-hub offline argument vector."""
    return (
        "--producer-db",
        str(producer_db),
        "--consumer-db",
        str(consumer_db),
        "--producer-hub",
        "hub-b",
        "--consumer-hub",
        "hub-a",
        "--run-id",
        run_id,
        "--clock-skew",
        "hub-b=0",
        "--clock-skew",
        "hub-a=0",
        "--out",
        str(output),
    )
