# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — exchange deadlines start at a real readiness event
"""Prove a command deadline starts at hub contact or at a database open."""

from __future__ import annotations

import socket
import subprocess
import sys
import textwrap
import time
from pathlib import Path

from cross_hub_dependency_test_support import (
    EXCHANGE_DEADLINE_SECONDS,
    SCRIPT,
    STARTUP_GUARD_SECONDS,
    git_repo,
    hang_guard,
)
from hang_guard import HANG_GUARD_SECONDS

_DEADLINE = Path(__file__).resolve().parents[1] / "demos" / "cross-hub" / "command_deadline.sh"


def _bounded(
    startup: str,
    exchange: str,
    kind: str,
    target: str,
    argv: list[str],
) -> subprocess.CompletedProcess[str]:
    """Source the ceremony waiter and run one command under its deadlines."""
    return subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; shift; run_bounded "$@"',
            "bounded",
            str(_DEADLINE),
            startup,
            exchange,
            kind,
            target,
            *argv,
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )


def test_phase_hang_guard_outlasts_each_command_deadline() -> None:
    """The phase backstop is the sum of the per-command guards, not the clock."""
    assert hang_guard("producer") == 6 * (STARTUP_GUARD_SECONDS + EXCHANGE_DEADLINE_SECONDS)
    assert hang_guard("consumer") == 5 * (STARTUP_GUARD_SECONDS + EXCHANGE_DEADLINE_SECONDS)
    assert hang_guard("offline") == 2 * (STARTUP_GUARD_SECONDS + EXCHANGE_DEADLINE_SECONDS)


def test_exchange_deadline_starts_when_the_command_connects() -> None:
    """A slow start that finishes quickly after hub contact is not a timeout."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    command = textwrap.dedent(
        """
        import socket, sys, time
        time.sleep(0.35)
        socket.create_connection(("127.0.0.1", int(sys.argv[1]))).close()
        """
    )
    try:
        result = _bounded(
            "5",
            "0.15",
            "hub",
            f"ws://127.0.0.1:{port}",
            [sys.executable, "-c", command, str(port)],
        )
    finally:
        listener.close()
    assert result.returncode == 0, result.stderr


def test_exchange_deadline_stops_a_hang_after_hub_contact() -> None:
    """Once the command has connected, the exchange deadline is the clock."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    command = textwrap.dedent(
        """
        import socket, sys, time
        held = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
        time.sleep(5)
        held.close()
        """
    )
    try:
        result = _bounded(
            "5",
            "0.2",
            "hub",
            f"ws://127.0.0.1:{port}",
            [sys.executable, "-c", command, str(port)],
        )
    finally:
        listener.close()
    assert result.returncode == 2
    assert "exchange deadline exceeded" in result.stderr
    assert "did not become ready" not in result.stderr


def test_startup_guard_stops_a_command_that_never_connects() -> None:
    """A command that never reaches the hub is stopped, and it is not retried."""
    result = _bounded(
        "0.2",
        "5",
        "hub",
        "ws://127.0.0.1:9",
        [sys.executable, "-c", "import time; time.sleep(5)"],
    )
    assert result.returncode == 2
    assert "did not become ready" in result.stderr


def test_an_early_refusal_returns_once(tmp_path: Path) -> None:
    """A command that exits before it is ready returns that status with no retry."""
    counter = tmp_path / "starts"
    command = textwrap.dedent(
        f"""
        from pathlib import Path
        path = Path({str(counter)!r})
        path.write_text(str(int(path.read_text() or "0") + 1) if path.exists() else "1")
        raise SystemExit(7)
        """
    )
    result = _bounded("5", "5", "hub", "ws://127.0.0.1:9", [sys.executable, "-c", command])
    assert result.returncode == 7
    assert counter.read_text(encoding="utf-8") == "1"


def test_exchange_deadline_starts_when_the_database_opens(tmp_path: Path) -> None:
    """A local command's exchange clock starts when its database file is open."""
    database = tmp_path / "hub.db"
    database.write_text("rows\n", encoding="utf-8")
    command = textwrap.dedent(
        """
        import sys, time
        time.sleep(0.35)
        open(sys.argv[1], encoding="utf-8").read()
        """
    )
    result = _bounded(
        "5", "0.15", "file", str(database), [sys.executable, "-c", command, str(database)]
    )
    assert result.returncode == 0, result.stderr


def test_exchange_deadline_stops_a_hang_after_the_database_opens(tmp_path: Path) -> None:
    """Holding a database open does not extend the exchange deadline."""
    database = tmp_path / "hub.db"
    database.write_text("rows\n", encoding="utf-8")
    command = textwrap.dedent(
        """
        import sys, time
        handle = open(sys.argv[1], encoding="utf-8")
        handle.read()
        time.sleep(5)
        """
    )
    result = _bounded(
        "5", "0.2", "file", str(database), [sys.executable, "-c", command, str(database)]
    )
    assert result.returncode == 2
    assert "exchange deadline exceeded" in result.stderr


def test_a_slow_start_and_a_short_hold_stays_inside_the_exchange_deadline() -> None:
    """Readiness after the exchange budget still succeeds when the hold is shorter."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    command = textwrap.dedent(
        """
        import socket, sys, time
        time.sleep(0.8)
        held = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
        time.sleep(0.3)
        held.close()
        """
    )
    try:
        result = _bounded(
            "5",
            "0.5",
            "hub",
            f"ws://127.0.0.1:{port}",
            [sys.executable, "-c", command, str(port)],
        )
    finally:
        listener.close()
    assert result.returncode == 0, result.stderr


def test_a_slow_open_and_a_short_hold_stays_inside_the_file_deadline(tmp_path: Path) -> None:
    """Opening the database after the exchange budget still succeeds for a short hold."""
    database = tmp_path / "hub.db"
    database.write_text("rows\n", encoding="utf-8")
    command = textwrap.dedent(
        """
        import sys, time
        time.sleep(0.8)
        handle = open(sys.argv[1], encoding="utf-8")
        handle.read()
        time.sleep(0.3)
        handle.close()
        """
    )
    result = _bounded(
        "5", "0.5", "file", str(database), [sys.executable, "-c", command, str(database)]
    )
    assert result.returncode == 0, result.stderr


def test_a_portless_uri_uses_the_scheme_port() -> None:
    """ws defaults to 80 and wss to 443, while an explicit port is kept."""
    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; printf "%s %s %s" "$(uri_port ws://example.test)" '
            '"$(uri_port wss://example.test)" "$(uri_port ws://127.0.0.1:9)"',
            "ports",
            str(_DEADLINE),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "80 443 9"


def test_the_waiter_reads_a_separate_or_joined_hub_uri() -> None:
    """Both --uri VALUE and --uri=VALUE reach the readiness waiter."""
    result = subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; printf "%s|%s" "$(hub_uri_from_arguments task --uri ws://h:1)" '
            '"$(hub_uri_from_arguments task --uri=ws://h:2)"',
            "uri",
            str(_DEADLINE),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "ws://h:1|ws://h:2"


def test_a_ceremony_command_stops_at_the_exchange_deadline(tmp_path: Path) -> None:
    """A command that connects and then hangs stops at --timeout-seconds."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    repo = git_repo(tmp_path)
    database = tmp_path / "hub-b.db"
    database.write_bytes(b"")
    stub = tmp_path / "stub-synapse"
    stub.write_text(
        "#!/usr/bin/env python3\n"
        "import socket, sys, time\n"
        "previous = ''\n"
        "hub = ''\n"
        "for argument in sys.argv[1:]:\n"
        "    if argument.startswith('--uri='):\n"
        "        hub = argument.split('=', 1)[1]\n"
        "    elif previous == '--uri':\n"
        "        hub = argument\n"
        "    previous = argument\n"
        "held = socket.create_connection(('127.0.0.1', int(hub.rsplit(':', 1)[1])))\n"
        "time.sleep(30)\n"
        "held.close()\n",
        encoding="utf-8",
    )
    stub.chmod(0o700)
    started = time.monotonic()
    try:
        result = subprocess.run(
            [
                "bash",
                str(SCRIPT),
                "producer",
                "--uri",
                f"ws://127.0.0.1:{port}",
                "--db",
                str(database),
                "--hub-id",
                "hub-b",
                "--run-id",
                "deadline",
                "--name",
                "cross-hub/stub",
                "--repo",
                str(repo),
                "--path",
                "producer.txt",
                "--synapse-bin",
                str(stub),
                "--python-bin",
                sys.executable,
                "--timeout-seconds",
                "1",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )
    finally:
        listener.close()
    assert time.monotonic() - started < 15
    assert result.returncode == 2
    assert "exchange deadline exceeded" in result.stderr
