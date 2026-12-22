# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — status reads while a writer replaces the snapshot
"""A real writer process may replace a status file while a command reads it."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from types import FrameType

import pytest

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet import claim_forward_status, sync_status
from synapse_fleet.claim_forward_status import (
    FORWARD_STATUS_NAME,
    read_forward_status,
    record_forward_metrics,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.sync_status import SyncStatus, read_status, write_status
from synapse_fleet.sync_status_cli import run_sync_status

_BOUND = 8
"""Product retry bound. Assert this literal; do not read it back from the module."""

_WRITER = """
import os
import sys
import time
from pathlib import Path

path = Path(sys.argv[1])
stop = Path(sys.argv[2])
payload = path.read_bytes()
while not stop.exists():
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_bytes(payload)
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
    time.sleep(0.005)
"""

_ZERO = {
    "forwarded": 0,
    "granted": 0,
    "denied": 0,
    "failed": 0,
    "retries": 0,
    "deduplicated": 0,
}


def _environment() -> dict[str, str]:
    """Point a child at this tree and away from the operator's hub."""
    root = Path(sync_status.__file__).resolve().parent.parent
    environment = os.environ.copy()
    environment.pop("SYN_INBOX_SOURCE", None)
    environment["PYTHONPATH"] = root.as_posix()
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["TMPDIR"] = "/tmp"
    return environment


def _start_writer(path: Path) -> tuple[subprocess.Popen[bytes], Path]:
    """Start a process that replaces ``path`` every 5 ms until a stop file appears."""
    stop = path.parent / f".stop-{path.name}"
    script = path.parent / f".writer-{path.name}.py"
    script.write_text(_WRITER, encoding="utf-8")
    process = subprocess.Popen(  # test-owned writer; argv is the script path
        [sys.executable, str(script), str(path), str(stop)]
    )
    return process, stop


def _stop_writer(process: subprocess.Popen[bytes], stop: Path) -> None:
    """Ask the writer to leave and wait until it does."""
    stop.write_text("stop\n", encoding="utf-8")
    process.wait(timeout=HANG_GUARD_SECONDS)


def _fleet(*arguments: str) -> subprocess.CompletedProcess[str]:
    """Run one fleet command in a child that imports this tree."""
    return subprocess.run(  # bounded CLI; arguments are the command under test
        [
            sys.executable,
            "-c",
            "from synapse_fleet.cli import main; raise SystemExit(main())",
            *arguments,
        ],
        check=False,
        capture_output=True,
        text=True,
        env=_environment(),
        timeout=HANG_GUARD_SECONDS,
    )


def test_cli_reads_a_snapshot_a_writer_keeps_replacing(tmp_path: Path) -> None:
    """Doctor and sync status return the snapshot while a writer replaces it every 5 ms.

    Five milliseconds is still far faster than the daemon's status cadence, and
    it leaves a stable file between publications so eight attempts are enough.
    """
    state = tmp_path / "state"
    write_status(state, SyncStatus(local_id="fleet-a", written_at=time.time()))
    process, stop = _start_writer(state / "status.json")
    try:
        time.sleep(0.02)
        for _ in range(24):
            rendered = run_sync_status(state, json_output=True)
            assert rendered == 0
            snapshot = read_status(state)
            assert snapshot is not None and snapshot["local_id"] == "fleet-a"
        for _ in range(12):
            command = _fleet("sync", "status", "--state-dir", str(state), "--json")
            assert command.returncode == 0, command.stderr
            assert '"local_id": "fleet-a"' in command.stdout
        for _ in range(4):
            command = _fleet(
                "doctor",
                "--state-dir",
                str(state),
                "--local-id",
                "fleet-a",
                "--peer",
                "hub-b=ws://127.0.0.1:9",
                "--max-status-age",
                "3600",
            )
            combined = command.stdout + command.stderr
            assert "exactly one link" not in combined
            assert "was replaced" not in combined
            assert "changed while it was being read" not in combined
            assert command.returncode in {0, 1}
    finally:
        _stop_writer(process, stop)


def _during(
    function: str, module: str, call: object, action: Callable[[], object]
) -> Callable[[FrameType, str, object], None]:
    """Return a profile that runs ``action`` once at one real reader call."""
    fired = False

    def observe(frame: FrameType, event: str, argument: object) -> None:
        """Publish once when the reader reaches the selected call."""
        nonlocal fired
        if (
            not fired
            and event == "c_call"
            and argument is call
            and frame.f_code.co_name == function
            and frame.f_globals.get("__name__") == module
        ):
            fired = True
            action()

    return observe


def _replace_on_stat(
    function: str,
    module: str,
    publish: Callable[[int], None],
    *,
    stop_after: int | None,
) -> tuple[Callable[[FrameType, str, object], None], list[int]]:
    """Replace on each real stat until ``stop_after`` publications, counting both.

    ``seen`` is ``[stat calls, publications]``. A failed attempt stats once.
    The attempt that is allowed to finish stats twice, so a stop after seven
    publications is nine stat calls.
    """
    seen = [0, 0]

    def observe(frame: FrameType, event: str, argument: object) -> None:
        """Publish the next generation when this stat is still inside the bound."""
        if (
            event != "c_call"
            or argument is not os.fstat
            or frame.f_code.co_name != function
            or frame.f_globals.get("__name__") != module
        ):
            return
        seen[0] += 1
        if stop_after is not None and seen[1] >= stop_after:
            return
        seen[1] += 1
        publish(seen[1])

    return observe, seen


def _publish_sync(state: Path, generation: int) -> None:
    """Replace the daemon snapshot with generation ``generation`` and return nothing."""
    write_status(state, SyncStatus(local_id="fleet-a", written_at=float(generation)))


def _publish_forward(path: Path, generation: int) -> None:
    """Replace the counter snapshot with generation ``generation``."""
    body = (
        json.dumps(
            {"counters": _ZERO, "version": 1, "written_at": float(generation)},
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
    ).encode()
    temporary = path.with_name(f".{path.name}.{generation}.tmp")
    temporary.write_bytes(body)
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def test_sync_status_refuses_after_eight_replacements(tmp_path: Path) -> None:
    """Eight replacements, one per attempt, are refused and the ninth is not tried."""
    state = tmp_path / "state"
    write_status(state, SyncStatus(local_id="fleet-a", written_at=1.0))
    observe, seen = _replace_on_stat(
        "_read_regular_file",
        "synapse_fleet.safe_input_files",
        lambda generation: _publish_sync(state, generation),
        stop_after=None,
    )
    sys.setprofile(observe)
    try:
        with pytest.raises(JournalIntegrityError, match="was replaced while it was being read"):
            read_status(state)
    finally:
        sys.setprofile(None)
    assert seen == [_BOUND, _BOUND]


def test_sync_status_returns_the_snapshot_published_on_attempt_seven(tmp_path: Path) -> None:
    """A replacement that stops on attempt seven is returned by attempt eight."""
    state = tmp_path / "state"
    write_status(state, SyncStatus(local_id="fleet-a", written_at=1.0))
    observe, seen = _replace_on_stat(
        "_read_regular_file",
        "synapse_fleet.safe_input_files",
        lambda generation: _publish_sync(state, generation),
        stop_after=7,
    )
    sys.setprofile(observe)
    try:
        snapshot = read_status(state)
    finally:
        sys.setprofile(None)
    assert seen == [9, 7]
    assert snapshot is not None
    assert snapshot["written_at"] == 7.0


def test_an_in_place_write_is_still_refused(tmp_path: Path) -> None:
    """Writing the same inode in place is not treated as a replacement."""
    state = tmp_path / "state"
    path = write_status(state, SyncStatus(local_id="fleet-a", written_at=1.0))
    payload = path.read_bytes()

    def overwrite() -> None:
        """Write the published bytes back into the same inode."""
        descriptor = os.open(path, os.O_WRONLY)
        try:
            os.write(descriptor, payload)
        finally:
            os.close(descriptor)

    sys.setprofile(
        _during("_read_regular_file", "synapse_fleet.safe_input_files", os.read, overwrite)
    )
    try:
        with pytest.raises(
            JournalIntegrityError, match="changed while it was being read"
        ) as caught:
            read_status(state)
        assert "was replaced" not in str(caught.value)
    finally:
        sys.setprofile(None)
    assert read_status(state) is not None


def test_claim_forward_status_survives_a_replacing_writer(tmp_path: Path) -> None:
    """The counter reader returns the snapshot while a writer replaces it every 5 ms."""
    record_forward_metrics(tmp_path, _ZERO, clock=lambda: 5.0)
    process, stop = _start_writer(tmp_path / FORWARD_STATUS_NAME)
    try:
        time.sleep(0.02)
        for _ in range(40):
            snapshot = read_forward_status(tmp_path)
            assert snapshot is not None
            assert snapshot["written_at"] == 5.0
    finally:
        _stop_writer(process, stop)


def test_claim_forward_status_refuses_after_eight_replacements(tmp_path: Path) -> None:
    """Eight counter replacements, one per attempt, are refused and do not loop on."""
    record_forward_metrics(tmp_path, _ZERO, clock=lambda: 5.0)
    path = tmp_path / FORWARD_STATUS_NAME
    observe, seen = _replace_on_stat(
        "_read_from_directory",
        "synapse_fleet.claim_forward_status",
        lambda generation: _publish_forward(path, generation),
        stop_after=None,
    )
    sys.setprofile(observe)
    try:
        with pytest.raises(
            claim_forward_status.ForwardStatusReplacedError,
            match="was replaced while it was being read",
        ):
            read_forward_status(tmp_path)
    finally:
        sys.setprofile(None)
    assert seen == [_BOUND, _BOUND]


def test_claim_forward_status_returns_the_snapshot_published_on_attempt_seven(
    tmp_path: Path,
) -> None:
    """A counter replacement that stops on attempt seven is returned by attempt eight."""
    record_forward_metrics(tmp_path, _ZERO, clock=lambda: 5.0)
    path = tmp_path / FORWARD_STATUS_NAME
    observe, seen = _replace_on_stat(
        "_read_from_directory",
        "synapse_fleet.claim_forward_status",
        lambda generation: _publish_forward(path, generation),
        stop_after=7,
    )
    sys.setprofile(observe)
    try:
        snapshot = read_forward_status(tmp_path)
    finally:
        sys.setprofile(None)
    assert seen == [9, 7]
    assert snapshot is not None
    assert snapshot["written_at"] == 7.0


def test_claim_forward_status_reads_the_snapshot_a_replacement_published(
    tmp_path: Path,
) -> None:
    """A replacement during the read is tried again and returns the new inode."""
    record_forward_metrics(tmp_path, _ZERO, clock=lambda: 5.0)
    path = tmp_path / FORWARD_STATUS_NAME
    payload = path.read_bytes()

    def replace() -> None:
        """Install a new inode while the reader is copying the previous one."""
        temporary = path.with_name(f".{path.name}.again.tmp")
        temporary.write_bytes(payload)
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)

    sys.setprofile(
        _during("_read_from_directory", "synapse_fleet.claim_forward_status", os.read, replace)
    )
    try:
        snapshot = read_forward_status(tmp_path)
    finally:
        sys.setprofile(None)
    assert snapshot is not None
    assert snapshot["written_at"] == 5.0
