# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual installed CLI signal observation
"""Exercise actual CLI shutdown, original journal custody and cold writer recovery."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import cast

from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from hang_guard import HANG_GUARD_SECONDS
from native_console_support import OwnedConsole
from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_status import read_status


def digest(path: Path) -> str:
    """Hash original bytes without exposing their journal payloads."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def receipt(path: Path, document: dict[str, object]) -> None:
    """Preserve one original result without replacing earlier qualification evidence."""
    with path.open("x", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)


def kill_owned(child: subprocess.Popen[str]) -> dict[str, object]:
    """Stop only a still-live process owned by this Popen handle and its native tree."""
    assert child.poll() is None, "owned interruption target exited before stop"
    if os.name == "nt":
        stopped = subprocess.run(
            ["taskkill.exe", "/PID", str(child.pid), "/T", "/F"],
            capture_output=True,
            text=True,
            check=False,
            timeout=HANG_GUARD_SECONDS,
        )
        assert stopped.returncode == 0, stopped.stderr
        return {
            "method": "taskkill-owned-tree",
            "owned_pid": child.pid,
            "exit_code": stopped.returncode,
            "stdout": stopped.stdout,
            "stderr": stopped.stderr,
        }
    child.kill()
    return {"method": "SIGKILL-owned-process", "owned_pid": child.pid}


def invoke(cli: Path, args: list[str], expected: int, root: Path) -> dict[str, object]:
    """Run and join one real registered command under a finite owning deadline."""
    child = subprocess.Popen(
        [str(cli), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    try:
        stdout, stderr = child.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        if child.poll() is None:
            kill_owned(child)
        child.communicate(timeout=HANG_GUARD_SECONDS)
        raise AssertionError("owned console command exceeded ten-second deadline") from None
    result: dict[str, object] = {
        "argv": [str(cli), *args],
        "owned_pid": child.pid,
        "exit_code": child.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "joined": True,
    }
    receipt(root / f"command-{child.pid}.json", result)
    assert child.returncode == expected, result
    return result


def peer_row(snapshot: dict[str, object]) -> dict[str, object]:
    """Require exactly the configured outage peer in a public status snapshot."""
    peers = snapshot["peers"]
    assert isinstance(peers, list) and len(peers) == 1
    row: object = peers[0]
    assert isinstance(row, dict) and all(isinstance(key, str) for key in row)
    return cast(dict[str, object], row)


def wait_cycles(child: subprocess.Popen[str], state: Path) -> list[dict[str, object]]:
    """Observe four advancing actual failures while the same writer remains alive."""
    started = time.monotonic()
    deadline = started + HANG_GUARD_SECONDS
    observing = False
    snapshots: list[dict[str, object]] = []
    seen: set[int] = set()
    while time.monotonic() < deadline:
        assert child.poll() is None, "daemon exited before sustained observation"
        snapshot = read_status(state)
        if snapshot is not None:
            if not observing:
                observing = True
                deadline = time.monotonic() + HANG_GUARD_SECONDS
                receipt(
                    state.parent / "first-cycle-observation.json",
                    {
                        "startup_elapsed_seconds": time.monotonic() - started,
                        "startup_cap_seconds": HANG_GUARD_SECONDS,
                        "cycle_window_seconds": HANG_GUARD_SECONDS,
                    },
                )
            row = peer_row(snapshot)
            failures = row["consecutive_failures"]
            assert isinstance(failures, int) and not isinstance(failures, bool)
            assert row["cursor"] == 2 and row["caught_up"] is False
            assert row["last_error"] and row["last_success_at"] is None
            if failures not in seen:
                if snapshots:
                    written, previous = (
                        snapshot["written_at"],
                        snapshots[-1]["written_at"],
                    )
                    assert isinstance(written, (int, float)) and not isinstance(written, bool)
                    assert isinstance(previous, (int, float)) and not isinstance(previous, bool)
                    assert written > previous
                    assert snapshot["writer_generation"] == snapshots[0]["writer_generation"]
                snapshots.append(snapshot)
                seen.add(failures)
            if failures >= 4:
                assert len(snapshots) >= 4
                return snapshots
        time.sleep(0.04)
    raise AssertionError(
        "four actual failure cycles were not observed within their window"
        if observing
        else "daemon did not publish its first cycle in time"
    )


def main() -> None:
    """Require orderly actual daemon exit and original-byte recovery after owned signals."""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "licence", "trust", "signal"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    root = Path(args.root)
    assert not root.exists()
    inputs = {str(p): digest(p) for p in [Path(args.licence), Path(args.trust)]}
    ensure_owner_directory(root, label="actual installed signal observation")
    state = root / "state"
    journal = PeerJournal(state, policy=JournalPolicy(segment_max_events=1))
    events = [
        StoredEvent(
            index,
            float(index),
            EventKind.TASK_UPDATE,
            {"task_id": "signal-proof", "status": status},
        )
        for index, status in [(1, "queued"), (2, "running")]
    ]
    journal.append_events("closed-peer", events)
    originals = {
        p: digest(p)
        for p in state.rglob("*")
        if p.is_file() and p.name not in {"status.json", ".synapse-fleet.writer.lock"}
    }
    cli = Path(sys.prefix) / (
        "Scripts/synapse-fleet.exe" if os.name == "nt" else "bin/synapse-fleet"
    )
    console = OwnedConsole() if os.name == "nt" else None
    calls: list[dict[str, object]] = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        if os.name == "nt":
            exclusive = vars(socket)["SO_EXCLUSIVEADDRUSE"]
            assert isinstance(exclusive, int)
            reservation.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
        config = {
            "version": 2,
            "local_id": "actual-signal-observation",
            "state_dir": str(state),
            "licence_file": args.licence,
            "licence_trust_store": args.trust,
            "scheduler": {
                "max_concurrency": 1,
                "max_pages": 1,
                "max_events": 4,
                "max_peer_seconds": 1.0,
            },
            "journal": {"segment_max_events": 1, "segment_max_bytes": 1048576},
            "peers": [
                {"id": "closed-peer", "uri": f"ws://127.0.0.1:{port}", "interval": 0.1, "limit": 4}
            ],
        }
        cfg = root / "fleet.json"
        atomic_replace_bytes(cfg, json.dumps(config).encode(), label="actual signal proof config")
        calls.append(invoke(cli, ["config", "validate", str(cfg)], 0, root))
        if console is not None:
            console.prepare_child()
        live = subprocess.Popen(
            [str(cli), "sync", "run", "--config", str(cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=0x00000010 if os.name == "nt" else 0,
            start_new_session=os.name != "nt",
        )
        cleanup: dict[str, object] | None = None
        timed_out = False
        try:
            snapshots = wait_cycles(live, state)
            calls.append(invoke(cli, ["sync", "run", "--config", str(cfg), "--once"], 2, root))
            assert all(digest(p) == d for p, d in originals.items())
            if console is not None:
                control = console.send_owned_stop(live, args.signal)
            else:
                assert live.poll() is None
                live.send_signal(signal.SIGINT if args.signal == "INT" else signal.SIGTERM)
                control = {"event": "SIG" + args.signal, "owned_pid": live.pid, "signal_sent": True}
            receipt(root / "signal-admission.json", control)
            start = time.monotonic()
            try:
                stdout, stderr = live.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                timed_out = True
                cleanup = kill_owned(live)
                stdout, stderr = live.communicate(timeout=HANG_GUARD_SECONDS)
            elapsed = time.monotonic() - start
        finally:
            if live.poll() is None:
                cleanup = kill_owned(live)
            settled_stdout, settled_stderr = live.communicate(timeout=HANG_GUARD_SECONDS)
            receipt(
                root / "settled-process-original.json",
                {
                    "owned_pid": live.pid,
                    "exit_code": live.returncode,
                    "joined": live.returncode is not None,
                    "stdout": settled_stdout,
                    "stderr": settled_stderr,
                    "forced_cleanup": cleanup,
                },
            )
            if live.stdout is not None:
                live.stdout.close()
            if live.stderr is not None:
                live.stderr.close()
            if console is not None:
                console.detach()
        outcome: dict[str, object] = {
            "owned_pid": live.pid,
            "exit_code": live.returncode,
            "joined": live.returncode is not None,
            "stdout": stdout,
            "stderr": stderr,
            "elapsed_after_signal_seconds": elapsed,
            "signal": control,
            "snapshots": snapshots,
            "signal_deadline_exceeded": timed_out,
            "forced_cleanup": cleanup,
            "product_graceful_stop": live.returncode == 0
            and not timed_out
            and "Traceback" not in stderr
            and "KeyboardInterrupt" not in stderr,
        }
        receipt(root / "signal-process-original.json", outcome)
        with journal.writer_lock("after-owned-signal-observation"):
            assert journal.read_events("closed-peer") == events
        calls.append(invoke(cli, ["sync", "run", "--config", str(cfg), "--once"], 0, root))
        calls.append(
            invoke(cli, ["journal", "verify", "--state-dir", str(state), "--json"], 0, root)
        )
        assert journal.read_events("closed-peer") == events
        assert all(digest(p) == d for p, d in originals.items())
    assert all(digest(Path(p)) == d for p, d in inputs.items())
    proof: dict[str, object] = {
        "os": os.name,
        "actual_probe_pid": os.getpid(),
        "commands": calls,
        "observed_stop": outcome,
        "original_inputs_sha256": inputs,
        "durable_original_sha256": {str(p): d for p, d in originals.items()},
        "original_two_events_replayed_after_stop": True,
        "standing_services_changed": False,
        "physical_federation_acceptance": False,
        "product_graceful_stop": outcome["product_graceful_stop"],
    }
    receipt(root / "installed-signal-observation.json", proof)
    print(json.dumps(proof))
    assert outcome["product_graceful_stop"] is True, outcome


if __name__ == "__main__":
    main()
