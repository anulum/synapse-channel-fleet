# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real journal and daemon Studio export tests
"""Exercise complete atomic exports through public APIs and the installed CLI."""

import asyncio
import json
import subprocess
import sys
from pathlib import Path

import pytest
from synapse_channel.core.multihub_follower import store_fetcher
from synapse_channel.core.persistence import EventStore, StoredEvent
from synapse_channel.fleet_mirror_contract import parse_mirror

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet import observed_export as observed_export_module
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_lock import StateRootDetached
from synapse_fleet.observed_export import (
    MAX_EXPORT_BYTES,
    MAX_EXPORT_PEERS,
    MAX_EXPORT_TASKS,
    export_observed,
    validate_observed_export_target,
)
from synapse_fleet.peer_drain import DrainBudget
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon
from synapse_fleet.sync_status import SyncStatus, read_status, write_status_at


async def test_daemon_export_and_cli_preserve_partial_checkpoint(tmp_path: Path) -> None:
    state = tmp_path / "state"
    output = tmp_path / "export" / "mirror.json"
    journal = PeerJournal(state)
    store = EventStore(tmp_path / "peer.db")
    try:
        store.append("ledger_task", {"task_id": "shared", "status": "open"})
        journal.append_events(
            "hub-c",
            [
                StoredEvent(
                    seq=1,
                    ts=1.0,
                    kind="ledger_task",
                    payload={"task_id": "shared", "status": "done"},
                )
            ],
        )
        daemon = SyncDaemon(
            local_id="fleet-test",
            links=[PeerLink(peer_id="hub-b", uri="ws://unused", batch_limit=1)],
            journal=journal,
            fetcher_factory=lambda _: store_fetcher(store),
            drain_budget=DrainBudget(max_pages=1),
        )
        await daemon.run(
            state_dir=str(state),
            stop=lambda: True,
            sleeper=asyncio.sleep,
            observed_export_file=str(output),
            observed_source_id="lab",
        )
        doc = json.loads(output.read_text())
        assert doc["version"] == 1 and doc["advisory"] is True
        assert doc["source_id"] == "lab"
        assert doc["writer_generation"] == doc["snapshot"]["writer_generation"]
        assert doc["snapshot"]["peers"][0]["caught_up"] is False
        assert doc["snapshot"]["tasks"][0]["board_conflict"] is not None
        assert output.stat().st_mode & 0o777 == 0o600
        journal.create_checkpoint()
        result = await asyncio.to_thread(
            subprocess.run,
            [
                str(Path(sys.executable).with_name("synapse-fleet")),
                "observed",
                "--state-dir",
                str(state),
                "--export-file",
                str(output),
                "--source-id",
                "lab",
            ],
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )
        assert result.returncode == 0, result.stderr
        after = json.loads(output.read_text())
        assert "writer_generation" not in after
        assert after["snapshot"]["peers"] == doc["snapshot"]["peers"]
        assert after["snapshot"]["tasks"] == doc["snapshot"]["tasks"]
    finally:
        store.close()


async def test_leased_export_refuses_swapped_root_and_preserves_prior_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state"
    output = tmp_path / "mirror.json"
    journal = PeerJournal(state)
    replacement = tmp_path / "replacement"
    PeerJournal(replacement)

    with journal.writer_lock("export"):
        generation = journal.writer_generation
        assert generation is not None
        with journal.writer_root() as descriptor:
            write_status_at(
                descriptor,
                SyncStatus(local_id="lab", written_at=1.0, writer_generation=generation),
            )
        await export_observed(state, output, "lab", journal=journal)
        before = output.read_bytes()
        real_fold = observed_export_module.build_observed_view_from_journal

        async def swap_then_fold(active_journal, snapshot):
            # A call-through swap makes the path race repeatable before the real fold.
            state.rename(tmp_path / "retired")
            replacement.rename(state)
            return await real_fold(active_journal, snapshot)

        monkeypatch.setattr(
            observed_export_module, "build_observed_view_from_journal", swap_then_fold
        )
        with pytest.raises(StateRootDetached, match="detached"):
            await export_observed(state, output, "lab", journal=journal)
        assert output.read_bytes() == before
        assert not (state / "status.json").exists()


@pytest.mark.parametrize("source", ["", "../escape", "space label"])
async def test_invalid_source_does_not_write(tmp_path: Path, source: str) -> None:
    output = tmp_path / "mirror.json"
    with pytest.raises(ValueError, match="source"):
        await export_observed(tmp_path / "state", output, source)
    assert not output.exists()


async def test_state_cannot_be_export_destination(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="outside"):
        await export_observed(tmp_path, tmp_path / "status.json", "lab")


async def test_export_refuses_a_journal_for_a_different_state_root(tmp_path: Path) -> None:
    state = tmp_path / "state"
    other = tmp_path / "other"
    output = tmp_path / "mirror.json"
    journal = PeerJournal(other)

    with journal.writer_lock("other"):
        with pytest.raises(ValueError, match="does not match"):
            await export_observed(state, output, "lab", journal=journal)
    assert not output.exists()


@pytest.mark.parametrize("status_kind", ["missing", "stale"])
async def test_leased_export_refuses_status_from_another_generation(
    tmp_path: Path, status_kind: str
) -> None:
    state = tmp_path / "state"
    output = tmp_path / "mirror.json"
    output.write_text("prior complete export", encoding="utf-8")
    journal = PeerJournal(state)

    with journal.writer_lock("export"):
        if status_kind == "stale":
            with journal.writer_root() as descriptor:
                write_status_at(descriptor, SyncStatus(local_id="old", written_at=1.0))
        with pytest.raises(JournalIntegrityError, match="writer generation"):
            await export_observed(state, output, "lab", journal=journal)
    assert output.read_text(encoding="utf-8") == "prior complete export"


async def test_daemon_rejects_unpaired_export_before_state_write(tmp_path: Path) -> None:
    state = tmp_path / "state"
    store = EventStore(tmp_path / "peer.db")
    try:
        daemon = SyncDaemon(
            local_id="lab",
            links=[PeerLink(peer_id="hub-b", uri="ws://unused")],
            journal=PeerJournal(state),
            fetcher_factory=lambda _: store_fetcher(store),
        )
        with pytest.raises(ValueError, match="together"):
            await daemon.run(
                state_dir=str(state),
                stop=lambda: True,
                sleeper=asyncio.sleep,
                observed_export_file=str(tmp_path / "mirror.json"),
            )
    finally:
        store.close()
    assert not (state / "status.json").exists()


@pytest.mark.parametrize(
    "flags",
    [
        ["--source-id", "lab"],
        ["--export-file", "unused.json"],
    ],
)
def test_cli_rejects_unpaired_export(tmp_path: Path, flags: list[str]) -> None:
    result = subprocess.run(
        [
            str(Path(sys.executable).with_name("synapse-fleet")),
            "observed",
            "--state-dir",
            str(tmp_path / "state"),
            *flags,
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert result.returncode == 1
    assert "together" in result.stderr


@pytest.mark.parametrize("count,title", [(10001, ""), (110, "x" * 40000)])
async def test_oversized_complete_export_preserves_previous(
    tmp_path: Path, count: int, title: str
) -> None:
    state = tmp_path / "state"
    output = tmp_path / "export" / "mirror.json"
    await export_observed(state, output, "lab")
    before = output.read_bytes()
    journal = PeerJournal(state)
    journal.append_events(
        "hub-b",
        [
            StoredEvent(
                seq=i,
                ts=float(i),
                kind="ledger_task",
                payload={"task_id": f"task-{i}", "status": "open", "title": title},
            )
            for i in range(1, count + 1)
        ],
    )
    with pytest.raises(ValueError, match="limit"):
        await export_observed(state, output, "lab")
    assert output.read_bytes() == before


async def test_daemon_export_with_writer_generation_parses_through_core_mirror_contract(
    tmp_path: Path,
) -> None:
    """Feed a real journal-leased daemon export directly to Core's parse_mirror."""
    state = tmp_path / "state"
    daemon_output = tmp_path / "export" / "daemon-mirror.json"
    cli_output = tmp_path / "export" / "cli-mirror.json"
    journal = PeerJournal(state)
    store = EventStore(tmp_path / "peer.db")
    try:
        store.append("ledger_task", {"task_id": "shared", "status": "open"})
        journal.append_events(
            "hub-c",
            [
                StoredEvent(
                    seq=1,
                    ts=1.0,
                    kind="ledger_task",
                    payload={"task_id": "shared", "status": "done"},
                )
            ],
        )
        daemon = SyncDaemon(
            local_id="fleet-mirror-parity",
            links=[PeerLink(peer_id="hub-b", uri="ws://unused", batch_limit=1)],
            journal=journal,
            fetcher_factory=lambda _: store_fetcher(store),
            drain_budget=DrainBudget(max_pages=1),
        )
        await daemon.run(
            state_dir=str(state),
            stop=lambda: True,
            sleeper=asyncio.sleep,
            observed_export_file=str(daemon_output),
            observed_source_id="lab",
        )
    finally:
        store.close()

    raw_daemon = daemon_output.read_text(encoding="utf-8")
    expected_daemon = json.loads(raw_daemon)
    assert expected_daemon["version"] == 1
    assert expected_daemon["writer_generation"] == expected_daemon["snapshot"]["writer_generation"]
    assert parse_mirror(raw_daemon) == expected_daemon

    await export_observed(state, cli_output, "lab")
    raw_cli = cli_output.read_text(encoding="utf-8")
    expected_cli = json.loads(raw_cli)
    assert "writer_generation" not in expected_cli
    assert "writer_generation" not in expected_cli["snapshot"]
    assert parse_mirror(raw_cli) == expected_cli


@pytest.mark.parametrize(
    ("source_id", "inside_state", "match"),
    [
        ("../escape", False, "source"),
        ("lab", True, "outside"),
    ],
)
async def test_daemon_rejects_invalid_export_target_before_state_write(
    tmp_path: Path, source_id: str, inside_state: bool, match: str
) -> None:
    """Startup export misconfiguration still fails fast before touching state."""
    state = tmp_path / "state"
    export_path = state / "mirror.json" if inside_state else tmp_path / "export" / "mirror.json"
    store = EventStore(tmp_path / "peer.db")
    try:
        daemon = SyncDaemon(
            local_id="lab",
            links=[PeerLink(peer_id="hub-b", uri="ws://unused")],
            journal=PeerJournal(state),
            fetcher_factory=lambda _: store_fetcher(store),
        )
        with pytest.raises(ValueError, match=match):
            await daemon.run(
                state_dir=str(state),
                stop=lambda: True,
                sleeper=asyncio.sleep,
                observed_export_file=str(export_path),
                observed_source_id=source_id,
            )
    finally:
        store.close()
    assert not (state / "status.json").exists()
    assert not export_path.exists()


async def test_daemon_survives_advisory_export_limit_keeps_syncing_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Advisory export cap failure does not kill SyncDaemon and clears on recovery."""
    state = tmp_path / "state"
    output = tmp_path / "export" / "mirror.json"
    journal = PeerJournal(state)
    store = EventStore(tmp_path / "peer.db")
    real_export = observed_export_module.export_observed
    cycles = 0
    export_calls = 0
    elapsed = [100.0]
    snapshots: list[tuple[int, dict[str, object] | None, str | None, bytes]] = []

    async def controlled_export(
        state_dir: str | Path,
        dest: str | Path,
        source_id: str,
        *,
        journal: PeerJournal | None = None,
    ) -> None:
        nonlocal export_calls
        export_calls += 1
        if export_calls == 2:
            await real_export(
                state_dir,
                dest,
                source_id,
                journal=journal,
                max_export_bytes=16,
            )
            return
        await real_export(state_dir, dest, source_id, journal=journal)

    monkeypatch.setattr(observed_export_module, "export_observed", controlled_export)

    try:
        store.append("ledger_task", {"task_id": "t-1", "status": "open"})
        daemon = SyncDaemon(
            local_id="fleet-resilient",
            links=[PeerLink(peer_id="hub-b", uri="ws://unused", poll_interval=1.0)],
            journal=journal,
            fetcher_factory=lambda _: store_fetcher(store),
            elapsed_clock=lambda: elapsed[0],
        )

        def should_stop() -> bool:
            nonlocal cycles
            cycles += 1
            snapshots.append(
                (
                    journal.cursor("hub-b"),
                    read_status(state),
                    daemon.last_export_error,
                    output.read_bytes(),
                )
            )
            if cycles == 1:
                store.append("ledger_task", {"task_id": "t-2", "status": "open"})
                return False
            if cycles == 2:
                store.append("ledger_task", {"task_id": "t-3", "status": "done"})
                return False
            return True

        async def fast_sleep(_delay: float) -> None:
            elapsed[0] += 10.0

        await daemon.run(
            state_dir=str(state),
            stop=should_stop,
            sleeper=fast_sleep,
            observed_export_file=str(output),
            observed_source_id="lab",
        )
    finally:
        store.close()

    assert len(snapshots) == 3
    c1_cursor, c1_status, c1_err, c1_bytes = snapshots[0]
    c2_cursor, c2_status, c2_err, c2_bytes = snapshots[1]
    c3_cursor, c3_status, c3_err, c3_bytes = snapshots[2]

    assert c1_cursor == 1
    assert c1_err is None
    assert c1_status is not None and "export_error" not in c1_status

    assert c2_cursor == 2
    assert c2_bytes == c1_bytes
    assert c2_err is not None and "byte limit" in c2_err
    assert c2_status is not None and c2_status["export_error"] == c2_err

    assert c3_cursor == 3
    assert c3_bytes != c1_bytes
    assert c3_err is None
    assert c3_status is not None and "export_error" not in c3_status
    exported_tasks = {row["task_id"] for row in json.loads(c3_bytes)["snapshot"]["tasks"]}
    assert {"t-1", "t-2", "t-3"} <= exported_tasks


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (OSError(), "OSError"),
        (OSError("e" * 300), "e" * 200),
    ],
)
async def test_daemon_survives_export_oserror_and_records_bounded_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc: OSError,
    expected: str,
) -> None:
    """Destination I/O failures record a bounded non-empty export_error without crashing."""
    state = tmp_path / "state"
    output = tmp_path / "export" / "mirror.json"
    journal = PeerJournal(state)
    store = EventStore(tmp_path / "peer.db")

    async def failing_export(*_args: object, **_kwargs: object) -> None:
        raise exc

    monkeypatch.setattr(observed_export_module, "export_observed", failing_export)

    try:
        store.append("ledger_task", {"task_id": "t-io", "status": "open"})
        daemon = SyncDaemon(
            local_id="fleet-io",
            links=[PeerLink(peer_id="hub-b", uri="ws://unused", poll_interval=1.0)],
            journal=journal,
            fetcher_factory=lambda _: store_fetcher(store),
        )
        await daemon.run(
            state_dir=str(state),
            stop=lambda: True,
            sleeper=asyncio.sleep,
            observed_export_file=str(output),
            observed_source_id="lab",
        )
    finally:
        store.close()

    assert journal.cursor("hub-b") == 1
    assert daemon.last_export_error == expected
    status = read_status(state)
    assert status is not None and status["export_error"] == expected


async def test_daemon_still_propagates_integrity_and_root_detachment_on_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Journal integrity and detached-root errors still stop SyncDaemon fail-closed."""
    state = tmp_path / "state"
    output = tmp_path / "export" / "mirror.json"
    journal = PeerJournal(state)
    store = EventStore(tmp_path / "peer.db")

    async def integrity_error(*_args: object, **_kwargs: object) -> None:
        raise JournalIntegrityError("corrupt journal during export")

    monkeypatch.setattr(observed_export_module, "export_observed", integrity_error)

    try:
        daemon = SyncDaemon(
            local_id="fleet-strict",
            links=[PeerLink(peer_id="hub-b", uri="ws://unused")],
            journal=journal,
            fetcher_factory=lambda _: store_fetcher(store),
        )
        with pytest.raises(JournalIntegrityError, match="corrupt journal during export"):
            await daemon.run(
                state_dir=str(state),
                stop=lambda: True,
                sleeper=asyncio.sleep,
                observed_export_file=str(output),
                observed_source_id="lab",
            )

        replacement = tmp_path / "replacement"
        PeerJournal(replacement)

        async def swap_root_then_oserror(*_args: object, **_kwargs: object) -> None:
            state.rename(tmp_path / "retired")
            replacement.rename(state)
            raise OSError("transient destination error after root swap")

        monkeypatch.setattr(observed_export_module, "export_observed", swap_root_then_oserror)
        with pytest.raises(StateRootDetached, match="detached"):
            await daemon.run(
                state_dir=str(state),
                stop=lambda: True,
                sleeper=asyncio.sleep,
                observed_export_file=str(output),
                observed_source_id="lab",
            )
    finally:
        store.close()


async def test_configurable_export_bounds_and_validation(tmp_path: Path) -> None:
    """export_observed respects positive custom bounds and refuses invalid bounds."""
    assert MAX_EXPORT_BYTES == 4 * 1024 * 1024
    assert MAX_EXPORT_PEERS == 4096
    assert MAX_EXPORT_TASKS == 10000

    state = tmp_path / "state"
    output = tmp_path / "export" / "mirror.json"
    assert validate_observed_export_target(state, output, "lab") == output.absolute()

    journal = PeerJournal(state)
    journal.append_events(
        "hub-a",
        [
            StoredEvent(seq=1, ts=1.0, kind="ledger_task", payload={"task_id": "t1"}),
            StoredEvent(seq=2, ts=2.0, kind="ledger_task", payload={"task_id": "t2"}),
        ],
    )
    journal.append_events(
        "hub-b",
        [StoredEvent(seq=1, ts=3.0, kind="ledger_task", payload={"task_id": "t3"})],
    )

    with pytest.raises(ValueError, match="row limit"):
        await export_observed(state, output, "lab", max_export_tasks=2)
    with pytest.raises(ValueError, match="row limit"):
        await export_observed(state, output, "lab", max_export_peers=1)
    with pytest.raises(ValueError, match="byte limit"):
        await export_observed(state, output, "lab", max_export_bytes=32)

    await export_observed(
        state,
        output,
        "lab",
        max_export_bytes=1024 * 1024,
        max_export_tasks=3,
        max_export_peers=2,
    )
    assert len(json.loads(output.read_text(encoding="utf-8"))["snapshot"]["tasks"]) == 3

    for bad in (0, -5, True, False):
        with pytest.raises(ValueError, match="positive integer"):
            await export_observed(state, output, "lab", max_export_bytes=bad)
        with pytest.raises(ValueError, match="positive integer"):
            await export_observed(state, output, "lab", max_export_tasks=bad)
        with pytest.raises(ValueError, match="positive integer"):
            await export_observed(state, output, "lab", max_export_peers=bad)
