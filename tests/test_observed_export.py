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

from synapse_fleet.observed_export import export_observed
from synapse_fleet.peer_drain import DrainBudget
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon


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
            timeout=10,
        )
        assert result.returncode == 0, result.stderr
        after = json.loads(output.read_text())
        assert after["snapshot"]["peers"] == doc["snapshot"]["peers"]
        assert after["snapshot"]["tasks"] == doc["snapshot"]["tasks"]
    finally:
        store.close()


@pytest.mark.parametrize("source", ["", "../escape", "space label"])
async def test_invalid_source_does_not_write(tmp_path: Path, source: str) -> None:
    output = tmp_path / "mirror.json"
    with pytest.raises(ValueError, match="source"):
        await export_observed(tmp_path / "state", output, source)
    assert not output.exists()


async def test_state_cannot_be_export_destination(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="outside"):
        await export_observed(tmp_path, tmp_path / "status.json", "lab")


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
        timeout=10,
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
