# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — a peer's outage stays visible as history after it recovers
"""Earlier failures survive a recovery and a daemon restart, and the view reports them."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.multihub_transport import network_fetcher
from synapse_channel.core.persistence import EventStore

from multihub_serving_test_support import injected_serving_policy, write_multihub_test_material
from synapse_fleet.fleet_config import load_fleet_config
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.ops_view import FAILED, OK, build_ops_report
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon
from synapse_fleet.sync_status import read_status, write_status

LOCAL = "fleet-history"


def _free_port() -> int:
    """Return a loopback port nothing listens on now."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@contextlib.asynccontextmanager
async def _peer_hub(root: Path, port: int) -> AsyncIterator[None]:
    """Serve one real Core hub that lets this Fleet node pull its journal."""
    store = EventStore(root / "peer.db")
    material = write_multihub_test_material(root, hub_id="hub-p", senders=(LOCAL,))
    hub = SynapseHub(
        hub_id="hub-p", journal=store, multihub_serving_policy=injected_serving_policy(material)
    )
    # No readiness probe: the daemon's next pull waits out its backoff (at least one
    # second), long after this in-process hub has bound; a hub that never bound would
    # fail the recovery assertion, not pass it.
    serving = asyncio.create_task(hub.serve("127.0.0.1", port))
    try:
        yield
    finally:
        serving.cancel()
        await asyncio.gather(serving, return_exceptions=True)
        store.close()


def _daemon(state: Path, uri: str) -> SyncDaemon:
    """Build the sync daemon of this Fleet node with one real network peer."""
    return SyncDaemon(
        local_id=LOCAL,
        links=[PeerLink(peer_id="hub-p", uri=uri)],
        journal=PeerJournal(state),
        fetcher_factory=lambda link: network_fetcher(
            link.uri, local_id=LOCAL, limit=link.batch_limit
        ),
    )


def _write_raw(state: Path, document: dict[str, Any]) -> None:
    """Write a status document as the daemon would, owner-only, bypassing its model."""
    path = state / "status.json"
    path.write_text(json.dumps(document), "utf-8")
    path.chmod(0o600)


def _row(state: Path) -> dict[str, Any]:
    """Return the peer's row of the snapshot the daemon wrote."""
    snapshot = read_status(state)
    assert snapshot is not None
    peers = snapshot["peers"]
    assert isinstance(peers, list)
    row: dict[str, Any] = peers[0]
    return row


async def _cycle_when_due(daemon: SyncDaemon, state: Path) -> None:
    """Wait for the peer's next attempt, run one cycle and write the snapshot."""
    due = _row(state)["next_attempt_at"]
    await asyncio.sleep(max(0.0, float(due) - time.time()) + 0.1)
    write_status(state, await daemon.run_cycle())


async def test_an_outage_stays_history_after_the_peer_recovers(tmp_path: Path) -> None:
    """Down, back, down again: each closed run of failures moves into ``earlier_failures``."""
    state = tmp_path / "state"
    port = _free_port()
    daemon = _daemon(state, f"ws://127.0.0.1:{port}")
    write_status(state, await daemon.run_cycle())  # nothing listens yet
    assert (_row(state)["consecutive_failures"], _row(state)["earlier_failures"]) == (1, 0)

    async with _peer_hub(tmp_path, port):
        await _cycle_when_due(daemon, state)
    recovered = _row(state)
    assert (recovered["consecutive_failures"], recovered["earlier_failures"]) == (0, 1)
    assert recovered["last_error"] is None and recovered["last_success_at"] is not None

    await _cycle_when_due(daemon, state)  # the hub is gone again
    again = _row(state)
    assert (again["consecutive_failures"], again["earlier_failures"]) == (1, 1)


async def test_a_restart_keeps_every_earlier_failure(tmp_path: Path) -> None:
    """The run of failures a restart cuts off is history for the restarted daemon."""
    state = tmp_path / "state"
    uri = f"ws://127.0.0.1:{_free_port()}"
    first = _daemon(state, uri)
    write_status(state, await first.run_cycle())
    snapshot = read_status(state)
    assert snapshot is not None
    peers = snapshot["peers"]
    assert isinstance(peers, list)
    peers[0]["earlier_failures"], peers[0]["consecutive_failures"] = 2, 3
    _write_raw(state, snapshot)

    await _daemon(state, uri).run(state_dir=str(state), stop=lambda: True, sleeper=asyncio.sleep)
    row = _row(state)
    # 2 earlier + 3 cut off by the restart, then the restarted daemon's own failed pull.
    assert (row["earlier_failures"], row["consecutive_failures"]) == (5, 1)


def test_the_view_reports_earlier_failures_as_history_only(tmp_path: Path) -> None:
    """A recovered peer is ok with its outage counted; a failing one keeps only older runs."""
    state = tmp_path / "state"
    PeerJournal(state)
    now = time.time()
    peer: dict[str, Any] = {
        "peer_id": "hub-p",
        "cursor": 0,
        "last_success_at": now,
        "consecutive_failures": 0,
        "earlier_failures": 4,
        "last_error": None,
        "caught_up": True,
    }
    snapshot: dict[str, Any] = {"local_id": LOCAL, "written_at": now, "peers": [peer]}
    _write_raw(state, snapshot)
    config = tmp_path / "fleet.json"
    config.write_text(
        json.dumps(
            {
                "version": 2,
                "local_id": LOCAL,
                "state_dir": str(state),
                "licence_file": "fleet.licence.json",
                "licence_trust_store": "licence-trust.json",
                "scheduler": {
                    "max_concurrency": 1,
                    "max_pages": 1,
                    "max_events": 10,
                    "max_peer_seconds": 2.0,
                },
                "peers": [{"id": "hub-p", "uri": "ws://127.0.0.1:1", "interval": 1.0, "limit": 10}],
            }
        ),
        "utf-8",
    )
    report = build_ops_report(load_fleet_config(config), max_status_age=60.0, clock=now)
    auth = next(c for c in report.checks if c.name == "authenticated_peer")
    assert (auth.state, auth.history) == (OK, 4)
    peer["consecutive_failures"] = 2
    _write_raw(state, snapshot)
    report = build_ops_report(load_fleet_config(config), max_status_age=60.0, clock=now)
    auth = next(c for c in report.checks if c.name == "authenticated_peer")
    assert (auth.state, auth.history) == (FAILED, 4)


@pytest.mark.parametrize("value", [-1, True, "2", 1.5])
def test_a_snapshot_with_a_bad_earlier_failure_count_is_refused(
    tmp_path: Path, value: object
) -> None:
    """The status reader refuses a count that is not a non-negative whole number."""
    state = tmp_path / "state"
    PeerJournal(state)
    row = {"peer_id": "hub-p", "cursor": 0, "consecutive_failures": 0, "earlier_failures": value}
    _write_raw(state, {"local_id": LOCAL, "written_at": 1.0, "peers": [row]})
    with pytest.raises(JournalIntegrityError, match="invalid earlier failure count"):
        read_status(state)
