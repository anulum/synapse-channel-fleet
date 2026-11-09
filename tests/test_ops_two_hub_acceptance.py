# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the operations view against two real hubs, an outage and a recovery
"""The ``ops`` command follows two real hubs through an outage, a recovery and a stop.

Everything is real: two packaged Core hub processes with agent activity on each, the
packaged ``synapse-fleet sync run`` daemon, and the packaged ``synapse-fleet ops``
command with its owner-only export. The steps are the backlog's done-when: nothing is
green before the first snapshot; both peers healthy; one hub down and the failure
visible with stable alert keys; the hub back with its outage kept as history; the
daemon stopped and its snapshot no longer current.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, cast

from ops_acceptance_support import (
    LOCAL_ID,
    fleet_daemon,
    hub_service,
    ops,
    stop_daemon,
    wait_until,
)
from otel_test_support import write_live_fleet_config
from synapse_fleet.ops_view import FAILED, NOT_APPLICABLE, OK, SCHEMA, UNKNOWN
from synapse_fleet.sync_status import read_status

PEER_CHECKS = ("authenticated_peer", "replication_fresh")
MIRROR_CHECKS = ("participant_reachable", "message_acknowledged", "task_outcome")


def _states(document: dict[str, Any]) -> dict[tuple[str, str | None], str]:
    """Return each check's state by check name and peer."""
    return {(check["name"], check["peer_id"]): check["state"] for check in document["checks"]}


def _alert_keys(document: dict[str, Any]) -> dict[tuple[str, str | None], str]:
    """Return the alert key of every check that has one, by check name and peer."""
    return {
        (check["name"], check["peer_id"]): check["alert_key"]
        for check in document["checks"]
        if check["alert_key"] is not None
    }


def _row(state: Path, peer: str) -> dict[str, Any] | None:
    """Return the daemon's latest row for ``peer``, or ``None`` before it has one."""
    snapshot = read_status(state)
    rows = [] if snapshot is None else cast("list[dict[str, Any]]", snapshot["peers"])
    return next((row for row in rows if row["peer_id"] == peer), None)


def _caught_up(state: Path, peer: str) -> bool:
    """Return whether the daemon's last pull of ``peer`` succeeded and drained it."""
    row = _row(state, peer)
    return row is not None and row["consecutive_failures"] == 0 and row["caught_up"] is True


def _failing(state: Path, peer: str) -> bool:
    """Return whether the daemon's last pull of ``peer`` failed."""
    row = _row(state, peer)
    return row is not None and row["consecutive_failures"] > 0


def _digests(directory: Path) -> dict[str, str]:
    """Return the SHA-256 of every file under ``directory``."""
    return {
        str(path.relative_to(directory)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


def test_the_operations_view_follows_two_real_hubs_through_an_outage(tmp_path: Path) -> None:
    """Unknown, healthy, failed twice with the same keys, recovered with history, stopped."""
    with hub_service(tmp_path, "hub-a") as hub_a, hub_service(tmp_path, "hub-b") as hub_b:
        for hub in (hub_a, hub_b):
            answers = hub.leave_activity(tmp_path / f"{hub.hub_id}-work")
            assert {key: answers[key] for key in ("declared", "outcome", "verification")} == {
                "declared": "accepted",
                "outcome": "accepted",
                "verification": "accepted",
            }
            assert (answers["result"], answers["delivered"]) == ("verified", True)
        state = tmp_path / "state"
        config = write_live_fleet_config(
            tmp_path, state_dir=state, hubs=[hub_a.live, hub_b.live], local_id=LOCAL_ID
        )
        export = tmp_path / "exports" / "ops.json"
        peers = (hub_a.hub_id, hub_b.hub_id)

        # Before the daemon's first snapshot nothing is green.
        code, before = ops(config)
        assert (code, before["state"]) == (1, UNKNOWN)
        states = _states(before)
        assert states[("daemon_alive", None)] == UNKNOWN
        assert {states[(name, peer)] for name in PEER_CHECKS for peer in peers} == {UNKNOWN}
        assert {states[(name, peer)] for name in MIRROR_CHECKS for peer in peers} == {
            NOT_APPLICABLE
        }

        with fleet_daemon(config, tmp_path / "daemon-home") as daemon:
            wait_until(lambda: all(_caught_up(state, peer) for peer in peers), "both peers drained")
            code, healthy = ops(config, "--export", str(export), "--source-id", "acceptance")
            assert (code, healthy["state"]) == (0, OK)
            states = _states(healthy)
            assert states[("daemon_alive", None)] == OK
            assert {states[(n, p)] for n in (*PEER_CHECKS, *MIRROR_CHECKS) for p in peers} == {OK}
            exported = export.read_text(encoding="utf-8")
            assert "wss://" not in exported
            assert f":{hub_a.port}" not in exported and f":{hub_b.port}" not in exported
            document = json.loads(exported)
            assert (document["schema"], document["source_id"]) == (SCHEMA, "acceptance")
            assert (document["local_id"], document["state"]) == (LOCAL_ID, OK)

            hub_b.stop()
            stopped_at = time.time()
            wait_until(lambda: _failing(state, hub_b.hub_id), "a failed pull of the stopped hub")
            code, failed = ops(config)
            assert (code, failed["state"]) == (1, FAILED)
            states = _states(failed)
            assert [states[(name, hub_b.hub_id)] for name in PEER_CHECKS] == [FAILED, FAILED]
            assert [states[(name, hub_a.hub_id)] for name in PEER_CHECKS] == [OK, OK]
            keys = _alert_keys(failed)
            assert set(keys) == {(name, hub_b.hub_id) for name in PEER_CHECKS}
            code, again = ops(config)
            assert (code, _alert_keys(again)) == (1, keys)  # one alert per condition

            hub_b.start()
            wait_until(
                lambda: (
                    _caught_up(state, hub_b.hub_id)
                    and (_row(state, hub_b.hub_id) or {}).get("last_success_at", 0) > stopped_at
                ),
                "a successful pull of the restarted hub",
            )
            code, recovered = ops(config)
            assert (code, recovered["state"]) == (0, OK)
            authenticated = next(
                check
                for check in recovered["checks"]
                if (check["name"], check["peer_id"]) == ("authenticated_peer", hub_b.hub_id)
            )
            assert authenticated["history"] >= 1  # the outage stays visible as history
            assert _alert_keys(recovered) == {}

            assert stop_daemon(daemon) == 0

        before_stopped = _digests(state)
        wait_until(
            lambda: (
                _states(ops(config, "--max-status-age", "1")[1])[("daemon_alive", None)] == FAILED
            ),
            "the stopped daemon's snapshot ageing out",
        )
        code, stopped = ops(
            config, "--max-status-age", "1", "--export", str(export), "--source-id", "acceptance"
        )
        assert (code, stopped["state"]) == (1, FAILED)
        assert ("daemon_alive", None) in _alert_keys(stopped)
        document = json.loads(export.read_text(encoding="utf-8"))
        assert document["state"] == FAILED
        assert _digests(state) == before_stopped  # the view reads; it never writes the state
