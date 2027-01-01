# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — separate operational checks: each state, the aggregate rule and the export
"""Every check stands alone; missing evidence is unknown, never green; exports hold no secrets."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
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
from snapshot_support import assert_matches_snapshot
from synapse_fleet import cli, ops_view
from synapse_fleet.fleet_config import load_fleet_config
from synapse_fleet.ops_view import (
    FAILED,
    OK,
    SCHEMA,
    UNKNOWN,
    Check,
    aggregate,
    build_ops_report,
    export_ops,
    render_ops,
)
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import PeerLink, SyncDaemon
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status

LOCAL = "fleet-a"


def _config(tmp_path: Path, peers: dict[str, str]) -> Path:
    document: dict[str, Any] = {
        "version": 2,
        "local_id": LOCAL,
        "state_dir": str(tmp_path / "state"),
        "licence_file": "fleet.licence.json",
        "licence_trust_store": "licence-trust.json",
        "scheduler": {
            "max_concurrency": 1,
            "max_pages": 1,
            "max_events": 10,
            "max_peer_seconds": 2.0,
        },
        "peers": [
            {"id": peer_id, "uri": uri, "interval": 1.0, "limit": 10}
            for peer_id, uri in peers.items()
        ],
    }
    path = tmp_path / "fleet.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _states(report_checks: tuple[Check, ...]) -> dict[tuple[str, str | None], str]:
    return {(check.name, check.peer_id): check.state for check in report_checks}


def test_no_snapshot_is_unknown_everywhere_and_never_green(tmp_path: Path) -> None:
    config = load_fleet_config(_config(tmp_path, {"hub-a": "ws://127.0.0.1:1"}))
    report = build_ops_report(config, clock=1000.0)
    assert _states(report.checks) == {
        ("daemon_alive", None): UNKNOWN,
        ("authenticated_peer", "hub-a"): UNKNOWN,
        ("replication_fresh", "hub-a"): UNKNOWN,
    }
    assert report.state == UNKNOWN
    assert (aggregate(()), aggregate((Check("x", OK, "e"),))) == (UNKNOWN, OK)


def _snapshot(
    tmp_path: Path, *peers: PeerSyncStatus, local_id: str = LOCAL, at: float = 1000.0
) -> None:
    write_status(
        tmp_path / "state", SyncStatus(local_id=local_id, written_at=at, peers=list(peers))
    )


def test_a_snapshot_written_while_the_report_reads_is_never_in_its_future(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The daemon may write between two steps of the report; the clock follows the read.

    A real daemon writes its snapshot concurrently. When the report took the time
    first, a snapshot written just after it read ahead of ``now`` and the daemon
    looked failed ("in the future"). The fake clock moves on at every call, and the
    fake daemon writes at the current fake time during the read.
    """
    config = load_fleet_config(_config(tmp_path, {"hub-a": "ws://127.0.0.1:1"}))
    clock = [1000.0]
    read_status = ops_view.read_status

    def ticking_time() -> float:
        clock[0] += 1.0
        return clock[0]

    def daemon_writes_during_the_read(state_dir: Path) -> Any:
        _snapshot(tmp_path, PeerSyncStatus("hub-a", 1, last_success_at=clock[0]), at=clock[0] + 0.5)
        return read_status(state_dir)

    monkeypatch.setattr(ops_view.time, "time", ticking_time)
    monkeypatch.setattr(ops_view, "read_status", daemon_writes_during_the_read)
    report = build_ops_report(config)
    assert report.checks[0].state == OK
    assert report.generated_at > 1000.5


def test_a_success_time_beyond_a_float_is_no_success(tmp_path: Path) -> None:
    """The report answers although a peer row names a number that no float can hold."""
    config = load_fleet_config(_config(tmp_path, {"hub-a": "ws://127.0.0.1:1"}))
    _snapshot(tmp_path, PeerSyncStatus("hub-a", 1, last_success_at=990.0, caught_up=True))
    path = tmp_path / "state/status.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["peers"][0]["last_success_at"] = 10**400
    path.write_text(json.dumps(document), encoding="utf-8")
    states = _states(build_ops_report(config, clock=1000.0).checks)
    assert states[("daemon_alive", None)] == OK
    assert states[("authenticated_peer", "hub-a")] != OK


def test_each_peer_state_has_its_own_reason(tmp_path: Path) -> None:
    peers = {
        name: "ws://127.0.0.1:1"
        for name in ("ok", "old-error", "failing", "stale", "behind", "maybe", "absent")
    }
    config = load_fleet_config(_config(tmp_path, peers))
    _snapshot(
        tmp_path,
        PeerSyncStatus("ok", 5, last_success_at=990.0, caught_up=True),
        PeerSyncStatus("old-error", 5, last_success_at=990.0, earlier_failures=2, caught_up=True),
        PeerSyncStatus(
            "failing",
            5,
            last_success_at=900.0,
            consecutive_failures=3,
            earlier_failures=1,
            last_error="refused\nnow",
        ),
        PeerSyncStatus("stale", 5, last_success_at=100.0, caught_up=True),
        PeerSyncStatus("behind", 5, last_success_at=990.0, caught_up=False),
        PeerSyncStatus("maybe", 5, last_success_at=990.0, caught_up=None),
    )
    report = build_ops_report(config, max_status_age=60.0, clock=1000.0)
    states = _states(report.checks)
    assert states[("daemon_alive", None)] == OK
    assert (states[("authenticated_peer", "ok")], states[("replication_fresh", "ok")]) == (OK, OK)
    assert states[("authenticated_peer", "failing")] == FAILED
    assert states[("replication_fresh", "failing")] == FAILED
    assert (states[("authenticated_peer", "stale")], states[("replication_fresh", "stale")]) == (
        FAILED,
        FAILED,
    )
    assert (states[("authenticated_peer", "behind")], states[("replication_fresh", "behind")]) == (
        OK,
        FAILED,
    )
    assert states[("replication_fresh", "maybe")] == UNKNOWN
    assert (states[("authenticated_peer", "absent")], states[("replication_fresh", "absent")]) == (
        UNKNOWN,
        UNKNOWN,
    )
    by_key = {(check.name, check.peer_id): check for check in report.checks}
    assert by_key[("authenticated_peer", "old-error")].history == 2
    assert by_key[("authenticated_peer", "failing")].history == 1  # the current run is not history
    assert by_key[("authenticated_peer", "ok")].history == 0
    assert by_key[("authenticated_peer", "failing")].detail == "refused now"
    assert report.state == FAILED
    text = render_ops(report)
    assert text.startswith(f"fleet {LOCAL}: failed\n")
    assert "authenticated_peer old-error [2 earlier failure(s)]" in text
    assert "replication_fresh behind (the peer has events this hub has not pulled)" in text
    assert_matches_snapshot("ops-report-every-peer-state", text)


def test_a_foreign_or_old_snapshot_fails_the_daemon_check(tmp_path: Path) -> None:
    config = load_fleet_config(_config(tmp_path, {"hub-a": "ws://127.0.0.1:1"}))
    _snapshot(tmp_path, local_id="someone-else")
    assert build_ops_report(config, clock=1000.0).checks[0].state == FAILED
    _snapshot(tmp_path, at=1.0)
    old = build_ops_report(config, max_status_age=60.0, clock=1000.0).checks[0]
    assert (old.state, old.detail) == (FAILED, "the snapshot is not within 60 s of now")
    failing = PeerSyncStatus("hub-a", 1, consecutive_failures=2)
    _snapshot(tmp_path, failing)
    auth = build_ops_report(config, clock=1000.0).checks[1]
    assert (auth.state, auth.detail) == (FAILED, "2 consecutive failures")
    with pytest.raises(ValueError, match="positive finite"):
        build_ops_report(config, max_status_age=0)


def test_the_export_is_versioned_secret_free_and_outside_the_state_dir(tmp_path: Path) -> None:
    config = load_fleet_config(_config(tmp_path, {"hub-a": "ws://user-free.example:1"}))
    _snapshot(tmp_path, PeerSyncStatus("hub-a", 1, last_success_at=990.0, caught_up=True))
    report = build_ops_report(config, clock=1000.0)
    out = export_ops(
        report,
        tmp_path / "exports" / "ops.json",
        source_id="lab-1",
        state_dir=config.state_dir,
        versions={"fleet": "x", "core": "y"},
    )
    document = json.loads(out.read_text(encoding="utf-8"))
    assert (document["schema"], document["source_id"], document["state"]) == (SCHEMA, "lab-1", OK)
    assert document["versions"] == {"fleet": "x", "core": "y"}
    assert "example" not in out.read_text(encoding="utf-8")
    assert out.stat().st_mode & 0o077 == 0
    with pytest.raises(ValueError, match="outside the Fleet state directory"):
        export_ops(
            report,
            config.state_dir / "x.json",
            source_id="lab",
            state_dir=config.state_dir,
            versions={},
        )
    with pytest.raises(ValueError, match="invalid export source id"):
        export_ops(
            report,
            tmp_path / "y.json",
            source_id="no spaces",
            state_dir=config.state_dir,
            versions={},
        )


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


async def _listening(port: int, rounds: int = 300) -> None:
    """Wait until something accepts connections on ``port``; refuse a hub that never does."""
    for _ in range(rounds):
        with contextlib.suppress(OSError):
            _reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.close()
            await writer.wait_closed()
            return
        await asyncio.sleep(0.01)
    raise RuntimeError(f"nothing listens on port {port}")


async def test_the_wait_for_a_peer_hub_refuses_one_that_never_listens() -> None:
    with pytest.raises(RuntimeError, match="nothing listens"):
        await _listening(_free_port(), rounds=2)


@contextlib.asynccontextmanager
async def _peer_hub(tmp_path: Path, port: int | None = None) -> AsyncIterator[str]:
    store = EventStore(tmp_path / "hub-a.db")
    material = write_multihub_test_material(tmp_path, hub_id="hub-a", senders=(LOCAL,))
    hub = SynapseHub(
        hub_id="hub-a", journal=store, multihub_serving_policy=injected_serving_policy(material)
    )
    port = port or _free_port()
    serving = asyncio.create_task(hub.serve("127.0.0.1", port))
    try:
        await _listening(port)
        yield f"ws://127.0.0.1:{port}"
    finally:
        serving.cancel()
        await asyncio.gather(serving, return_exceptions=True)
        store.close()


async def test_a_real_cycle_separates_a_live_peer_a_dead_one_and_one_never_pulled(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    async with _peer_hub(tmp_path) as uri:
        dead = f"ws://127.0.0.1:{_free_port()}"
        daemon = SyncDaemon(
            local_id=LOCAL,
            links=[PeerLink(peer_id="hub-a", uri=uri), PeerLink(peer_id="hub-dead", uri=dead)],
            journal=PeerJournal(state),
            fetcher_factory=lambda link: network_fetcher(
                link.uri, local_id=LOCAL, limit=link.batch_limit
            ),
        )
        write_status(state, await daemon.run_cycle())
    config = _config(tmp_path, {"hub-a": uri, "hub-dead": dead, "hub-never": dead})
    code = cli.main(["ops", "--config", str(config), "--json"])
    document = json.loads(capsys.readouterr().out)
    states = {(c["name"], c["peer_id"]): c["state"] for c in document["checks"]}
    assert code == 1 and document["state"] == FAILED
    assert states[("daemon_alive", None)] == OK
    assert states[("authenticated_peer", "hub-a")] == OK
    assert states[("authenticated_peer", "hub-dead")] == FAILED
    assert states[("replication_fresh", "hub-dead")] == FAILED
    assert states[("authenticated_peer", "hub-never")] == UNKNOWN
    # The same snapshot judged later is a stale daemon, whatever the peers said.
    time.sleep(0.05)
    assert cli.main(["ops", "--config", str(config), "--max-status-age", "0.01"]) == 1
    assert "failed         daemon_alive" in capsys.readouterr().out
    export = tmp_path / "out" / "ops.json"
    assert (
        cli.main(["ops", "--config", str(config), "--export", str(export), "--source-id", "s1"])
        == 1
    )
    written = json.loads(export.read_text(encoding="utf-8"))
    assert written["schema"] == SCHEMA and set(written["versions"]) == {"fleet", "core"}
    assert "ws://" not in export.read_text(encoding="utf-8")
    assert "<uri>" in export.read_text(encoding="utf-8")
    capsys.readouterr()


def test_ops_refuses_bad_arguments_and_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _config(tmp_path, {"hub-a": "ws://127.0.0.1:1"})
    assert cli.main(["ops", "--config", str(config), "--export", str(tmp_path / "x.json")]) == 2
    assert "used together" in capsys.readouterr().err
    assert cli.main(["ops", "--config", str(tmp_path / "missing.json")]) == 2
    assert cli.main(["ops", "--config", str(config), "--max-status-age", "-1"]) == 2
    write_status(
        tmp_path / "state",
        SyncStatus(
            local_id=LOCAL,
            written_at=time.time(),
            peers=[PeerSyncStatus("hub-a", 1, last_success_at=time.time(), caught_up=True)],
        ),
    )
    assert cli.main(["ops", "--config", str(config)]) == 0
    assert capsys.readouterr().out.startswith(f"fleet {LOCAL}: ok\n")


def test_a_peer_never_pulled_yet_is_unknown_and_missing_versions_say_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from importlib.metadata import PackageNotFoundError

    from synapse_fleet import ops_cli

    config = load_fleet_config(_config(tmp_path, {"hub-a": "ws://127.0.0.1:1"}))
    _snapshot(tmp_path, PeerSyncStatus("hub-a", 0))
    auth, fresh = build_ops_report(config, clock=1000.0).checks[1:]
    assert (auth.state, auth.detail) == (UNKNOWN, "no pull yet")
    assert (fresh.state, fresh.detail) == (UNKNOWN, "no catch-up evidence")

    def missing(_name: str) -> str:
        raise PackageNotFoundError(_name)

    monkeypatch.setattr(ops_cli, "version", missing)
    assert ops_cli._versions() == {"fleet": "unknown", "core": "unknown"}


async def test_a_peer_that_comes_back_turns_its_checks_ok_again(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    port = _free_port()
    uri = f"ws://127.0.0.1:{port}"
    daemon = SyncDaemon(
        local_id=LOCAL,
        links=[PeerLink(peer_id="hub-a", uri=uri)],
        journal=PeerJournal(state),
        fetcher_factory=lambda link: network_fetcher(
            link.uri, local_id=LOCAL, limit=link.batch_limit
        ),
    )
    first = await daemon.run_cycle()
    write_status(state, first)
    config = _config(tmp_path, {"hub-a": uri})
    assert cli.main(["ops", "--config", str(config), "--json"]) == 1
    down = json.loads(capsys.readouterr().out)
    # The daemon backs off a failing peer; the next pull waits for next_attempt_at.
    retry_at = first.peers[0].next_attempt_at or time.time()
    assert retry_at - time.time() < 30
    async with _peer_hub(tmp_path, port):
        await asyncio.sleep(max(0.0, retry_at - time.time()) + 0.1)
        write_status(state, await daemon.run_cycle())
    assert cli.main(["ops", "--config", str(config), "--json"]) == 0
    back = json.loads(capsys.readouterr().out)
    before = {(c["name"], c["peer_id"]): c for c in down["checks"]}
    after = {(c["name"], c["peer_id"]): c for c in back["checks"]}
    assert before[("authenticated_peer", "hub-a")]["state"] == FAILED
    assert after[("authenticated_peer", "hub-a")]["state"] == OK
    assert after[("replication_fresh", "hub-a")]["state"] == OK
    assert back["state"] == OK


def test_a_lasting_condition_keeps_one_alert_key_and_a_new_one_gets_a_new_key(
    tmp_path: Path,
) -> None:
    config = load_fleet_config(_config(tmp_path, {"hub-a": "ws://127.0.0.1:1"}))
    failing = PeerSyncStatus(
        "hub-a", 1, last_success_at=900.0, consecutive_failures=1, last_error="x"
    )
    _snapshot(tmp_path, failing)
    first = build_ops_report(config, clock=1000.0).checks[1]
    _snapshot(
        tmp_path, PeerSyncStatus("hub-a", 1, consecutive_failures=2, last_error="y"), at=1010.0
    )
    second = build_ops_report(config, clock=1010.0).checks[1]
    assert first.alert_key == second.alert_key is not None
    assert first.detail != second.detail
    _snapshot(
        tmp_path, PeerSyncStatus("hub-a", 1, last_success_at=1019.0, caught_up=True), at=1020.0
    )
    healed = build_ops_report(config, clock=1020.0).checks[1]
    assert (healed.state, healed.alert_key) == (OK, None)
    _snapshot(tmp_path, at=1030.0)
    unknown = build_ops_report(config, clock=1030.0).checks[1]
    assert unknown.alert_key not in (None, first.alert_key)
    assert unknown.to_dict()["alert_key"] == unknown.alert_key


@pytest.mark.parametrize(
    ("detail", "expected"),
    [
        (None, None),
        ("owner at 'ws://127.0.0.1:41234' is down", "owner at '<uri>' is down"),
        ("connect call failed ('127.0.0.1', 8876)", "connect call failed ('<address>', 8876)"),
        (
            "connect call failed ('::1', 8876, 0, 0)",
            "connect call failed ('<address>', 8876, 0, 0)",
        ),
        ("refused by [fe80::1]:8876 and 10.0.0.5:80", "refused by <address> and <address>"),
        ("hub.example:8876 timed out; localhost:9 too", "<address> timed out; <address> too"),
        ("Core 0.99.50 at 12:30:45, pool team:gpu", "Core 0.99.50 at 12:30:45, pool team:gpu"),
    ],
)
def test_the_export_redaction_removes_every_endpoint_and_keeps_the_rest(
    detail: str | None, expected: str | None
) -> None:
    assert ops_view.redact_detail(detail) == expected


@pytest.mark.parametrize(
    ("written", "state"),
    [(1000.0, OK), (1000.5, FAILED), (940.0, OK), (939.5, FAILED)],
)
def test_the_snapshot_time_is_current_only_within_its_exact_bounds(
    tmp_path: Path, written: float, state: str
) -> None:
    config = load_fleet_config(_config(tmp_path, {"hub-a": "ws://127.0.0.1:1"}))
    _snapshot(tmp_path, at=written)
    daemon = build_ops_report(config, max_status_age=60.0, clock=1000.0).checks[0]
    assert (daemon.name, daemon.state) == ("daemon_alive", state)
    if written > 1000.0:
        assert daemon.detail == "the snapshot is dated 0.5 s in the future"


def test_a_pull_dated_in_the_future_is_not_current_evidence(tmp_path: Path) -> None:
    config = load_fleet_config(
        _config(tmp_path, {"ahead": "ws://127.0.0.1:1", "edge": "ws://127.0.0.1:1"})
    )
    _snapshot(
        tmp_path,
        # The clock moved back an hour after a healthy pull was recorded.
        PeerSyncStatus("ahead", 5, last_success_at=4600.0, caught_up=True),
        PeerSyncStatus("edge", 5, last_success_at=1000.0, caught_up=True),
    )
    report = build_ops_report(config, max_status_age=300.0, clock=1000.0)
    states = _states(report.checks)
    assert (states[("authenticated_peer", "ahead")], states[("replication_fresh", "ahead")]) == (
        UNKNOWN,
        UNKNOWN,
    )
    assert (states[("authenticated_peer", "edge")], states[("replication_fresh", "edge")]) == (
        OK,
        OK,
    )
    ahead = {(c.name, c.peer_id): c for c in report.checks}[("authenticated_peer", "ahead")]
    assert ahead.detail == "the last pull is dated 3600.0 s in the future"
    assert report.state == UNKNOWN


def test_two_failed_pools_of_one_peer_keep_two_alert_keys() -> None:
    first = Check("reservation_balance", FAILED, "spend status", "owner", subject="pool-x")
    second = Check("reservation_balance", FAILED, "spend status", "owner", subject="pool-y")
    plain = Check("reservation_balance", FAILED, "spend status", "owner")
    assert len({first.alert_key, second.alert_key, plain.alert_key}) == 3
    unchanged = Check("authenticated_peer", FAILED, "peer status", "owner")
    assert (
        unchanged.alert_key == hashlib.sha256(b"authenticated_peer\0owner\0failed").hexdigest()[:16]
    )
    assert first.to_dict()["subject"] == "pool-x"
