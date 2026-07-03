# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator CLI
"""End-to-end CLI runs with an injected transport, real state files."""

import json

import pytest
from synapse_channel.core.persistence import StoredEvent

from synapse_fleet import cli


def _event(seq):
    return StoredEvent(seq=seq, ts=1000.0 + seq, kind="task_update", payload={"n": seq})


@pytest.fixture()
def fake_transport(monkeypatch):
    served = {"events": [_event(1), _event(2)], "calls": []}

    def fake_network_fetcher(uri, *, local_id, token=None, limit=None, **_kwargs):
        served["target"] = {"uri": uri, "local_id": local_id, "token": token, "limit": limit}

        async def fetch(after_seq):
            served["calls"].append(after_seq)
            return [e for e in served["events"] if e.seq > after_seq][: limit or 500]

        return fetch

    monkeypatch.setattr(cli, "network_fetcher", fake_network_fetcher)
    return served


def test_sync_run_once_mirrors_and_writes_status(tmp_path, fake_transport):
    state = tmp_path / "state"
    code = cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            "--token",
            "secret-token",
            "--once",
        ]
    )
    assert code == 0
    assert fake_transport["target"] == {
        "uri": "ws://peer:8876",
        "local_id": "fleet-a",
        "token": "secret-token",
        "limit": 500,
    }
    status = json.loads((state / "status.json").read_text())
    assert status["local_id"] == "fleet-a"
    assert status["peers"][0]["cursor"] == 2


def test_sync_run_resumes_on_second_invocation(tmp_path, fake_transport):
    state = tmp_path / "state"
    argv = [
        "sync",
        "run",
        "--state-dir",
        str(state),
        "--local-id",
        "fleet-a",
        "--peer",
        "hub-b=ws://peer:8876",
        "--once",
    ]
    assert cli.main(argv) == 0
    fake_transport["events"].append(_event(3))
    fake_transport["calls"].clear()
    assert cli.main(argv) == 0
    assert fake_transport["calls"][0] == 2, "second run must resume past the mirror"
    status = json.loads((state / "status.json").read_text())
    assert status["peers"][0]["cursor"] == 3


def test_status_human_and_json(tmp_path, fake_transport, capsys):
    state = tmp_path / "state"
    cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            "--once",
        ]
    )
    capsys.readouterr()

    assert cli.main(["sync", "status", "--state-dir", str(state)]) == 0
    human = capsys.readouterr().out
    assert "local_id: fleet-a" in human
    assert "hub-b: cursor=2" in human

    assert cli.main(["sync", "status", "--state-dir", str(state), "--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["peers"][0]["peer_id"] == "hub-b"


def test_status_without_snapshot_exits_one(tmp_path, capsys):
    assert cli.main(["sync", "status", "--state-dir", str(tmp_path / "empty")]) == 1
    assert "no status snapshot" in capsys.readouterr().err


def test_invalid_peer_argument_is_rejected(tmp_path):
    with pytest.raises(SystemExit):
        cli.main(
            ["sync", "run", "--state-dir", str(tmp_path), "--local-id", "a", "--peer", "no-equals"]
        )


def test_invalid_link_configuration_exits_two(tmp_path, capsys):
    code = cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(tmp_path),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=http://not-ws",
            "--once",
        ]
    )
    assert code == 2
    assert "ws:// or wss://" in capsys.readouterr().err


class _CapturingDaemon:
    """Minimal daemon double capturing the stop callable given to run."""

    def __init__(self):
        self.stop = None

    async def replay(self):
        return None

    async def run(self, *, state_dir, stop, sleeper):
        self.stop = stop


async def test_run_daemon_registers_signal_handler_that_stops(tmp_path, monkeypatch):
    handlers = {}

    class FakeLoop:
        def add_signal_handler(self, signum, handler):
            handlers[signum] = handler

    monkeypatch.setattr(cli.asyncio, "get_running_loop", FakeLoop)
    daemon = _CapturingDaemon()
    await cli._run_daemon(daemon, str(tmp_path), once=False)
    assert daemon.stop() is False
    next(iter(handlers.values()))()
    assert daemon.stop() is True


async def test_run_daemon_tolerates_loop_without_signal_support(tmp_path, monkeypatch):
    class FakeLoop:
        def add_signal_handler(self, signum, handler):
            raise NotImplementedError

    monkeypatch.setattr(cli.asyncio, "get_running_loop", FakeLoop)
    daemon = _CapturingDaemon()
    await cli._run_daemon(daemon, str(tmp_path), once=True)
    assert daemon.stop() is True


def test_doctor_healthy_exits_zero(tmp_path, fake_transport):
    fake_transport["events"] = []
    state = tmp_path / "state"
    state.mkdir()
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
        ]
    )
    assert code == 0


def test_doctor_warns_and_exits_one(tmp_path, fake_transport, capsys):
    state = tmp_path / "state"
    state.mkdir()
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
        ]
    )
    assert code == 1
    out = capsys.readouterr().out
    assert "cursor lag 2 events" in out


def test_doctor_json_output(tmp_path, fake_transport, capsys):
    fake_transport["events"] = []
    state = tmp_path / "state"
    state.mkdir()
    cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            "--json",
        ]
    )
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["healthy"] is True
    assert parsed["peers"][0]["peer_id"] == "hub-b"


def test_doctor_unreachable_reports_and_exits_one(tmp_path, monkeypatch, capsys):
    def fake_network_fetcher(uri, *, local_id, token=None, limit=None, **_kwargs):
        async def fetch(after_seq):
            raise ConnectionError("refused")

        return fetch

    monkeypatch.setattr(cli, "network_fetcher", fake_network_fetcher)
    state = tmp_path / "state"
    state.mkdir()
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
        ]
    )
    assert code == 1
    assert "UNREACHABLE" in capsys.readouterr().out


def test_doctor_invalid_link_exits_two(tmp_path, capsys):
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=http://not-ws",
        ]
    )
    assert code == 2
    assert "ws:// or wss://" in capsys.readouterr().err


def test_observed_renders_mirror_after_a_sync(tmp_path, fake_transport, capsys):
    fake_transport["events"] = [
        StoredEvent(
            seq=1,
            ts=1001.0,
            kind="ledger_task",
            payload={"task_id": "t1", "status": "open", "title": "thing"},
        ),
        StoredEvent(seq=2, ts=1002.0, kind="claim", payload={"task_id": "t1", "owner": "alice"}),
    ]
    state = tmp_path / "state"
    cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            "--once",
        ]
    )
    capsys.readouterr()

    assert cli.main(["observed", "--state-dir", str(state)]) == 0
    out = capsys.readouterr().out
    assert "advisory" in out
    assert "claimed_by=alice [observed@hub-b]" in out

    assert cli.main(["observed", "--state-dir", str(state), "--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["tasks"][0]["claim_hub"] == "hub-b"


def test_observed_corrupt_mirror_exits_one(tmp_path, capsys):
    state = tmp_path / "state"
    (state / "journal").mkdir(parents=True)
    (state / "journal" / "hub-b.jsonl").write_text("garbage\n")
    (state / "cursor").mkdir()
    assert cli.main(["observed", "--state-dir", str(state)]) == 1
    assert "corrupt" in capsys.readouterr().err


def test_multiple_peers_are_followed(tmp_path, monkeypatch):
    fetchers = {}

    def fake_network_fetcher(uri, *, local_id, token=None, limit=None, **_kwargs):
        async def fetch(after_seq):
            return [e for e in [_event(1)] if e.seq > after_seq]

        fetchers[uri] = True
        return fetch

    monkeypatch.setattr(cli, "network_fetcher", fake_network_fetcher)
    state = tmp_path / "state"
    code = cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://b:8876",
            "--peer",
            "hub-c=ws://c:8876",
            "--once",
        ]
    )
    assert code == 0
    assert set(fetchers) == {"ws://b:8876", "ws://c:8876"}
    status = json.loads((state / "status.json").read_text())
    assert [p["peer_id"] for p in status["peers"]] == ["hub-b", "hub-c"]
