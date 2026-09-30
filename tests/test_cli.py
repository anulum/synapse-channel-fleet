# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator CLI
"""End-to-end CLI runs with an injected transport, real state files."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import TypedDict

import pytest
from synapse_channel.core.multihub_federation import MultiHubAuthoriser
from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.persistence import StoredEvent
from typing_extensions import NotRequired

from licence_test_support import write_licence_material
from synapse_fleet import cli
from synapse_fleet.doctor import TlsProber
from synapse_fleet.fleet_cli_parser import build_parser
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import AsyncSleeper, SyncDaemon
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status
from synapse_fleet.wire_compatibility import WireCompatibility


class TransportState(TypedDict):
    """Recorded inputs and responses of the existing transport fixture."""

    events: list[StoredEvent]
    calls: list[int]
    target: NotRequired[dict[str, str | int | None]]


def _event(seq: int) -> StoredEvent:
    return StoredEvent(seq=seq, ts=1000.0 + seq, kind="task_update", payload={"n": seq})


def _licence_args(tmp_path: Path, *, hub_limit: int = 8) -> list[str]:
    material = write_licence_material(tmp_path, hub_limit=hub_limit)
    return [
        "--licence-file",
        str(material.licence_path),
        "--licence-trust-store",
        str(material.trust_path),
    ]


@pytest.fixture()
def fake_transport(monkeypatch: pytest.MonkeyPatch) -> TransportState:
    served: TransportState = {"events": [_event(1), _event(2)], "calls": []}

    def fake_network_fetcher(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        **_kwargs: object,
    ) -> EventFetcher:
        served["target"] = {"uri": uri, "local_id": local_id, "token": token, "limit": limit}

        async def fetch(after_seq: int) -> list[StoredEvent]:
            served["calls"].append(after_seq)
            return [e for e in served["events"] if e.seq > after_seq][: limit or 500]

        return fetch

    monkeypatch.setattr(cli, "network_fetcher", fake_network_fetcher)
    return served


def test_sync_run_once_mirrors_and_writes_status(
    tmp_path: Path, fake_transport: TransportState
) -> None:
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
            *_licence_args(tmp_path),
            "--once",
        ]
    )
    assert code == 0
    assert fake_transport["target"] == {
        "uri": "ws://peer:8876",
        "local_id": "fleet-a",
        "token": None,
        "limit": 500,
    }
    status = json.loads((state / "status.json").read_text())
    assert status["local_id"] == "fleet-a"
    assert status["peers"][0]["cursor"] == 2


def test_sync_run_resumes_on_second_invocation(
    tmp_path: Path, fake_transport: TransportState
) -> None:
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
        *_licence_args(tmp_path),
        "--once",
    ]
    assert cli.main(argv) == 0
    fake_transport["events"].append(_event(3))
    fake_transport["calls"].clear()
    assert cli.main(argv) == 0
    assert fake_transport["calls"][0] == 2, "second run must resume past the mirror"
    status = json.loads((state / "status.json").read_text())
    assert status["peers"][0]["cursor"] == 3


def test_status_human_and_json(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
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
            *_licence_args(tmp_path),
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
    assert parsed["peers"][0]["wire_compatibility"] is None


def test_status_without_snapshot_exits_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["sync", "status", "--state-dir", str(tmp_path / "empty")]) == 1
    assert "no status snapshot" in capsys.readouterr().err


def test_invalid_peer_argument_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        cli.main(
            ["sync", "run", "--state-dir", str(tmp_path), "--local-id", "a", "--peer", "no-equals"]
        )


def test_invalid_link_configuration_exits_two(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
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


class _CapturingDaemon(SyncDaemon):
    """Daemon double recording every argument ``_run_daemon`` forwards.

    The signature mirrors :meth:`synapse_fleet.sync_daemon.SyncDaemon.run`
    exactly. Accepting the real keywords rather than a subset is what makes a
    future production signature change fail these tests instead of silently
    passing an unexercised call.
    """

    def __init__(self) -> None:
        self.stop: Callable[[], bool] | None = None
        self.state_dir: str | None = None
        self.sleeper: AsyncSleeper | None = None
        self.observed_export_file: str | None = None
        self.observed_source_id: str | None = None

    async def replay(self) -> None:
        return None

    async def run(
        self,
        *,
        state_dir: str,
        stop: Callable[[], bool],
        sleeper: AsyncSleeper,
        observed_export_file: str | None = None,
        observed_source_id: str | None = None,
    ) -> None:
        self.stop = stop
        self.state_dir = state_dir
        self.sleeper = sleeper
        self.observed_export_file = observed_export_file
        self.observed_source_id = observed_source_id


async def test_run_daemon_registers_signal_handler_that_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    handlers = {}

    class FakeLoop:
        def add_signal_handler(self, signum: int, handler: Callable[[], None]) -> None:
            handlers[signum] = handler

    monkeypatch.setattr(asyncio, "get_running_loop", FakeLoop)
    daemon = _CapturingDaemon()
    await cli._run_daemon(daemon, str(tmp_path), once=False)
    assert daemon.state_dir == str(tmp_path)
    assert daemon.sleeper is asyncio.sleep
    assert daemon.observed_export_file is None
    assert daemon.observed_source_id is None
    assert daemon.stop is not None
    assert daemon.stop() is False
    next(iter(handlers.values()))()
    assert daemon.stop is not None
    assert daemon.stop() is True


async def test_run_daemon_tolerates_loop_without_signal_support(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class FakeLoop:
        def add_signal_handler(self, signum: int, handler: Callable[[], None]) -> None:
            raise NotImplementedError

    monkeypatch.setattr(asyncio, "get_running_loop", FakeLoop)
    daemon = _CapturingDaemon()
    await cli._run_daemon(daemon, str(tmp_path), once=True)
    assert daemon.observed_export_file is None
    assert daemon.observed_source_id is None
    assert daemon.stop is not None
    assert daemon.stop() is True


async def test_run_daemon_forwards_the_studio_export_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class FakeLoop:
        def add_signal_handler(self, signum: int, handler: Callable[[], None]) -> None:
            raise NotImplementedError

    monkeypatch.setattr(asyncio, "get_running_loop", FakeLoop)
    daemon = _CapturingDaemon()
    export_file = tmp_path / "mirror.json"

    await cli._run_daemon(
        daemon,
        str(tmp_path),
        once=True,
        export_file=str(export_file),
        source_id="lab",
    )

    assert daemon.observed_export_file == str(export_file)
    assert daemon.observed_source_id == "lab"
    assert daemon.stop is not None
    assert daemon.stop() is True


def test_doctor_healthy_exits_zero(tmp_path: Path, fake_transport: TransportState) -> None:
    write_status(tmp_path / "state", SyncStatus("fleet-a", time.time(), []))
    fake_transport["events"] = []
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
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


def test_doctor_warns_and_exits_one(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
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


def test_doctor_json_output(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
    write_status(tmp_path / "state", SyncStatus("fleet-a", time.time(), []))
    fake_transport["events"] = []
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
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


def test_doctor_invalid_status_exits_one_without_traceback(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    state.mkdir()
    status_path = state / "status.json"
    status_path.write_text(
        '{"local_id":"fleet-a","written_at":1,"peers":{}}',
        encoding="utf-8",
    )
    status_path.chmod(0o600)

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

    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert captured.err == "error: sync status snapshot has no peer array\n"
    assert "Traceback" not in captured.err


def test_health_command_renders_empty_counts_only_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["health", "--state-dir", str(tmp_path), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["level"] == "green"
    assert report["peer_count"] == 0
    assert report["telemetry"] == "none"


def test_health_command_renders_text_and_bounds_integrity_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["health", "--state-dir", str(tmp_path)]) == 0
    captured = capsys.readouterr()
    assert "fleet health: green" in captured.out
    assert captured.err == ""

    def fail_health(_state_dir: str | Path) -> None:
        raise JournalIntegrityError("injected health refusal")

    monkeypatch.setattr(cli, "build_fleet_health", fail_health)
    assert cli.main(["health", "--state-dir", str(tmp_path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: injected health refusal\n"


def test_main_dispatches_otel_command(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "run_otel_command", lambda _args: 17)

    assert cli.main(["otel", "verify", "--receipt", "missing.json"]) == 17


def test_health_command_configured_readiness_is_counts_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    now = time.time()
    config = tmp_path / "fleet.json"
    config.write_text(
        json.dumps(
            {
                "version": 2,
                "local_id": "secret-local-identity",
                "state_dir": "state",
                "licence_file": "licence.json",
                "licence_trust_store": "licence-trust.json",
                "scheduler": {
                    "max_concurrency": 1,
                    "max_pages": 1,
                    "max_events": 10,
                    "max_peer_seconds": 1.0,
                },
                "peers": [
                    {
                        "id": "secret-peer-name",
                        "uri": "ws://127.0.0.1:8876",
                        "interval": 5.0,
                        "limit": 10,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("secret-peer-name", [_event(1)])
    write_status(
        state,
        SyncStatus(
            local_id="secret-local-identity",
            written_at=now,
            peers=[
                PeerSyncStatus(
                    peer_id="secret-peer-name",
                    cursor=1,
                    caught_up=True,
                    wire_compatibility=WireCompatibility(
                        local_version=2,
                        peer_version=2,
                        effective_version=2,
                        warning=None,
                        observed_at=now,
                    ),
                )
            ],
        ),
    )

    assert cli.main(["health", "--config", str(config), "--json"]) == 0
    encoded = capsys.readouterr().out
    report = json.loads(encoded)
    assert report["level"] == "green"
    assert report["expected_peers"] == 1
    assert "secret-peer-name" not in encoded
    assert "secret-local-identity" not in encoded


def test_health_command_rejects_two_state_sources(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        cli.main(
            [
                "health",
                "--state-dir",
                str(tmp_path / "state"),
                "--config",
                str(tmp_path / "fleet.json"),
            ]
        )


@pytest.mark.parametrize(
    ("extra_args", "expected_options"),
    [
        (["--credentials-dir", "/definitely/missing"], "--credentials-dir"),
        (["--max-status-age", "300"], "--max-status-age"),
        (
            ["--credentials-dir", "/definitely/missing", "--max-status-age", "300"],
            "--credentials-dir, --max-status-age",
        ),
    ],
)
def test_health_state_mode_rejects_configured_readiness_options_before_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    extra_args: list[str],
    expected_options: str,
) -> None:
    def fail_health(_state_dir: str | Path) -> None:
        pytest.fail("state health must not be read after a mode-contract error")

    monkeypatch.setattr(cli, "build_fleet_health", fail_health)

    code = cli.main(["health", "--state-dir", str(tmp_path), "--json", *extra_args])

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert captured.err == (
        "error: health --state-dir does not accept configured-readiness options: "
        f"{expected_options}; use --config\n"
    )


def test_doctor_unreachable_reports_and_exits_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake_network_fetcher(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        **_kwargs: object,
    ) -> EventFetcher:
        async def fetch(after_seq: int) -> list[StoredEvent]:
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


def test_doctor_invalid_link_exits_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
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


def test_sync_run_requires_both_trust_flags_together(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
    code = cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(tmp_path / "s"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            *_licence_args(tmp_path),
            "--once",
            "--trust-config",
            str(tmp_path / "t.json"),
        ]
    )
    assert code == 2
    assert "must be used together" in capsys.readouterr().err


def test_sync_run_with_trust_gate_blocks_an_unpinned_peer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A real authoriser (deny — the peer is not in the store) must stop the
    # poll before the transport is even consulted: the cursor stays at 0.
    import subprocess  # nosec B404

    from synapse_channel.core.federation import FederationPeer, ScopeGrant
    from synapse_channel.core.federation_store import (
        FederationRecord,
        PeerProvenance,
        save_store,
    )

    certfile = tmp_path / "peer.pem"
    key = tmp_path / "peer.key"
    subprocess.run(  # nosec B603 B607
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(certfile),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=hub-b",
        ],
        check=True,
        capture_output=True,
    )
    # Federation store grants a DIFFERENT domain, so the pull is denied.
    peer = FederationPeer(
        domain_id="hub-x",
        namespaces=frozenset({"PROJ"}),
        scope_grants=(ScopeGrant(verb="read", namespace="PROJ"),),
    )
    store = tmp_path / "fed.json"
    save_store(
        store,
        [
            FederationRecord(
                peer=peer, provenance=PeerProvenance(source="t", imported_at=1.0, confirmed_by="op")
            )
        ],
    )
    trust = tmp_path / "trust.json"
    trust.write_text(
        json.dumps(
            {
                "version": 1,
                "peers": {
                    "hub-b": {
                        "domain_id": "hub-b",
                        "namespace": "PROJ",
                        "signing_key_ids": ["key-b"],
                        "certfiles": [str(certfile)],
                    }
                },
            }
        )
    )

    calls = {"n": 0}

    def fake_network_fetcher(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        authoriser: MultiHubAuthoriser | None = None,
        **_kw: object,
    ) -> EventFetcher:
        async def fetch(after_seq: int) -> list[StoredEvent]:
            # Mirror the core transport: consult the authoriser first,
            # deny-closed before any network work.
            if authoriser is not None and not authoriser().allowed:
                raise ConnectionError("multihub pull denied")
            calls["n"] += 1
            return []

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
            "hub-b=ws://peer:8876",
            *_licence_args(tmp_path),
            "--once",
            "--federation-store",
            str(store),
            "--trust-config",
            str(trust),
        ]
    )
    assert code == 0
    status = json.loads((state / "status.json").read_text())
    assert status["peers"][0]["cursor"] == 0
    assert status["peers"][0]["consecutive_failures"] == 1
    assert calls["n"] == 0, "denied poll must not reach the transport body"


def test_observed_renders_mirror_after_a_sync(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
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
            *_licence_args(tmp_path),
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


def test_observed_corrupt_mirror_exits_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    (state / "journal").mkdir(parents=True)
    mirror = state / "journal" / "hub-b.jsonl"
    mirror.write_text("garbage\n")
    mirror.chmod(0o600)
    (state / "cursor").mkdir()
    assert cli.main(["observed", "--state-dir", str(state)]) == 1
    assert "corrupt" in capsys.readouterr().err


def _fed_store(
    tmp_path: Path,
    *,
    pins: tuple[str, ...] = ("sha256:old",),
    keys: tuple[str, ...] = ("k-old",),
    revoked: bool = False,
) -> Path:
    from synapse_channel.core.federation import FederationPeer, ScopeGrant
    from synapse_channel.core.federation_store import (
        FederationRecord,
        PeerProvenance,
        save_store,
    )

    record = FederationRecord(
        peer=FederationPeer(
            domain_id="hub-b",
            namespaces=frozenset({"PROJ"}),
            certificate_pins=frozenset(pins),
            signing_key_ids=frozenset(keys),
            scope_grants=(ScopeGrant(verb="read", namespace="PROJ"),),
            revoked=revoked,
        ),
        provenance=PeerProvenance(source="op", imported_at=1.0, confirmed_by="ops"),
    )
    path = tmp_path / "fed.json"
    save_store(path, [record])
    return path


def test_federation_list_human_and_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    store = _fed_store(tmp_path)
    assert cli.main(["federation", "list", "--federation-store", str(store)]) == 0
    assert "hub-b: pins=1 keys=1" in capsys.readouterr().out

    assert cli.main(["federation", "list", "--federation-store", str(store), "--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed[0]["domain_id"] == "hub-b"
    assert parsed[0]["certificate_pins"] == ["sha256:old"]


def test_federation_list_shows_expiry_days(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import time

    from synapse_channel.core.federation import FederationPeer, ScopeGrant
    from synapse_channel.core.federation_store import (
        FederationRecord,
        PeerProvenance,
        save_store,
    )

    record = FederationRecord(
        peer=FederationPeer(
            domain_id="hub-b",
            namespaces=frozenset({"PROJ"}),
            certificate_pins=frozenset({"sha256:old"}),
            signing_key_ids=frozenset({"k-old"}),
            scope_grants=(ScopeGrant(verb="read", namespace="PROJ"),),
            expires_at=time.time() + 20 * 86400.0,
        ),
        provenance=PeerProvenance(source="op", imported_at=1.0, confirmed_by="ops"),
    )
    store = tmp_path / "fed.json"
    save_store(store, [record])
    assert cli.main(["federation", "list", "--federation-store", str(store)]) == 0
    out = capsys.readouterr().out
    assert "expiry=19" in out or "expiry=20" in out


def test_federation_add_and_remove_pin_by_value(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = _fed_store(tmp_path)
    assert (
        cli.main(
            [
                "federation",
                "add-pin",
                "--federation-store",
                str(store),
                "--domain",
                "hub-b",
                "--pin",
                "sha256:new",
            ]
        )
        == 0
    )
    assert "pins=2" in capsys.readouterr().out
    assert (
        cli.main(
            [
                "federation",
                "remove-pin",
                "--federation-store",
                str(store),
                "--domain",
                "hub-b",
                "--pin",
                "sha256:old",
            ]
        )
        == 0
    )
    assert "pins=1" in capsys.readouterr().out


def test_federation_add_pin_from_certfile(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import subprocess  # nosec B404

    from synapse_channel.core.tls import certificate_sha256_pin

    store = _fed_store(tmp_path)
    cert = tmp_path / "peer.pem"
    key = tmp_path / "peer.key"
    subprocess.run(  # nosec B603 B607
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=hub-b",
        ],
        check=True,
        capture_output=True,
    )
    assert (
        cli.main(
            [
                "federation",
                "add-pin",
                "--federation-store",
                str(store),
                "--domain",
                "hub-b",
                "--certfile",
                str(cert),
            ]
        )
        == 0
    )
    from synapse_channel.core.federation_store import load_store

    assert certificate_sha256_pin(cert) in load_store(store)["hub-b"].peer.certificate_pins


def test_federation_remove_last_pin_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = _fed_store(tmp_path)
    code = cli.main(
        [
            "federation",
            "remove-pin",
            "--federation-store",
            str(store),
            "--domain",
            "hub-b",
            "--pin",
            "sha256:old",
        ]
    )
    assert code == 1
    assert "last certificate pin" in capsys.readouterr().err


def test_federation_key_rotation(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    store = _fed_store(tmp_path)
    assert (
        cli.main(
            [
                "federation",
                "add-key",
                "--federation-store",
                str(store),
                "--domain",
                "hub-b",
                "--key-id",
                "k-new",
            ]
        )
        == 0
    )
    assert "keys=2" in capsys.readouterr().out
    assert (
        cli.main(
            [
                "federation",
                "remove-key",
                "--federation-store",
                str(store),
                "--domain",
                "hub-b",
                "--key-id",
                "k-old",
            ]
        )
        == 0
    )
    assert "keys=1" in capsys.readouterr().out


def test_federation_revoke_and_reinstate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = _fed_store(tmp_path)
    assert (
        cli.main(["federation", "revoke", "--federation-store", str(store), "--domain", "hub-b"])
        == 0
    )
    assert "REVOKED" in capsys.readouterr().out
    assert (
        cli.main(["federation", "reinstate", "--federation-store", str(store), "--domain", "hub-b"])
        == 0
    )
    assert "REVOKED" not in capsys.readouterr().out


def test_federation_absent_domain_exits_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = _fed_store(tmp_path)
    code = cli.main(["federation", "revoke", "--federation-store", str(store), "--domain", "hub-z"])
    assert code == 1
    assert "no peering for domain" in capsys.readouterr().err


def test_multiple_peers_are_followed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fetchers = {}

    def fake_network_fetcher(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        **_kwargs: object,
    ) -> EventFetcher:
        async def fetch(after_seq: int) -> list[StoredEvent]:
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
            *_licence_args(tmp_path, hub_limit=3),
            "--once",
        ]
    )
    assert code == 0
    assert set(fetchers) == {"ws://b:8876", "ws://c:8876"}
    status = json.loads((state / "status.json").read_text())
    assert [p["peer_id"] for p in status["peers"]] == ["hub-b", "hub-c"]


def _pinned_setup(
    tmp_path: Path,
    *,
    expires_at: float | None = None,
    peer_id: str = "hub-b",
    domain_id: str = "hub-b",
) -> tuple[Path, Path, Path]:
    """Build a matching certificate, federation store, and trust config."""
    import subprocess  # nosec B404

    from synapse_channel.core.federation import FederationPeer, ScopeGrant
    from synapse_channel.core.federation_store import (
        FederationRecord,
        PeerProvenance,
        save_store,
    )
    from synapse_channel.core.tls import certificate_sha256_pin

    certfile = tmp_path / "peer.pem"
    key = tmp_path / "peer.key"
    subprocess.run(  # nosec B603 B607
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-keyout",
            str(key),
            "-out",
            str(certfile),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=hub-b",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    pin = certificate_sha256_pin(certfile)
    peer = FederationPeer(
        domain_id=domain_id,
        namespaces=frozenset({"PROJ"}),
        certificate_pins=frozenset({pin}),
        signing_key_ids=frozenset({"key-b"}),
        scope_grants=(ScopeGrant(verb="read", namespace="PROJ"),),
        expires_at=expires_at,
    )
    store = tmp_path / "fed.json"
    save_store(
        store,
        [
            FederationRecord(
                peer=peer,
                provenance=PeerProvenance(source="t", imported_at=1.0, confirmed_by="op"),
            )
        ],
    )
    trust = tmp_path / "trust.json"
    trust.write_text(
        json.dumps(
            {
                "version": 1,
                "peers": {
                    peer_id: {
                        "domain_id": domain_id,
                        "namespace": "PROJ",
                        "signing_key_ids": ["key-b"],
                        "certfiles": [str(certfile)],
                    }
                },
            }
        )
    )
    return certfile, store, trust


async def test_sync_factory_uses_pinned_connector_for_pinned_peer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:

    from synapse_fleet import live_trust_fetcher
    from synapse_fleet.federation_trust import FederationTrust
    from synapse_fleet.pinned_transport import PinnedTransportError
    from synapse_fleet.sync_daemon import PeerLink

    _certfile, store, trust_path = _pinned_setup(tmp_path)
    trust = FederationTrust.load(federation_store=store, trust_config=trust_path)
    captured = {}

    def fake_network_fetcher(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        **kwargs: object,
    ) -> EventFetcher:
        captured.update(kwargs)

        async def fetch(after_seq: int) -> list[StoredEvent]:
            return []

        return fetch

    monkeypatch.setattr(live_trust_fetcher, "network_fetcher", fake_network_fetcher)
    factory = cli._default_fetcher_factory("fleet-a", trust=trust)
    fetcher = factory(PeerLink(peer_id="hub-b", uri="wss://127.0.0.1:8890"))
    await fetcher(0)
    connector = captured["connector"]
    assert callable(connector)
    # The pinned connector is fail-closed: a plaintext URI for a pinned
    # peer must be refused, never silently unprotected.
    with pytest.raises(PinnedTransportError, match="wss://"):
        connector("ws://127.0.0.1:8890")


async def test_sync_factory_denies_epoch_expired_peer_before_transport(tmp_path: Path) -> None:
    import time

    from synapse_channel.core.multihub_transport import MultiHubFetchError

    from synapse_fleet.federation_trust import FederationTrust
    from synapse_fleet.sync_daemon import PeerLink

    _certfile, store, trust_path = _pinned_setup(tmp_path, expires_at=time.time() - 60.0)
    trust = FederationTrust.load(federation_store=store, trust_config=trust_path)
    fetch = cli._default_fetcher_factory("fleet-a", trust=trust)(
        PeerLink(peer_id="hub-b", uri="wss://127.0.0.1:1")
    )

    with pytest.raises(MultiHubFetchError, match="expired_peering"):
        await fetch(0)


def test_sync_factory_keeps_default_connector_without_trust(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from synapse_fleet.sync_daemon import PeerLink

    captured = {}

    def fake_network_fetcher(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        **kwargs: object,
    ) -> EventFetcher:
        captured.update(kwargs)

        async def fetch(after_seq: int) -> list[StoredEvent]:
            return []

        return fetch

    monkeypatch.setattr(cli, "network_fetcher", fake_network_fetcher)
    factory = cli._default_fetcher_factory("fleet-a")
    factory(PeerLink(peer_id="hub-b", uri="ws://peer:8876"))
    assert "connector" not in captured


def test_dispatching_prober_is_none_without_trust() -> None:
    assert cli._trust_dispatching_prober([], {}) is None


async def test_dispatching_prober_routes_pinned_and_default_hosts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from synapse_fleet.federation_trust import FederationTrust
    from synapse_fleet.sync_daemon import PeerLink

    _certfile, store, trust_path = _pinned_setup(tmp_path)
    trust = FederationTrust.load(federation_store=store, trust_config=trust_path)
    calls = []

    def fake_pinned_prober(
        certificate_pem: str,
        *,
        source: str,
        client_certificate_pem: str | None,
        client_key_pem: str | None,
    ) -> TlsProber:
        assert client_certificate_pem is None
        assert client_key_pem is None

        async def probe(host: str, port: int) -> float | None:
            calls.append(("pinned", host, port))
            return 123.0

        return probe

    async def fake_default(host: str, port: int) -> float | None:
        calls.append(("default", host, port))
        return 456.0

    monkeypatch.setattr(cli, "pinned_tls_prober_from_pem", fake_pinned_prober)
    monkeypatch.setattr(cli, "default_tls_prober", fake_default)
    links = [
        PeerLink(peer_id="hub-b", uri="wss://127.0.0.1:8890"),
        PeerLink(peer_id="hub-open", uri="wss://open:8891"),
    ]
    probe = cli._trust_dispatching_prober(links, {"hub-b": trust})
    assert probe is not None
    assert await probe("127.0.0.1", 8890) == 123.0
    assert probe is not None
    assert await probe("other", 9999) == 456.0
    assert calls == [("pinned", "127.0.0.1", 8890), ("default", "other", 9999)]


def test_dispatching_prober_denies_an_unconfigured_link(tmp_path: Path) -> None:
    from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
    from synapse_fleet.sync_daemon import PeerLink

    _certfile, store, trust_path = _pinned_setup(tmp_path)
    trust = FederationTrust.load(federation_store=store, trust_config=trust_path)

    with pytest.raises(FleetTrustError, match="not in the trust config"):
        cli._trust_dispatching_prober(
            [PeerLink(peer_id="hub-x", uri="wss://other:9999")],
            {"hub-x": trust},
        )


async def test_dispatching_prober_skips_a_link_without_hostname(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from synapse_fleet.federation_trust import FederationTrust
    from synapse_fleet.sync_daemon import PeerLink

    _certfile, store, trust_path = _pinned_setup(tmp_path)
    trust = FederationTrust.load(federation_store=store, trust_config=trust_path)

    async def fake_default(host: str, port: int) -> float | None:
        return 456.0

    monkeypatch.setattr(cli, "default_tls_prober", fake_default)
    probe = cli._trust_dispatching_prober(
        [PeerLink(peer_id="hub-b", uri="wss://")], {"hub-b": trust}
    )
    assert probe is not None
    assert await probe("127.0.0.1", 8890) == 456.0


@pytest.mark.parametrize(
    ("flag", "filename"),
    [
        ("--trust-config", "trust.json"),
        ("--federation-store", "federation.json"),
    ],
)
def test_doctor_trust_inputs_must_be_paired(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], flag: str, filename: str
) -> None:
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=wss://127.0.0.1:8890",
            flag,
            str(tmp_path / filename),
        ]
    )
    assert code == 2
    captured = capsys.readouterr()
    assert "--trust-config and --federation-store must be used together" in captured.err
    assert captured.out == ""


def test_doctor_bad_trust_config_exits_two(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _certfile, store, _trust = _pinned_setup(tmp_path)
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=wss://127.0.0.1:8890",
            "--federation-store",
            str(store),
            "--trust-config",
            str(tmp_path / "absent.json"),
        ]
    )
    assert code == 2
    assert "trust config unreadable" in capsys.readouterr().err


def test_doctor_with_trust_probes_the_pinned_peer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake_transport: TransportState
) -> None:
    _certfile, store, trust_path = _pinned_setup(tmp_path)
    probed = []

    def fake_pinned_prober(certificate_pem: str, *, source: str, **identity: object) -> TlsProber:
        assert identity == {"client_certificate_pem": None, "client_key_pem": None}

        async def probe(host: str, port: int) -> float | None:
            probed.append((host, port))
            return 1e12  # far future: no expiry warning

        return probe

    monkeypatch.setattr(cli, "pinned_tls_prober_from_pem", fake_pinned_prober)
    state = tmp_path / "state"
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=wss://127.0.0.1:8890",
            "--federation-store",
            str(store),
            "--trust-config",
            str(trust_path),
        ]
    )
    assert probed == [("127.0.0.1", 8890)]
    assert code in (0, 1)


def test_doctor_maps_fleet_alias_to_federation_domain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fake_transport: TransportState,
    capsys: pytest.CaptureFixture[str],
) -> None:
    write_status(tmp_path / "state", SyncStatus("fleet-a", time.time(), []))
    from synapse_fleet import live_trust_fetcher

    fake_transport["events"] = []
    _certfile, store, trust_path = _pinned_setup(
        tmp_path, peer_id="operator-alias", domain_id="hub-b"
    )

    def fake_pinned_prober(_certificate_pem: str, **_kwargs: object) -> TlsProber:
        async def probe(_host: str, _port: int) -> float | None:
            return 1e12

        return probe

    def fake_pinned_fetcher(_uri: str, **_kwargs: object) -> EventFetcher:
        async def fetch(_after_seq: int) -> list[StoredEvent]:
            return []

        return fetch

    monkeypatch.setattr(cli, "pinned_tls_prober_from_pem", fake_pinned_prober)
    monkeypatch.setattr(live_trust_fetcher, "network_fetcher", fake_pinned_fetcher)
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "operator-alias=wss://127.0.0.1:8890",
            "--federation-store",
            str(store),
            "--trust-config",
            str(trust_path),
            "--json",
        ]
    )
    report = json.loads(capsys.readouterr().out)
    assert code == 0
    assert report["peers"][0]["peering_state"] == "active"


def test_doctor_parser_carries_the_clock_skew_threshold() -> None:
    parser = build_parser()
    args = parser.parse_args(
        ["doctor", "--state-dir", "s", "--local-id", "a", "--peer", "hub-b=ws://peer:8876"]
    )
    assert args.max_clock_skew == 2.0
    tightened = parser.parse_args(
        [
            "doctor",
            "--state-dir",
            "s",
            "--local-id",
            "a",
            "--peer",
            "hub-b=ws://peer:8876",
            "--max-clock-skew",
            "0.5",
        ]
    )
    assert tightened.max_clock_skew == 0.5


@pytest.mark.parametrize("threshold", ["nan", "inf", "-inf", "-0.1"])
def test_doctor_rejects_invalid_clock_skew_before_transport(
    tmp_path: Path,
    fake_transport: TransportState,
    capsys: pytest.CaptureFixture[str],
    threshold: str,
) -> None:
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            f"--max-clock-skew={threshold}",
            "--json",
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert "target" not in fake_transport
    assert captured.out == ""
    assert captured.err == "error: maximum clock skew must be finite and nonnegative\n"


def test_doctor_renders_stored_wire_warning_without_unreachable_label(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
    from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status
    from synapse_fleet.wire_compatibility import WireCompatibility

    fake_transport["events"] = []
    state = tmp_path / "state"
    state.mkdir()
    warning = "peer did not advertise a wire protocol version; using compatibility version 1"
    write_status(
        state,
        SyncStatus(
            local_id="fleet-a",
            written_at=1000.0,
            peers=[
                PeerSyncStatus(
                    peer_id="hub-b",
                    cursor=0,
                    wire_compatibility=WireCompatibility(2, None, 1, warning, 1000.0),
                )
            ],
        ),
    )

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

    out = capsys.readouterr().out
    assert code == 1
    assert "wire=local:2/peer:legacy/effective:1 age=" in out
    assert f"! wire compatibility: {warning}" in out
    assert "UNREACHABLE" not in out


def _doctor_fleet_config(tmp_path: Path, peers: list[tuple[str, str, str | None]]) -> Path:
    entries = []
    for peer_id, uri, token in peers:
        entry = {"id": peer_id, "uri": uri, "interval": 5.0, "limit": 500}
        if token is not None:
            token_path = tmp_path / f"{peer_id}.token"
            token_path.write_text(token, encoding="utf-8")
            token_path.chmod(0o600)
            entry["token_file"] = token_path.name
        entries.append(entry)
    config_path = tmp_path / "fleet.json"
    config_path.write_text(
        json.dumps(
            {
                "version": 2,
                "local_id": "fleet-a",
                "state_dir": str(tmp_path / "state"),
                "licence_file": "licence.json",
                "licence_trust_store": "trust-store",
                "scheduler": {
                    "max_concurrency": 2,
                    "max_pages": 4,
                    "max_events": 100,
                    "max_peer_seconds": 1.0,
                },
                "peers": entries,
            }
        ),
        encoding="utf-8",
    )
    return config_path


def _token_capturing_transport(monkeypatch: pytest.MonkeyPatch) -> dict[str, str | None]:
    seen = {}

    def fake_network_fetcher(
        uri: str,
        *,
        local_id: str,
        token: str | None = None,
        limit: int | None = None,
        **_kwargs: object,
    ) -> EventFetcher:
        seen[uri] = token

        async def fetch(after_seq: int) -> list[StoredEvent]:
            return []

        return fetch

    monkeypatch.setattr(cli, "network_fetcher", fake_network_fetcher)
    return seen


def test_doctor_config_gives_each_peer_its_own_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    write_status(tmp_path / "state", SyncStatus("fleet-a", time.time(), []))
    seen = _token_capturing_transport(monkeypatch)
    config = _doctor_fleet_config(
        tmp_path,
        [
            ("hub-b", "ws://peer-b:8876", "token-b-value"),
            ("hub-c", "ws://peer-c:8876", "token-c-value"),
        ],
    )
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer-b:8876",
            "--peer",
            "hub-c=ws://peer-c:8876",
            "--config",
            str(config),
        ]
    )
    assert code == 0
    assert seen == {
        "ws://peer-b:8876": "token-b-value",
        "ws://peer-c:8876": "token-c-value",
    }
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    ("local_id", "state_suffix", "peers", "message"),
    [
        ("fleet-other", "state", ("hub-b=ws://peer-b:8876",), "local_id disagrees"),
        ("fleet-a", "other-state", ("hub-b=ws://peer-b:8876",), "state_dir disagrees"),
        ("fleet-a", "state", ("hub-b=ws://substituted:8876",), "URI disagrees"),
        ("fleet-a", "state", ("hub-other=ws://peer-b:8876",), "is absent"),
        (
            "fleet-a",
            "state",
            ("hub-b=ws://peer-b:8876", "hub-b=ws://peer-b:8876"),
            "duplicate id",
        ),
    ],
)
def test_doctor_config_refuses_crosswired_runtime_coordinates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    local_id: str,
    state_suffix: str,
    peers: tuple[str, ...],
    message: str,
) -> None:
    seen = _token_capturing_transport(monkeypatch)
    config = _doctor_fleet_config(
        tmp_path,
        [("hub-b", "ws://peer-b:8876", "token-b-value")],
    )

    peer_args = [item for peer in peers for item in ("--peer", peer)]
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / state_suffix),
            "--local-id",
            local_id,
            *peer_args,
            "--config",
            str(config),
        ]
    )

    assert code == 2
    assert seen == {}
    error = capsys.readouterr().err
    assert message in error
    assert "token-b-value" not in error


def test_unconfigured_doctor_refuses_duplicate_peer_ids_before_state_or_transport(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"

    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "duplicate=ws://127.0.0.1:9",
            "--peer",
            "duplicate=ws://127.0.0.1:10",
            "--json",
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert "target" not in fake_transport
    assert not state.exists()
    assert captured.out == ""
    assert captured.err == "error: doctor --peer contains duplicate id 'duplicate'\n"


def test_doctor_uses_each_peers_token_file_and_no_other_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    write_status(tmp_path / "state", SyncStatus("fleet-a", time.time(), []))
    seen = _token_capturing_transport(monkeypatch)
    config = _doctor_fleet_config(
        tmp_path,
        [
            ("hub-b", "ws://peer-b:8876", "token-b-value"),
            ("hub-c", "ws://peer-c:8876", None),
        ],
    )
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer-b:8876",
            "--peer",
            "hub-c=ws://peer-c:8876",
            "--config",
            str(config),
        ]
    )
    assert code == 0
    assert seen == {
        "ws://peer-b:8876": "token-b-value",
        "ws://peer-c:8876": None,
    }
    assert "--token" not in capsys.readouterr().err


def test_doctor_bad_config_exits_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            "--config",
            str(tmp_path / "absent.json"),
        ]
    )
    assert code == 2
    assert "unavailable" in capsys.readouterr().err


def test_doctor_rejects_credentials_directory_without_config_before_diagnosis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def fail_diagnosis(**_kwargs: object) -> None:
        pytest.fail("doctor must not diagnose after a credential-mode error")

    monkeypatch.setattr(cli, "diagnose", fail_diagnosis)

    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://127.0.0.1:9",
            "--credentials-dir",
            "/definitely/missing/credentials",
            "--json",
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert captured.err == "error: doctor --credentials-dir requires --config\n"


def test_doctor_unsafe_token_file_exits_two(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _doctor_fleet_config(tmp_path, [("hub-b", "ws://peer:8876", "token-b-value")])
    (tmp_path / "hub-b.token").chmod(0o644)
    code = cli.main(
        [
            "doctor",
            "--state-dir",
            str(tmp_path / "state"),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            "--config",
            str(config),
        ]
    )
    assert code == 2
    assert "must use mode" in capsys.readouterr().err
