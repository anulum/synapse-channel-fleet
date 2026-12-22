# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual live diagnostic workflow parity
"""Exercise real pinned mTLS peer reads, daemon status and cursor lag on both OS."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest
from synapse_channel.core.federation_store import load_store, save_store
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_follower import EventFetcher
from synapse_channel.core.persistence import EventStore

from cli_offline_runtime_support import object_map
from doctor_live_process_support import (
    LOCAL_ID,
    PEER_ID,
    await_hub_ready,
    executable_for_prefix,
    live_diagnostic,
    peer_finding,
    terminate_expired_child,
)
from hang_guard import HANG_GUARD_SECONDS
from multihub_serving_test_support import write_multihub_test_material
from synapse_fleet.doctor import diagnose
from synapse_fleet.federation_trust import FederationTrust
from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_retention_plan import PrunePlan, write_prune_plan
from synapse_fleet.journal_segments import MANIFEST_FILE_NAME
from synapse_fleet.live_trust_fetcher import LiveTrustFetcher
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.pinned_transport import pinned_tls_prober_from_pem
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.sync_status import read_status


async def test_live_doctor_reports_invalid_retained_peer_namespace(tmp_path: Path) -> None:
    """Invalid retained names produce a bounded diagnosis and leave all evidence intact."""
    async with live_diagnostic(tmp_path / "invalid-peer-namespace") as runtime:
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        atomic_replace_bytes(
            runtime.state / "cursor" / "-invalid.cursor", b"0", label="owned invalid peer leaf"
        )
        before = {p: p.read_bytes() for p in runtime.state.rglob("*") if p.is_file()}
        report, peer = peer_finding(await runtime.invoke([*runtime.doctor_args(), "--json"], 1))
        assert report["healthy"] is False and peer["journal_ok"] is False
        assert peer["reachable"] is True
        warnings = peer["warnings"]
        assert isinstance(warnings, list) and "local mirror corrupt" in warnings
        assert "-invalid" not in json.dumps(report)
        with pytest.raises(
            JournalIntegrityError, match="retained peer inventory has an invalid identifier"
        ):
            PeerJournal(runtime.state, create=False).inspect_readonly_many((PEER_ID,))
        assert {p: p.read_bytes() for p in runtime.state.rglob("*") if p.is_file()} == before


@pytest.mark.parametrize(
    "layout", ["missing", "empty", "status-only", "cursor-only", "journal-only", "full"]
)
async def test_live_doctor_preserves_uninitialised_mirror(tmp_path: Path, layout: str) -> None:
    """Both diagnostic entry points observe empty layouts without creating journal state."""
    async with live_diagnostic(tmp_path / ("uninitialised-" + layout)) as runtime:
        if layout != "missing":
            ensure_owner_directory(runtime.state, label="owned diagnostic state")
        if layout == "status-only":
            await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
            original_state = runtime.root / "retained-status-origin"
            runtime.state.rename(original_state)
            ensure_owner_directory(runtime.state, label="owned status-only state")
            atomic_replace_bytes(
                runtime.state / "status.json",
                (original_state / "status.json").read_bytes(),
                label="owned genuine daemon status",
            )
        elif layout in {"cursor-only", "journal-only"}:
            ensure_owner_directory(
                runtime.state / layout.removesuffix("-only"), label="owned empty layout"
            )
        elif layout == "full":
            PeerJournal(runtime.state)
        before = {
            str(path.relative_to(runtime.state)): path.read_bytes() if path.is_file() else None
            for path in runtime.state.rglob("*")
        }
        material = runtime.material
        trust = FederationTrust.load(
            federation_store=material.fleet_federation_store,
            trust_config=material.fleet_trust_config,
            client_certificate_file=material.client_certificate,
            client_key_file=material.client_key,
        )

        def fetcher(link: PeerLink) -> EventFetcher:
            """Read the actual peer using the current pinned TLS trust material."""
            return LiveTrustFetcher(link=link, local_id=LOCAL_ID, token_source=None, trust=trust)

        report = await diagnose(
            local_id=LOCAL_ID,
            links=[PeerLink(peer_id=PEER_ID, uri=runtime.uri, batch_limit=100)],
            state_dir=runtime.state,
            fetcher_factory=fetcher,
            tls_prober=pinned_tls_prober_from_pem(
                material.server_certificate.read_text(),
                source="owned diagnostic pin",
                client_certificate_pem=material.client_certificate.read_bytes(),
                client_key_pem=material.client_key.read_bytes(),
            ),
        )
        assert report.peers[0].journal_ok is True
        assert report.peers[0].cursor == 0 and report.peers[0].reachable is True
        assert "local mirror corrupt" not in report.peers[0].warnings
        _, peer = peer_finding(
            await runtime.invoke(
                [*runtime.doctor_args(), "--json"], 0 if layout == "status-only" else 1
            )
        )
        assert peer["journal_ok"] is True and peer["cursor"] == 0
        warnings = peer["warnings"]
        assert isinstance(warnings, list)
        assert peer["reachable"] is True and "local mirror corrupt" not in warnings
        after = {
            str(path.relative_to(runtime.state)): path.read_bytes() if path.is_file() else None
            for path in runtime.state.rglob("*")
        }
        assert before == after and runtime.state.exists() is (layout != "missing")


async def test_live_doctor_qualifies_actual_sync_and_status_age(tmp_path: Path) -> None:
    """Require actual TLS/wire/backlog observations and distinguish stale or future status."""
    async with live_diagnostic(tmp_path / "live-status") as runtime:
        args = runtime.doctor_args()
        report, peer = peer_finding(await runtime.invoke([*args, "--json"], 1))
        assert report["status_warnings"] == ["daemon status missing"]
        assert peer["reachable"] is True and peer["error"] is None
        assert peer["pending_events"] == 0 and peer["clock_skew_seconds"] is not None
        assert peer["tls_not_after"] is not None and peer["wire_compatibility"] is not None
        assert peer["forward_backlog_state"] == "reported" and peer["forward_backlog"] == {}
        assert peer["warnings"] == []
        assert peer["peering_state"] == "active"
        assert not runtime.state.exists()
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        report, peer = peer_finding(await runtime.invoke([*args, "--json"], 0))
        assert report["healthy"] is True and report["status_warnings"] == []
        rendered = await runtime.invoke(args, 0)
        assert "healthy: True" in str(rendered["stdout"]) and "rtt=" in str(rendered["stdout"])
        assert "forward backlog:" in str(rendered["stdout"])
        snapshot = read_status(runtime.state)
        assert snapshot is not None
        original = dict(snapshot)
        for timestamp, expected in [
            (time.time() - 600, "daemon status stale"),
            (time.time() + 300, "daemon status timestamp is in the future"),
        ]:
            snapshot["written_at"] = timestamp
            atomic_replace_bytes(
                runtime.state / "status.json",
                json.dumps(snapshot).encode(),
                label="owned diagnostic timestamp",
            )
            report, peer = peer_finding(await runtime.invoke([*args, "--json"], 1))
            warnings = report["status_warnings"]
            assert isinstance(warnings, list) and any(str(w).startswith(expected) for w in warnings)
            assert peer["reachable"] is True
        snapshot = original
        snapshot["local_id"] = "different-owner"
        atomic_replace_bytes(
            runtime.state / "status.json",
            json.dumps(snapshot).encode(),
            label="owned diagnostic identity mismatch",
        )
        report, _ = peer_finding(await runtime.invoke([*args, "--json"], 1))
        warnings = report["status_warnings"]
        assert isinstance(warnings, list)
        assert "daemon status local_id disagrees with diagnosis" in warnings
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        report, _ = peer_finding(await runtime.invoke([*args, "--json"], 0))
        assert report["healthy"] is True
        assert len(runtime.calls) == 9


async def test_live_doctor_reports_real_bounded_lag_then_recovers(tmp_path: Path) -> None:
    """Read actual served events, cap lag at 100 and become healthy after a real drain."""
    async with live_diagnostic(tmp_path / "live-lag") as runtime:
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        last = 0
        for index in range(2):
            last = runtime.events.append(
                EventKind.LEDGER_TASK,
                {
                    "task_id": f"live-{index}",
                    "project": "SYNAPSE-CHANNEL",
                    "sender": "SYNAPSE-CHANNEL/fixture-owner",
                    "status": "open",
                },
            )
        report, peer = peer_finding(await runtime.invoke([*runtime.doctor_args(), "--json"], 1))
        assert peer["reachable"] is True and peer["pending_events"] == 2
        warnings = peer["warnings"]
        assert isinstance(warnings, list) and "cursor lag 2 events" in warnings
        for index in range(2, 100):
            last = runtime.events.append(
                EventKind.LEDGER_TASK,
                {
                    "task_id": f"live-{index}",
                    "project": "SYNAPSE-CHANNEL",
                    "sender": "SYNAPSE-CHANNEL/fixture-owner",
                    "status": "open",
                },
            )
        report, peer = peer_finding(await runtime.invoke([*runtime.doctor_args(), "--json"], 1))
        warnings = peer["warnings"]
        assert isinstance(warnings, list)
        assert peer["pending_events"] == 100 and "cursor lag at least 100 events" in warnings
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        assert PeerJournal(runtime.state).cursor(PEER_ID) >= last
        report, peer = peer_finding(await runtime.invoke([*runtime.doctor_args(), "--json"], 0))
        assert report["healthy"] is True and peer["pending_events"] == 0
        assert peer["warnings"] == [] and report["local_id"] == LOCAL_ID
        wire = object_map(peer["wire_compatibility"])
        assert wire["warning"] is None
        assert wire["effective_version"] == wire["local_version"] == wire["peer_version"]
        assert len(runtime.calls) == 5


async def test_live_doctor_preserves_pending_prune_and_retained_bytes(tmp_path: Path) -> None:
    """Report interrupted maintenance through real CLI without completing or deleting it."""
    async with live_diagnostic(tmp_path / "pending-prune") as runtime:
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        runtime.events.append(
            EventKind.LEDGER_TASK,
            {
                "task_id": "pending-prune-observation",
                "project": "SYNAPSE-CHANNEL",
                "sender": "SYNAPSE-CHANNEL/fixture-owner",
                "status": "open",
            },
        )
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        journal = PeerJournal(runtime.state, create=False)
        snapshot = journal.seal_active(PEER_ID, force=True)
        target, removed = snapshot.manifest.prune_through(snapshot.manifest.head_chain_sha256)
        assert removed
        directory = runtime.state / "journal" / "segments" / PEER_ID
        plan = PrunePlan.create(
            peer_id=PEER_ID,
            source_manifest=(directory / MANIFEST_FILE_NAME).read_bytes(),
            target_manifest=target.to_bytes(),
            filenames=tuple(record.filename for record in removed),
        )
        intent = write_prune_plan(directory, plan)
        original = {
            str(path.relative_to(runtime.state)): path.read_bytes()
            for path in runtime.state.rglob("*")
            if path.is_file()
        }
        report, peer = peer_finding(await runtime.invoke([*runtime.doctor_args(), "--json"], 1))
        assert peer["journal_ok"] is False
        warnings = peer["warnings"]
        assert isinstance(warnings, list) and "local mirror corrupt" in warnings
        assert report["healthy"] is False and intent.exists()
        after = {
            str(path.relative_to(runtime.state)): path.read_bytes()
            for path in runtime.state.rglob("*")
            if path.is_file()
        }
        assert after == original


async def test_live_doctor_classifies_current_peering_policy(tmp_path: Path) -> None:
    """Keep real trust gates closed on expiry/revocation and report missing diagnostic aliases."""
    async with live_diagnostic(tmp_path / "live-peering") as runtime:
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        material = runtime.material
        original_certificate = material.server_certificate.read_bytes()
        with pytest.raises(FileExistsError, match="owned multihub fixture already exists"):
            write_multihub_test_material(runtime.root, hub_id=PEER_ID, senders=(LOCAL_ID,))
        assert material.server_certificate.read_bytes() == original_certificate
        trust = FederationTrust.load(
            federation_store=material.fleet_federation_store,
            trust_config=material.fleet_trust_config,
            client_certificate_file=material.client_certificate,
            client_key_file=material.client_key,
        )

        def fetcher(link: PeerLink) -> EventFetcher:
            """Use the actual generation-aware TLS transport and its preconnect policy gate."""
            return LiveTrustFetcher(link=link, local_id=LOCAL_ID, token_source=None, trust=trust)

        prober = pinned_tls_prober_from_pem(
            material.server_certificate.read_text(),
            source="owned live doctor pin",
            client_certificate_pem=material.client_certificate.read_bytes(),
            client_key_pem=material.client_key.read_bytes(),
        )
        original = load_store(material.fleet_federation_store)[PEER_ID]
        for state in ("active", "expired", "revoked", "unknown-peer"):
            peer = (
                replace(original.peer, expires_at=time.time() - 60)
                if state == "expired"
                else original.peer
            )
            if state == "revoked":
                peer = replace(peer, revoked=True)
            save_store(material.fleet_federation_store, [replace(original, peer=peer)])
            atomic_replace_bytes(
                material.fleet_federation_store,
                material.fleet_federation_store.read_bytes(),
                label="owned diagnostic peering policy",
            )
            report = await diagnose(
                local_id=LOCAL_ID,
                links=[PeerLink(peer_id=PEER_ID, uri=runtime.uri, batch_limit=100)],
                state_dir=runtime.state,
                fetcher_factory=fetcher,
                federation_store=material.fleet_federation_store,
                peer_domain_ids={} if state == "unknown-peer" else None,
                tls_prober=prober,
            )
            finding = report.peers[0]
            assert finding.peering_state == state
            assert finding.reachable is (state in {"active", "unknown-peer"})
            if state != "active":
                assert "peering " + state in finding.warnings
            if state in {"expired", "revoked"}:
                assert finding.error == "Peer probe failed."


async def test_live_doctor_measures_exchange_deadline_from_hub_contact(
    tmp_path: Path,
) -> None:
    """Measure the live exchange budget from TLS contact while exposing refusals and hangs."""
    async with live_diagnostic(tmp_path / "deadline-boundary") as runtime:
        # Local CLI refusal exits immediately before contacting the hub (zero retry).
        refused = await runtime.invoke(["doctor", "--max-status-age", "-1"], 2)
        assert refused["exit_code"] == 2 and refused["deadline_exceeded"] is False

        host_port = runtime.uri.removeprefix("wss://")
        host, port_text = host_port.split(":", 1)
        ca_path = str(runtime.material.server_certificate)
        cert_path = str(runtime.material.client_certificate)
        key_path = str(runtime.material.client_key)

        # The start takes longer than exchange_deadline and the call still succeeds,
        # because exchange_deadline starts only when the hub observes TLS contact.
        # The exchange itself, up to the child's exit, gets what this host may need.
        exchange_deadline = HANG_GUARD_SECONDS / 30
        cold_script = (
            "import socket, ssl, sys, time\n"
            "time.sleep(float(sys.argv[6]))\n"
            "ctx = ssl.create_default_context(cafile=sys.argv[3])\n"
            "ctx.load_cert_chain(sys.argv[4], sys.argv[5])\n"
            "with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5) as raw:\n"
            "    with ctx.wrap_socket(raw, server_hostname=sys.argv[1]):\n"
            "        pass\n"
        )
        cold = await runtime.invoke(
            [],
            0,
            command=[
                sys.executable,
                "-c",
                cold_script,
                host,
                port_text,
                ca_path,
                cert_path,
                key_path,
                str(1.25 * exchange_deadline),
            ],
            startup_timeout=HANG_GUARD_SECONDS,
            exchange_deadline=exchange_deadline,
        )
        assert cold["exit_code"] == 0 and cold["deadline_exceeded"] is False

        # Post-contact hang exceeds exchange_deadline and is terminated cleanly.
        post_hang_script = (
            "import socket, ssl, sys, time\n"
            "ctx = ssl.create_default_context(cafile=sys.argv[3])\n"
            "ctx.load_cert_chain(sys.argv[4], sys.argv[5])\n"
            "with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5) as raw:\n"
            "    with ctx.wrap_socket(raw, server_hostname=sys.argv[1]):\n"
            "        time.sleep(5)\n"
        )
        with pytest.raises(AssertionError, match="deadline_exceeded"):
            await runtime.invoke(
                [],
                0,
                command=[
                    sys.executable,
                    "-c",
                    post_hang_script,
                    host,
                    port_text,
                    ca_path,
                    cert_path,
                    key_path,
                ],
                startup_timeout=HANG_GUARD_SECONDS,
                exchange_deadline=0.10,
            )
        assert runtime.calls[-1]["deadline_exceeded"] is True

        # Pre-contact hang exceeds startup_timeout and is terminated cleanly.
        with pytest.raises(AssertionError, match="deadline_exceeded"):
            await runtime.invoke(
                [],
                0,
                command=[sys.executable, "-c", "import time; time.sleep(5)"],
                startup_timeout=0.10,
                exchange_deadline=5.0,
            )
        assert runtime.calls[-1]["deadline_exceeded"] is True


async def test_live_doctor_readiness_and_termination_helpers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Expose early server stops without retry and cover POSIX/NT child termination."""
    assert executable_for_prefix(tmp_path, "posix") == tmp_path / "bin/synapse-fleet"
    assert executable_for_prefix(tmp_path, "nt") == tmp_path / "Scripts/synapse-fleet.exe"

    events = EventStore(":memory:")
    try:
        hub = SynapseHub(hub_id="early-stop", journal=events)

        async def _stop_immediately() -> None:
            return None

        stopped_task = asyncio.create_task(_stop_immediately())
        with pytest.raises(AssertionError, match="stopped before readiness"):
            await await_hub_ready(hub, stopped_task, startup_timeout=5.0)
    finally:
        events.close()

    exited = await asyncio.create_subprocess_exec(sys.executable, "-c", "raise SystemExit(0)")
    await exited.wait()
    terminate_expired_child(exited, os_name="posix")

    sleeper = await asyncio.create_subprocess_exec(
        sys.executable, "-c", "import time; time.sleep(5)"
    )
    observed_commands: list[list[str]] = []

    def _fake_taskkill(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        observed_commands.append(cmd)
        sleeper.kill()
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("doctor_live_process_support.subprocess.run", _fake_taskkill)
    terminate_expired_child(sleeper, os_name="nt")
    await sleeper.wait()
    assert observed_commands == [["taskkill.exe", "/PID", str(sleeper.pid), "/T", "/F"]]
