# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real maintenance CLI and TLS hub acceptance
"""Exercise the packaged CLI against a signed licence and live mTLS hub."""

from __future__ import annotations

import asyncio
import json
import shutil
import ssl
import sys
import time
from pathlib import Path

import pytest
from synapse_channel.core.auth import TokenAuthenticator
from synapse_channel.core.hub import SynapseHub
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import EventStore, StoredEvent

from hang_guard import HANG_GUARD_SECONDS
from licence_test_support import write_licence_material
from multihub_serving_test_support import injected_serving_policy, write_multihub_test_material
from synapse_fleet.maintenance_preflight import build_maintenance_preview
from synapse_fleet.peer_journal import PeerJournal


async def _fleet_cli(*args: str) -> tuple[int, str, str]:
    """Run the installed Fleet console entry point as a separate process."""
    executable = Path(sys.executable).with_name("synapse-fleet")
    process = await asyncio.create_subprocess_exec(
        str(executable), *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=HANG_GUARD_SECONDS)
    return process.returncode or 0, stdout.decode(), stderr.decode()


def _configuration(tmp_path: Path, material: object, licence: object, port: int) -> Path:
    """Write the same strict runtime config used by the real sync process."""
    from licence_test_support import LicenceMaterial
    from multihub_serving_test_support import MultiHubTestMaterial

    assert isinstance(material, MultiHubTestMaterial)
    assert isinstance(licence, LicenceMaterial)
    path = tmp_path / "fleet.json"
    path.write_text(
        json.dumps(
            {
                "version": 2,
                "local_id": "fleet-maintenance-test",
                "state_dir": str(tmp_path / "state"),
                "licence_file": str(licence.licence_path),
                "licence_trust_store": str(licence.trust_path),
                "scheduler": {
                    "max_concurrency": 1,
                    "max_pages": 4,
                    "max_events": 100,
                    "max_peer_seconds": 2.0,
                },
                "peers": [
                    {
                        "id": "hub-b",
                        "uri": f"wss://127.0.0.1:{port}",
                        "token_file": str(tmp_path / "peer.token"),
                        "client_certificate_file": str(material.client_certificate),
                        "client_key_file": str(material.client_key),
                        "interval": 60.0,
                        "limit": 10,
                        "trust": {
                            "config": str(material.fleet_trust_config),
                            "federation_store": str(material.fleet_federation_store),
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


@pytest.mark.asyncio
async def test_preview_validates_live_tls_and_rejects_expired_replacement_without_stopping_service(
    tmp_path: Path,
) -> None:
    """Keep a healthy service alive while a bad signed replacement is refused."""
    material = write_multihub_test_material(
        tmp_path, hub_id="hub-b", senders=("fleet-maintenance-test",), validity_days=90
    )
    licence = write_licence_material(
        tmp_path, hub_limit=2, expires_at=int(time.time()) + 90 * 86_400
    )
    token = "PRIVATE-MAINTENANCE-TOKEN"
    token_path = tmp_path / "peer.token"
    token_path.write_text(token, encoding="utf-8")
    token_path.chmod(0o600)
    store = EventStore(tmp_path / "hub.db")
    store.append(
        EventKind.LEDGER_TASK,
        {
            "task_id": "T1",
            "status": "open",
            "title": "test",
            "created_at": 1.0,
            "updated_at": 1.0,
        },
        ts=1.0,
        durable=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(material.server_certificate), str(material.server_key))
    context.load_verify_locations(cafile=str(material.ca_certificate))
    context.verify_mode = ssl.CERT_REQUIRED
    hub = SynapseHub(
        hub_id="hub-b",
        journal=store,
        authenticator=TokenAuthenticator([token]),
        multihub_serving_policy=injected_serving_policy(material),
    )
    hub_task = asyncio.create_task(hub.serve("127.0.0.1", 0, ssl_context=context))
    service: asyncio.subprocess.Process | None = None
    try:
        _host, port = await hub.wait_until_serving(timeout=HANG_GUARD_SECONDS)
        config = _configuration(tmp_path, material, licence, port)
        code, output, error = await _fleet_cli("sync", "run", "--config", str(config), "--once")
        assert (code, error) == (0, ""), output
        state = tmp_path / "state"
        rollback = tmp_path / "rollback"
        shutil.copytree(state, rollback)
        service = await asyncio.create_subprocess_exec(
            sys.executable, "-c", "import time; time.sleep(120)"
        )
        options: tuple[str, ...] = (
            "maintenance",
            "preview",
            "--config",
            str(config),
            "--replacement-config",
            str(config),
            "--rollback-state-dir",
            str(rollback),
            "--service-pid",
            str(service.pid),
            "--json",
        )
        code, output, error = await _fleet_cli(*options)
        assert (code, error) == (0, ""), output
        ready = json.loads(output)
        assert ready["ready_for_operator"] is True
        assert ready["current_cursors"] == {"hub-b": 1}
        assert {item["reason"] for item in ready["findings"]} >= {
            "authenticated_read",
            "rollback_mirror_verified",
            "peer_clock_within_limit",
        }
        code, text_output, error = await _fleet_cli(*options[:-1])
        assert (code, error) == (0, ""), text_output
        assert "maintenance preview: ready replacement=valid" in text_output
        alternate_status = tmp_path / "alternate-status"
        shutil.copytree(rollback, alternate_status)
        changed_status = json.loads((rollback / "status.json").read_text(encoding="utf-8"))
        changed_status["written_at"] += 1
        (alternate_status / "status.json").write_text(json.dumps(changed_status), encoding="utf-8")
        status_result = build_maintenance_preview(
            config, config, alternate_status, report=None, service_pid=service.pid
        )
        status_reasons = {item.reason for item in status_result.findings}
        assert "rollback_status_differs" in status_reasons, ",".join(sorted(status_reasons))
        alternate_cursor = tmp_path / "alternate-cursor"
        shutil.copytree(rollback, alternate_cursor)
        (alternate_cursor / "cursor" / "hub-b.cursor").write_text("0", encoding="ascii")
        cursor_result = build_maintenance_preview(
            config, config, alternate_cursor, report=None, service_pid=service.pid
        )
        assert "rollback_cursor_differs" in {item.reason for item in cursor_result.findings}
        corrupt_cursor = tmp_path / "corrupt-cursor"
        shutil.copytree(rollback, corrupt_cursor)
        (corrupt_cursor / "cursor" / "hub-b.cursor").write_text("invalid", encoding="ascii")
        corrupt_result = build_maintenance_preview(
            config, config, corrupt_cursor, report=None, service_pid=service.pid
        )
        assert "rollback_unverifiable" in {item.reason for item in corrupt_result.findings}
        alternate_peers = tmp_path / "alternate-peers"
        shutil.copytree(rollback, alternate_peers)
        (alternate_peers / "cursor" / "extra.cursor").write_text("0", encoding="ascii")
        peers_result = build_maintenance_preview(
            config, config, alternate_peers, report=None, service_pid=service.pid
        )
        assert "rollback_peers_differ" in {item.reason for item in peers_result.findings}
        alternate_events = tmp_path / "alternate-events"
        changed_journal = PeerJournal(alternate_events)
        original_event = PeerJournal(rollback, create=False).read_events("hub-b")[0]
        changed_journal.append_events(
            "hub-b",
            [
                StoredEvent(
                    original_event.seq,
                    original_event.ts,
                    original_event.kind,
                    original_event.payload | {"title": "altered"},
                )
            ],
        )
        shutil.copy2(rollback / "status.json", alternate_events / "status.json")
        events_result = build_maintenance_preview(
            config, config, alternate_events, report=None, service_pid=service.pid
        )
        assert "rollback_events_differ" in {item.reason for item in events_result.findings}
        baseline = tmp_path / "baseline.json"
        baseline.write_text(output, encoding="utf-8")
        verify_options: tuple[str, ...] = (
            "maintenance",
            "verify",
            "--config",
            str(config),
            "--baseline",
            str(baseline),
            "--rollback-state-dir",
            str(rollback),
            "--service-pid",
            str(service.pid),
            "--json",
        )
        code, output, error = await _fleet_cli(*verify_options)
        assert (code, error) == (1, ""), output
        assert "cursor_not_advanced" in {item["reason"] for item in json.loads(output)["findings"]}
        future = build_maintenance_preview(
            config,
            config,
            rollback,
            report=None,
            service_pid=service.pid,
            clock=lambda: time.time() + 91 * 86_400,
        )
        future_reasons = {item.reason for item in future.findings}
        assert "certificate_expired" in future_reasons
        assert "licence_expired" in future_reasons

        upgrade_dir = tmp_path / "upgrade"
        upgrade_dir.mkdir()
        upgraded_licence = write_licence_material(
            upgrade_dir, hub_limit=2, expires_at=int(time.time()) + 100 * 86_400
        )
        upgrade_config = tmp_path / "upgrade.json"
        upgraded = json.loads(config.read_text(encoding="utf-8"))
        upgraded["licence_file"] = str(upgraded_licence.licence_path)
        upgraded["licence_trust_store"] = str(upgraded_licence.trust_path)
        upgrade_config.write_text(json.dumps(upgraded), encoding="utf-8")
        upgraded_options = list(options)
        upgraded_options[
            upgraded_options.index(str(config), upgraded_options.index("--replacement-config"))
        ] = str(upgrade_config)
        code, output, error = await _fleet_cli(*upgraded_options)
        assert (code, error) == (0, ""), output
        old_service_pid = service.pid
        service.terminate()
        await service.wait()
        service = await asyncio.create_subprocess_exec(
            sys.executable, "-c", "import time; time.sleep(120)"
        )
        store.append(
            EventKind.LEDGER_TASK,
            {
                "task_id": "T2",
                "status": "open",
                "title": "upgrade",
                "created_at": 2.0,
                "updated_at": 2.0,
            },
            ts=2.0,
            durable=True,
        )
        code, output, error = await _fleet_cli(
            "sync", "run", "--config", str(upgrade_config), "--once"
        )
        assert (code, error) == (0, ""), output
        post_upgrade = list(verify_options)
        post_upgrade[post_upgrade.index(str(config), post_upgrade.index("--config"))] = str(
            upgrade_config
        )
        post_upgrade[post_upgrade.index(str(old_service_pid))] = str(service.pid)
        code, output, error = await _fleet_cli(*post_upgrade)
        assert (code, error) == (0, ""), output
        assert json.loads(output)["current_cursors"] == {"hub-b": 2}
        assert json.loads(output)["recovered"] is True
        code, text_output, error = await _fleet_cli(*post_upgrade[:-1])
        assert (code, error) == (0, ""), text_output
        assert "maintenance verify: recovered" in text_output
        ambiguous = [*post_upgrade, "--tunnel-unit", "fleet-tunnel@*.service"]
        code, output, error = await _fleet_cli(*ambiguous)
        assert (code, error) == (1, ""), output
        rejected = json.loads(output)
        assert rejected["recovered"] is False
        tunnel = [item for item in rejected["findings"] if item["check"] == "tunnel"]
        assert [(item["state"], item["reason"]) for item in tunnel] == [
            ("blocked", "invalid_process_reference")
        ]
        rollback_upgrade = tmp_path / "rollback-upgrade"
        shutil.copytree(state, rollback_upgrade)
        rollback_preview = (
            "maintenance",
            "preview",
            "--config",
            str(upgrade_config),
            "--replacement-config",
            str(config),
            "--rollback-state-dir",
            str(rollback_upgrade),
            "--service-pid",
            str(service.pid),
            "--json",
        )
        code, output, error = await _fleet_cli(*rollback_preview)
        assert (code, error) == (0, ""), output
        assert json.loads(output)["ready_for_operator"] is True
        rollback_baseline = tmp_path / "rollback-baseline.json"
        rollback_baseline.write_text(output, encoding="utf-8")
        upgrade_service_pid = service.pid
        service.terminate()
        await service.wait()
        service = await asyncio.create_subprocess_exec(
            sys.executable, "-c", "import time; time.sleep(120)"
        )
        verify_options = tuple(
            str(rollback_baseline)
            if item == str(baseline)
            else str(rollback_upgrade)
            if item == str(rollback)
            else str(service.pid)
            if item == str(old_service_pid)
            else item
            for item in verify_options
        )
        options = tuple(
            str(service.pid) if item == str(old_service_pid) else item for item in options
        )
        assert upgrade_service_pid != service.pid

        # A real post-restart sync can prove recovery without creating a new event.
        code, output, error = await _fleet_cli("sync", "run", "--config", str(config), "--once")
        assert (code, error) == (0, ""), output
        code, output, error = await _fleet_cli(*verify_options)
        assert (code, error) == (0, ""), output
        idle = json.loads(output)
        assert idle["recovered"] is True
        assert idle["current_cursors"] == {"hub-b": 2}
        assert {"cursor_caught_up_idle", "authenticated_read"} <= {
            item["reason"] for item in idle["findings"]
        }

        store.append(
            EventKind.LEDGER_TASK,
            {
                "task_id": "T3",
                "status": "open",
                "title": "rollback",
                "created_at": 3.0,
                "updated_at": 3.0,
            },
            ts=3.0,
            durable=True,
        )
        code, output, error = await _fleet_cli("sync", "run", "--config", str(config), "--once")
        assert (code, error) == (0, ""), output
        code, output, error = await _fleet_cli(*verify_options)
        assert (code, error) == (0, ""), output
        assert json.loads(output)["current_cursors"] == {"hub-b": 3}
        assert service.returncode is None
        current_backup = tmp_path / "rollback-current"
        shutil.copytree(state, current_backup)
        options = tuple(str(current_backup) if item == str(rollback) else item for item in options)
        status_path = rollback_upgrade / "status.json"
        previous_status = status_path.read_bytes()
        status_path.write_text("{}", encoding="utf-8")
        code, output, error = await _fleet_cli(*verify_options)
        assert (code, error) == (1, ""), output
        assert "rollback_changed" in {item["reason"] for item in json.loads(output)["findings"]}
        status_path.write_bytes(previous_status)

        tunnel_options = (*options[:-1], "--tunnel-pid", "999999999", "--json")
        code, output, error = await _fleet_cli(*tunnel_options)
        assert (code, error) == (1, ""), output
        assert "tunnel_disconnected" in {item["reason"] for item in json.loads(output)["findings"]}
        capped_options = list(options)
        capped_options[capped_options.index(str(service.pid))] = "999999999"
        capped_options[-1:-1] = ["--capped-until", str(time.time() - 1)]
        code, output, error = await _fleet_cli(*capped_options)
        assert (code, error) == (1, ""), output
        assert "inactive_capped_test" in {item["reason"] for item in json.loads(output)["findings"]}

        expired_dir = tmp_path / "expired"
        expired_dir.mkdir()
        expired = write_licence_material(
            expired_dir,
            now=int(time.time()) - 86_400,
            expires_at=int(time.time()) - 3_600,
            hub_limit=2,
        )
        replacement = tmp_path / "replacement.json"
        document = json.loads(config.read_text(encoding="utf-8"))
        document["licence_file"] = str(expired.licence_path)
        document["licence_trust_store"] = str(expired.trust_path)
        replacement.write_text(json.dumps(document), encoding="utf-8")
        changed = list(options)
        changed[changed.index(str(config), changed.index("--replacement-config"))] = str(
            replacement
        )
        code, output, error = await _fleet_cli(*changed)
        assert (code, error) == (1, ""), output
        denied = json.loads(output)
        assert denied["replacement_valid"] is False
        assert any(item["reason"] == "licence_expired" for item in denied["findings"])
        assert service.returncode is None
        assert "BEGIN PRIVATE KEY" not in output
        mismatched = tmp_path / "mismatched-key.json"
        wrong_key = json.loads(config.read_text(encoding="utf-8"))
        wrong_key["peers"][0]["client_key_file"] = str(material.server_key)
        mismatched.write_text(json.dumps(wrong_key), encoding="utf-8")
        invalid_key_options = list(options)
        invalid_key_options[
            invalid_key_options.index(
                str(config), invalid_key_options.index("--replacement-config")
            )
        ] = str(mismatched)
        code, output, error = await _fleet_cli(*invalid_key_options)
        assert (code, error) == (1, ""), output
        invalid_key_report = json.loads(output)
        assert invalid_key_report["replacement_valid"] is False
        assert "pinned_trust_invalid" in {item["reason"] for item in invalid_key_report["findings"]}
        assert service.returncode is None
        wrong_scope = tmp_path / "wrong-scope.json"
        wrong_scope_document = json.loads(config.read_text(encoding="utf-8"))
        wrong_scope_document["local_id"] = "another-fleet"
        wrong_scope.write_text(json.dumps(wrong_scope_document), encoding="utf-8")
        wrong_scope_options = list(options)
        wrong_scope_options[
            wrong_scope_options.index(
                str(config), wrong_scope_options.index("--replacement-config")
            )
        ] = str(wrong_scope)
        code, output, error = await _fleet_cli(*wrong_scope_options)
        assert (code, error) == (1, ""), output
        assert "replacement_scope_changed" in {
            item["reason"] for item in json.loads(output)["findings"]
        }
        unpinned_candidate = tmp_path / "unpinned-candidate.json"
        unpinned_document = json.loads(config.read_text(encoding="utf-8"))
        for name in ("trust", "client_certificate_file", "client_key_file", "token_file"):
            unpinned_document["peers"][0].pop(name)
        unpinned_candidate.write_text(json.dumps(unpinned_document), encoding="utf-8")
        unpinned_options = list(options)
        unpinned_options[
            unpinned_options.index(str(config), unpinned_options.index("--replacement-config"))
        ] = str(unpinned_candidate)
        code, output, error = await _fleet_cli(*unpinned_options)
        assert (code, error) == (1, ""), output
        assert json.loads(output)["replacement_valid"] is False
        assert "pinned_trust_missing" in {item["reason"] for item in json.loads(output)["findings"]}
        candidate_token_path = tmp_path / "candidate.token"
        candidate_token_path.write_text("WRONG-CANDIDATE-TOKEN", encoding="utf-8")
        candidate_token_path.chmod(0o600)
        candidate_token = tmp_path / "candidate-token.json"
        candidate_document = json.loads(config.read_text(encoding="utf-8"))
        candidate_document["peers"][0]["token_file"] = str(candidate_token_path)
        candidate_token.write_text(json.dumps(candidate_document), encoding="utf-8")
        candidate_options = list(options)
        candidate_options[
            candidate_options.index(str(config), candidate_options.index("--replacement-config"))
        ] = str(candidate_token)
        code, output, error = await _fleet_cli(*candidate_options)
        assert (code, error) == (1, ""), output
        candidate_report = json.loads(output)
        assert candidate_report["replacement_valid"] is False
        observations = {item["check"]: item["reason"] for item in candidate_report["findings"]}
        assert observations["peer_probe"] == "authenticated_read"
        assert observations["replacement_peer_probe"] == "authentication_failed"
        assert service.returncode is None
        assert "WRONG-CANDIDATE-TOKEN" not in output
        token_path.write_text("WRONG-PRIVATE-TOKEN", encoding="utf-8")
        token_path.chmod(0o600)
        code, output, error = await _fleet_cli(*options)
        assert (code, error) == (1, ""), output
        refused = json.loads(output)
        reasons = {item["reason"] for item in refused["findings"]}
        assert "authentication_failed" in reasons, reasons
        assert "WRONG-PRIVATE-TOKEN" not in output
        missing_baseline = list(verify_options)
        missing_baseline[missing_baseline.index(str(rollback_baseline))] = str(
            tmp_path / "absent.json"
        )
        code, output, error = await _fleet_cli(*missing_baseline)
        assert code == 2
        assert output == ""
        assert "invalid maintenance input" in error
        missing_current = list(options)
        missing_current[missing_current.index(str(config), missing_current.index("--config"))] = (
            str(tmp_path / "absent-current.json")
        )
        code, output, error = await _fleet_cli(*missing_current)
        assert (code, error) == (1, ""), output
        assert "config_invalid" in {item["reason"] for item in json.loads(output)["findings"]}
        bad_trust = tmp_path / "bad-trust.json"
        bad_trust_document = json.loads(config.read_text(encoding="utf-8"))
        bad_trust_document["peers"][0]["trust"]["config"] = str(tmp_path / "absent-trust.json")
        bad_trust.write_text(json.dumps(bad_trust_document), encoding="utf-8")
        broken_current = list(options)
        broken_current[broken_current.index(str(config), broken_current.index("--config"))] = str(
            bad_trust
        )
        code, output, error = await _fleet_cli(*broken_current)
        assert (code, error) == (1, ""), output
        assert "live_probe_unavailable" in {
            item["reason"] for item in json.loads(output)["findings"]
        }
        current_status = state / "status.json"
        good_status = current_status.read_bytes()
        current_status.write_text("{}", encoding="utf-8")
        code, output, error = await _fleet_cli(*verify_options)
        assert (code, error) == (1, ""), output
        assert "retained_state_invalid" in {
            item["reason"] for item in json.loads(output)["findings"]
        }
        corrupt_current = build_maintenance_preview(
            config, config, rollback, report=None, service_pid=service.pid
        )
        assert "retained_state_invalid" in {item.reason for item in corrupt_current.findings}
        current_status.write_bytes(good_status)
        token_path.write_text(token, encoding="utf-8")
        token_path.chmod(0o600)
        store.append(
            EventKind.LEDGER_TASK,
            {
                "task_id": "T4",
                "status": "open",
                "title": "pending",
                "created_at": 4.0,
                "updated_at": 4.0,
            },
            ts=4.0,
            durable=True,
        )
        code, output, error = await _fleet_cli(*options)
        assert (code, error) == (1, ""), output
        assert "replication_lag" in {item["reason"] for item in json.loads(output)["findings"]}
    finally:
        if service is not None and service.returncode is None:
            service.terminate()
            await service.wait()
        hub_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await hub_task
        store.close()
