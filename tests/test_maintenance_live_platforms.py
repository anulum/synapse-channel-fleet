# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual live maintenance readiness parity
"""Qualify real mTLS readiness, lag, corruption and diagnostic replay on both OS."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography import x509
from synapse_channel.core.federation_store import load_store
from synapse_channel.core.journal import EventKind

from cli_offline_runtime_support import document, object_map, receipt
from doctor_live_process_support import PEER_ID, live_diagnostic
from maintenance_live_support import (
    observed_preview,
    observed_report,
    prepare_maintenance,
    preview_args,
    reasons,
    record_hub_closed,
    rollback_copy,
)
from synapse_fleet.journal_atomic import atomic_replace_bytes


async def test_live_maintenance_tracks_actual_readiness_lag_and_drain(tmp_path: Path) -> None:
    """Refuse a real pending event and restore readiness only after actual cursor advance."""
    async with live_diagnostic(tmp_path / "live-lag") as runtime:
        prepare_maintenance(runtime)
        runtime.events.append(
            EventKind.LEDGER_TASK, {"task_id": "maintenance-one", "status": "open"}
        )
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        rollback = rollback_copy(runtime, "rollback-one")
        before = hashlib.sha256(runtime.config.read_bytes()).hexdigest()
        live = await observed_report(runtime)
        assert live.peers[0].reachable and live.peers[0].pending_events == 0
        first = observed_preview(runtime, rollback, live)
        assert first.ready_for_operator and first.replacement_valid
        assert {"authenticated_read", "peer_clock_within_limit", "cursor_caught_up"} <= reasons(
            first
        )
        doc = document(await runtime.invoke(preview_args(runtime.config, rollback), 0))
        assert doc["ready_for_operator"] is True
        runtime.events.append(
            EventKind.LEDGER_TASK, {"task_id": "maintenance-two", "status": "open"}
        )
        lag = await observed_report(runtime)
        assert lag.peers[0].reachable and lag.peers[0].pending_events == 1
        lagged = observed_preview(runtime, rollback, lag)
        assert not lagged.ready_for_operator and "replication_lag" in reasons(lagged)
        doc = document(await runtime.invoke(preview_args(runtime.config, rollback), 1))
        findings = doc["findings"]
        assert isinstance(findings, list)
        assert any(object_map(f)["reason"] == "replication_lag" for f in findings)
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        recovered = rollback_copy(runtime, "rollback-two")
        final = observed_preview(runtime, recovered, await observed_report(runtime))
        assert final.ready_for_operator and dict(final.current_cursors)[PEER_ID] == 2
        doc = document(await runtime.invoke(preview_args(runtime.config, recovered), 0))
        assert doc["ready_for_operator"] is True
        assert hashlib.sha256(runtime.config.read_bytes()).hexdigest() == before
        receipt(
            runtime.root / "lag-observations.json",
            {
                "initial_ready": True,
                "actual_pending_events": 1,
                "lag_denied_readiness": True,
                "recovered_ready": True,
                "recovered_cursor": 2,
                "configuration_unchanged": True,
                "registered_CLI_calls": len(runtime.calls),
            },
        )
    record_hub_closed(runtime)


@pytest.mark.parametrize("state", ["revoked", "expired"])
async def test_live_maintenance_refuses_revoked_or_expired_peering_then_recovers(
    tmp_path: Path, state: str
) -> None:
    """A real inactive federation policy blocks maintenance despite a caught-up mirror.

    Parameters
    ----------
    tmp_path : Path
        Fresh owned mTLS peer, policy and rollback namespace.
    state : str
        Actual policy revocation or expiry applied to this isolated peer.
    """
    async with live_diagnostic(tmp_path / ("live-peering-" + state)) as runtime:
        prepare_maintenance(runtime)
        runtime.events.append(
            EventKind.LEDGER_TASK, {"task_id": "maintenance-peering", "status": "open"}
        )
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        rollback = rollback_copy(runtime, "rollback")
        config_before = runtime.config.read_bytes()
        store = runtime.material.fleet_federation_store
        original = store.read_bytes()
        records = load_store(store)
        record = records[PEER_ID]
        initial = await observed_report(runtime)
        assert initial.peers[0].peering_state == "active" and initial.peers[0].pending_events == 0
        assert observed_preview(runtime, rollback, initial).ready_for_operator
        initial_document = document(await runtime.invoke(preview_args(runtime.config, rollback), 0))
        assert initial_document["ready_for_operator"] is True
        peer = (
            replace(record.peer, revoked=True)
            if state == "revoked"
            else replace(record.peer, expires_at=time.time() - 60)
        )
        policy = object_map(json.loads(original))
        policy["records"] = [replace(record, peer=peer).to_dict()]
        changed = json.dumps(policy, allow_nan=False).encode()
        try:
            atomic_replace_bytes(store, changed, label="owned inactive maintenance peering")
            observed = await observed_report(runtime)
            assert observed.peers[0].peering_state == state
            assert not observed.peers[0].reachable and observed.peers[0].journal_ok
            blocked = observed_preview(runtime, rollback, observed)
            assert not blocked.ready_for_operator and "peering_not_active" in reasons(blocked)
            document_out = document(await runtime.invoke(preview_args(runtime.config, rollback), 1))
            findings = document_out["findings"]
            assert document_out["ready_for_operator"] is False and isinstance(findings, list)
            assert any(object_map(item)["reason"] == "peering_not_active" for item in findings)
            assert store.read_bytes() == changed and runtime.config.read_bytes() == config_before
        finally:
            atomic_replace_bytes(store, original, label="exact owned maintenance peering restore")
        recovered = await observed_report(runtime)
        assert recovered.peers[0].reachable and recovered.peers[0].peering_state == "active"
        assert recovered.peers[0].pending_events == 0
        assert observed_preview(runtime, rollback, recovered).ready_for_operator
        recovered_document = document(
            await runtime.invoke(preview_args(runtime.config, rollback), 0)
        )
        assert recovered_document["ready_for_operator"] is True
        assert store.read_bytes() == original and runtime.config.read_bytes() == config_before
        assert len(runtime.calls) == 4
        receipt(
            runtime.root / "peering-observations.json",
            {
                "actual_peering_state": state,
                "healthy_mirror_preserved": True,
                "inactive_policy_bytes_preserved_during_refusal": True,
                "policy_original_restored": True,
                "configuration_unchanged": True,
                "recovered_ready": True,
                "registered_CLI_calls": len(runtime.calls),
            },
        )
    record_hub_closed(runtime)


async def test_live_maintenance_refuses_actual_corrupt_cursor_then_recovers(tmp_path: Path) -> None:
    """Preserve corrupt evidence during refusal and recover after exact owned byte restoration."""
    async with live_diagnostic(tmp_path / "live-corruption") as runtime:
        prepare_maintenance(runtime)
        runtime.events.append(
            EventKind.LEDGER_TASK, {"task_id": "maintenance-retained", "status": "open"}
        )
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        rollback = rollback_copy(runtime, "rollback")
        cursor = runtime.state / "cursor" / (PEER_ID + ".cursor")
        original = cursor.read_bytes()
        try:
            atomic_replace_bytes(cursor, b"invalid", label="owned corrupt maintenance cursor")
            observed = await observed_report(runtime)
            assert observed.peers[0].reachable and observed.peers[0].journal_ok is False
            refused = observed_preview(runtime, rollback, observed)
            assert not refused.ready_for_operator
            assert {"mirror_corrupt", "retained_state_invalid", "cursor_unverifiable"} <= reasons(
                refused
            )
            doc = document(await runtime.invoke(preview_args(runtime.config, rollback), 1))
            assert doc["ready_for_operator"] is False and cursor.read_bytes() == b"invalid"
            findings = doc["findings"]
            assert isinstance(findings, list)
            assert any(object_map(f)["reason"] == "mirror_corrupt" for f in findings)
        finally:
            atomic_replace_bytes(cursor, original, label="exact owned maintenance cursor restore")
        assert cursor.read_bytes() == original
        restored = observed_preview(runtime, rollback, await observed_report(runtime))
        assert restored.ready_for_operator and dict(restored.current_cursors)[PEER_ID] == 1
        doc = document(await runtime.invoke(preview_args(runtime.config, rollback), 0))
        assert doc["ready_for_operator"] is True
        receipt(
            runtime.root / "corruption-observations.json",
            {
                "actual_mirror_corrupt": True,
                "corrupt_bytes_preserved_during_refusal": True,
                "original_cursor_restored": True,
                "recovered_ready": True,
                "registered_CLI_calls": len(runtime.calls),
            },
        )
    record_hub_closed(runtime)


async def test_live_maintenance_refuses_replayed_incomplete_and_skewed_diagnostics(
    tmp_path: Path,
) -> None:
    """Guard actual reports, explicit corrupted replay input and supported observation clocks."""
    async with live_diagnostic(tmp_path / "live-observation") as runtime:
        prepare_maintenance(runtime)
        runtime.events.append(
            EventKind.LEDGER_TASK, {"task_id": "maintenance-observed", "status": "open"}
        )
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        rollback = rollback_copy(runtime, "rollback")
        report = await observed_report(runtime)
        assert observed_preview(runtime, rollback, report).ready_for_operator
        stale = observed_preview(runtime, rollback, report, observed_at=report.generated_at + 121)
        assert "live_probe_stale_or_wrong_scope" in reasons(stale) and not stale.ready_for_operator
        changed = object_map(json.loads(runtime.config.read_text()))
        changed["local_id"] = "other-maintenance-owner"
        wrong_scope = runtime.root / "wrong-scope.json"
        atomic_replace_bytes(wrong_scope, json.dumps(changed).encode(), label="owned replay scope")
        wrong = observed_preview(runtime, rollback, report, config=wrong_scope)
        assert "live_probe_stale_or_wrong_scope" in reasons(wrong) and not wrong.ready_for_operator
        duplicate = replace(report, peers=[*report.peers, *report.peers])
        duplicated = observed_preview(runtime, rollback, duplicate)
        assert "duplicate_peer_probe" in reasons(duplicated) and not duplicated.ready_for_operator
        assert len(report.peers) == 1
        incomplete = await observed_report(runtime, no_links=True)
        assert incomplete.peers == []
        missing = observed_preview(runtime, rollback, incomplete)
        assert "peer_probe_missing" in reasons(missing) and not missing.ready_for_operator
        skewed = await observed_report(runtime, peer_clock_offset=120)
        skew = skewed.peers[0].clock_skew_seconds
        assert skew is not None and 115 < skew < 125
        skew_preview = observed_preview(runtime, rollback, skewed)
        assert "peer_clock_skew" in reasons(skew_preview) and not skew_preview.ready_for_operator
        certificate = x509.load_pem_x509_certificate(
            runtime.material.server_certificate.read_bytes()
        )
        horizon = certificate.not_valid_after_utc.timestamp() + 86400
        expired = await observed_report(runtime, observed_at=horizon)
        assert expired.peers[0].reachable
        assert expired.peers[0].tls_not_after == certificate.not_valid_after_utc.timestamp()
        future = observed_preview(runtime, rollback, expired, observed_at=horizon)
        assert any(
            f.check == "live_certificate" and f.reason == "certificate_expired"
            for f in future.findings
        )
        assert not future.ready_for_operator
        final = observed_preview(runtime, rollback, await observed_report(runtime))
        assert final.ready_for_operator
        receipt(
            runtime.root / "diagnostic-observations.json",
            {
                "stale_report_refused": True,
                "wrong_scope_refused": True,
                "duplicate_negative_API_input_refused": True,
                "actual_incomplete_report_refused": True,
                "actual_welcome_skew_seconds": skew,
                "public_future_epoch_certificate_refused": True,
                "machine_clock_changed": False,
                "original_report_unchanged": True,
                "final_ready": True,
                "registered_CLI_calls": len(runtime.calls),
            },
        )
    record_hub_closed(runtime)
