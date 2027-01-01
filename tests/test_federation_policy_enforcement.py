# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — systemic federation-store policy enforcement tests
"""Verify every pinned peer consumer enforces federation-store revocation, expiry, and namespace."""

from __future__ import annotations

import json
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from synapse_channel.core.federation_store import load_store, save_store
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_claim_transport import ClaimForwardError
from synapse_channel.core.multihub_claim_wire import ClaimForwardRequest, ClaimForwardResult
from synapse_channel.core.persistence import StoredEvent

from hang_guard import HANG_GUARD_SECONDS
from licence_test_support import write_licence_material
from synapse_fleet import (
    attachment_cli,
    claim_forward_cli,
    cli,
    fleet_health,
    forward_backlog_probes,
    maintenance_material,
    peer_transport_selection,
    spend_client_config,
)
from synapse_fleet.claim_forward_transport import PeerClaimTransport
from synapse_fleet.claim_forwarding import ResilientClaimForwarder, RetryPolicy
from synapse_fleet.federation_trust import FederationTrust, FleetTrustError
from synapse_fleet.fleet_config import FleetConfig, HealthProbeConfig, PeerConfig, load_fleet_config
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.sync_daemon import PeerLink
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status
from synapse_fleet.wire_compatibility import WireCompatibility
from trust_test_support import (
    DOMAIN,
    NAMESPACE,
    NOW,
    make_certificate,
    make_federation_store,
    write_trust_file,
)


def _mutate_store(store: Path, mode: str, *, now: float) -> str:
    """Rewrite the single federation record into a revoked, expired, or wrong-namespace state."""
    record = load_store(store)[DOMAIN]
    if mode == "revoked":
        mutated = replace(record, peer=replace(record.peer, revoked=True))
        expected = "revoked_peering"
    elif mode == "expired":
        mutated = replace(record, peer=replace(record.peer, expires_at=now))
        expected = "expired_peering"
    elif mode == "wrong_namespace":
        mutated = replace(record, peer=replace(record.peer, namespaces=frozenset({"OTHER"})))
        expected = "namespace_not_granted"
    else:
        raise AssertionError(f"unexpected mutation mode {mode!r}")
    save_store(store, [mutated])
    return expected


def _write_pinned_fleet_config(
    tmp_path: Path,
    *,
    peer_id: str = "hub-b",
    certfile: Path,
    store: Path,
    trust_cfg: Path,
    with_health: bool = True,
) -> Path:
    """Write a complete version-2 Fleet JSON configuration for one pinned peer."""
    licence = write_licence_material(tmp_path, hub_limit=2)
    peer_entry: dict[str, object] = {
        "id": peer_id,
        "uri": "wss://127.0.0.1:8876",
        "interval": 1.0,
        "limit": 10,
        "trust": {
            "config": str(trust_cfg),
            "federation_store": str(store),
        },
    }
    if with_health:
        peer_entry["health"] = {}
    document = {
        "version": 2,
        "local_id": "edge-hub",
        "state_dir": str(tmp_path / "state"),
        "licence_file": str(licence.licence_path),
        "licence_trust_store": str(licence.trust_path),
        "scheduler": {
            "max_concurrency": 1,
            "max_pages": 1,
            "max_events": 10,
            "max_peer_seconds": 1.0,
        },
        "peers": [peer_entry],
    }
    config_path = tmp_path / "fleet.json"
    config_path.write_text(json.dumps(document), encoding="utf-8")
    return config_path


def _write_green_state(tmp_path: Path, *, peer_id: str, written_at: float) -> None:
    """Populate a valid retained journal and fresh daemon status snapshot."""
    state = tmp_path / "state"
    PeerJournal(state).append_events(
        peer_id,
        [StoredEvent(seq=1, ts=written_at, kind=EventKind.CHAT, payload={"message": "ok"})],
    )
    write_status(
        state,
        SyncStatus(
            local_id="edge-hub",
            written_at=written_at,
            peers=[
                PeerSyncStatus(
                    peer_id=peer_id,
                    cursor=1,
                    last_success_at=written_at,
                    next_attempt_at=written_at + 5.0,
                    caught_up=True,
                    wire_compatibility=WireCompatibility(
                        local_version=2,
                        peer_version=2,
                        effective_version=2,
                        warning=None,
                        observed_at=written_at,
                    ),
                )
            ],
        ),
    )


def _peer_config(
    certfile: Path, store: Path, trust_cfg: Path, *, peer_id: str = "hub-b"
) -> PeerConfig:
    """Construct one pinned ``PeerConfig`` without loading a full JSON file."""
    return PeerConfig(
        peer_id=peer_id,
        uri="wss://127.0.0.1:8876",
        interval=1.0,
        limit=10,
        token_file=None,
        trust_config=trust_cfg,
        federation_store=store,
        client_certificate_file=None,
        client_key_file=None,
        health=HealthProbeConfig(token_file=None),
    )


def _rotate_pinned_cert(
    tmp_path: Path, store: Path, trust_cfg: Path, *, peer_id: str = "hub-b"
) -> Path:
    """Replace the pinned server certificate in both trust config and federation store."""
    rotated = make_certificate(tmp_path, "rotated")
    refreshed = tmp_path / "rotated-store"
    refreshed.mkdir(exist_ok=True)
    new_store = make_federation_store(refreshed, rotated)
    store.write_bytes(new_store.read_bytes())
    document = json.loads(trust_cfg.read_text(encoding="utf-8"))
    document["peers"][peer_id]["certfiles"] = [str(rotated)]
    trust_cfg.write_text(json.dumps(document), encoding="utf-8")
    return rotated


@pytest.mark.parametrize("mode", ["revoked", "expired", "wrong_namespace"])
def test_authorised_snapshot_refuses_inactive_or_unauthorised_peering(
    tmp_path: Path, mode: str
) -> None:
    """Core federation-store revocation, expiry, and namespace denials fail closed."""
    certfile = make_certificate(tmp_path)
    store = make_federation_store(tmp_path, certfile)
    trust_cfg = write_trust_file(tmp_path, certfile, peer_id="hub-b")
    trust = FederationTrust.load(federation_store=store, trust_config=trust_cfg)

    snapshot = trust.authorised_snapshot_for("hub-b", now=NOW)
    assert snapshot.require_authorised(now=NOW).allowed is True

    expected_reason = _mutate_store(store, mode, now=NOW)
    with pytest.raises(FleetTrustError, match=expected_reason):
        trust.authorised_snapshot_for("hub-b", now=NOW)
    if mode == "expired":
        assert trust.authorised_snapshot_for("hub-b", now=NOW - 0.1).peer.domain_id == DOMAIN


@pytest.mark.parametrize("bad_now", [float("nan"), float("inf"), -float("inf"), True, 10**400])
def test_require_authorised_refuses_nonfinite_or_boolean_clock(
    tmp_path: Path, bad_now: float
) -> None:
    """Reject non-finite or boolean timestamps before consulting federation policy."""
    certfile = make_certificate(tmp_path)
    store = make_federation_store(tmp_path, certfile)
    trust_cfg = write_trust_file(tmp_path, certfile, peer_id="hub-b")
    trust = FederationTrust.load(federation_store=store, trust_config=trust_cfg)

    with pytest.raises(FleetTrustError, match="authorisation clock must be finite"):
        trust.authorised_snapshot_for("hub-b", clock=lambda: bad_now)


@pytest.mark.parametrize("mode", ["revoked", "expired", "wrong_namespace"])
def test_claim_forward_cli_refuses_inactive_federation_store_peer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    """``forward claim`` exits 2 before contacting a revoked, expired, or denied peer."""
    certfile = make_certificate(tmp_path)
    store = make_federation_store(tmp_path, certfile)
    trust_cfg = write_trust_file(tmp_path, certfile, peer_id="hub-b")
    expected_reason = _mutate_store(store, mode, now=time.time() - 60.0)
    config_path = _write_pinned_fleet_config(
        tmp_path, certfile=certfile, store=store, trust_cfg=trust_cfg
    )
    claim_path = tmp_path / "claim.json"
    claim_path.write_text(json.dumps({"note": "op", "ttl": 60}), encoding="utf-8")

    code = cli.main(
        [
            "forward",
            "claim",
            "--config",
            str(config_path),
            "--peer",
            "hub-b",
            "--namespace",
            NAMESPACE,
            "--claimant",
            "alice",
            "--task-id",
            "t1",
            "--claim-file",
            str(claim_path),
        ]
    )
    err = capsys.readouterr().err
    assert code == 2
    assert expected_reason in err
    assert not (tmp_path / "state/claim-forward-status.json").exists()


async def test_claim_forward_rechecks_live_policy_and_rotation_between_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mid-retry revocation fails closed without retrying; cert rotation rebuilds connector."""
    certfile = make_certificate(tmp_path)
    store = make_federation_store(tmp_path, certfile)
    trust_cfg = write_trust_file(tmp_path, certfile, peer_id="hub-b")
    peer = _peer_config(certfile, store, trust_cfg)
    connectors_seen: list[object] = []

    async def fake_forward(request: ClaimForwardRequest, **kwargs: Any) -> ClaimForwardResult:
        connectors_seen.append(kwargs["connector"])
        if len(connectors_seen) == 1:
            _rotate_pinned_cert(tmp_path, store, trust_cfg)
            raise ClaimForwardError("transient")
        if len(connectors_seen) == 2:
            _mutate_store(store, "revoked", now=NOW)
            raise ClaimForwardError("transient-again")
        raise AssertionError("must not reach attempt 3 after revocation")

    monkeypatch.setattr(claim_forward_cli, "forward_claim", fake_forward)
    core_forward = claim_forward_cli._core_forward_for_peer(peer, clock=lambda: NOW)
    transport = PeerClaimTransport(
        peer_id="hub-b",
        uri=peer.uri,
        local_id="edge-hub",
        core_forward=core_forward,
    )
    forwarder = ResilientClaimForwarder(
        forward=transport,
        policy=RetryPolicy(attempts=3, initial_backoff=0.001),
        expected_owner_hub_id="hub-b",
    )
    request = ClaimForwardRequest(
        namespace=NAMESPACE, claimant="alice", task_id="t1", claim={"task_id": "t1"}
    )

    with pytest.raises(FleetTrustError, match="revoked_peering"):
        await forwarder.forward_claim(request)
    assert len(connectors_seen) == 2
    assert connectors_seen[0] is not connectors_seen[1]


@pytest.mark.parametrize("mode", ["revoked", "expired", "wrong_namespace"])
def test_spend_cli_refuses_inactive_federation_store_peer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    """``spend status`` exits 2 before connecting when federation policy denies the peer."""
    certfile = make_certificate(tmp_path)
    store = make_federation_store(tmp_path, certfile)
    trust_cfg = write_trust_file(tmp_path, certfile, peer_id="hub-b")
    expected_reason = _mutate_store(store, mode, now=time.time() - 60.0)
    config_path = _write_pinned_fleet_config(
        tmp_path, certfile=certfile, store=store, trust_cfg=trust_cfg
    )
    config = load_fleet_config(config_path)
    with pytest.raises(FleetTrustError, match=expected_reason):
        spend_client_config._connector(config.peers[0], clock=lambda: time.time())

    code = cli.main(
        [
            "spend",
            "status",
            "--config",
            str(config_path),
            "--peer",
            "hub-b",
            "--pool",
            "pool-a",
        ]
    )
    err = capsys.readouterr().err
    assert code == 2
    assert expected_reason in err


async def test_spend_connector_rechecks_live_policy_and_rotation_per_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Spend connector rebuilds on rotation and fails closed on live revocation."""
    certfile = make_certificate(tmp_path)
    store = make_federation_store(tmp_path, certfile)
    trust_cfg = write_trust_file(tmp_path, certfile, peer_id="hub-b")
    peer = _peer_config(certfile, store, trust_cfg)
    pems_seen: list[str] = []

    def fake_pinned_connector(certificate_pem: str, **_kwargs: Any) -> Any:
        @asynccontextmanager
        async def connect(_uri: str) -> AsyncIterator[str]:
            pems_seen.append(certificate_pem)
            yield certificate_pem

        return connect

    monkeypatch.setattr(spend_client_config, "pinned_connector_from_pem", fake_pinned_connector)
    connector = spend_client_config._connector(peer, clock=lambda: NOW)
    assert connector is not None

    async with connector(peer.uri) as first_pem:
        assert first_pem
    _rotate_pinned_cert(tmp_path, store, trust_cfg)
    async with connector(peer.uri) as second_pem:
        assert second_pem != first_pem
    assert len(pems_seen) == 2

    _mutate_store(store, "revoked", now=NOW)
    with pytest.raises(FleetTrustError, match="revoked_peering"):
        async with connector(peer.uri):
            raise AssertionError("revoked peer must not connect")
    assert len(pems_seen) == 2


@pytest.mark.parametrize("mode", ["revoked", "expired", "wrong_namespace"])
def test_attachment_cli_refuses_inactive_federation_store_peer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    """``attachment fetch`` exits 2 before transfer when federation policy denies the peer."""
    certfile = make_certificate(tmp_path)
    store = make_federation_store(tmp_path, certfile)
    trust_cfg = write_trust_file(tmp_path, certfile, peer_id="hub-b")
    expected_reason = _mutate_store(store, mode, now=time.time() - 60.0)
    config_path = _write_pinned_fleet_config(
        tmp_path, certfile=certfile, store=store, trust_cfg=trust_cfg
    )
    config = load_fleet_config(config_path)

    with pytest.raises(FleetTrustError, match=expected_reason):
        attachment_cli.peer_reader(config, config.peers[0], timeout=5.0, clock=lambda: time.time())

    code = cli.main(
        [
            "attachment",
            "fetch",
            "--config",
            str(config_path),
            "--peer",
            "hub-b",
            "--scope",
            NAMESPACE,
            "--digest",
            "a" * 64,
            "--out",
            str(tmp_path / "object.bin"),
        ]
    )
    err = capsys.readouterr().err
    assert code == 2
    assert expected_reason in err


async def test_attachment_peer_reader_rechecks_live_policy_and_rotation_per_chunk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Attachment reader rebuilds SSL context on rotation and halts mid-transfer on revocation."""
    certfile = make_certificate(tmp_path)
    store = make_federation_store(tmp_path, certfile)
    trust_cfg = write_trust_file(tmp_path, certfile, peer_id="hub-b")
    config_path = _write_pinned_fleet_config(
        tmp_path, certfile=certfile, store=store, trust_cfg=trust_cfg
    )
    config: FleetConfig = load_fleet_config(config_path)
    peer = config.peers[0]
    contexts_seen: list[object] = []

    async def fake_request_attachment(action: str, **kwargs: Any) -> dict[str, Any]:
        contexts_seen.append(kwargs["ssl_context"])
        return {"ok": True, "action": action}

    monkeypatch.setattr(attachment_cli, "request_attachment", fake_request_attachment)
    reader = attachment_cli.peer_reader(config, peer, timeout=HANG_GUARD_SECONDS, clock=lambda: NOW)

    await reader("head", scope=NAMESPACE, digest="a" * 64, offset=None)
    _rotate_pinned_cert(tmp_path, store, trust_cfg)
    await reader("chunk", scope=NAMESPACE, digest="a" * 64, offset=0)
    assert len(contexts_seen) == 2
    assert contexts_seen[0] is not contexts_seen[1]

    _mutate_store(store, "revoked", now=NOW)
    with pytest.raises(FleetTrustError, match="revoked_peering"):
        await reader("chunk", scope=NAMESPACE, digest="a" * 64, offset=32)
    assert len(contexts_seen) == 2


@pytest.mark.parametrize("mode", ["revoked", "expired", "wrong_namespace"])
async def test_forward_backlog_probes_refuse_inactive_peer_without_contact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """Backlog probe helper and prober refuse revoked, expired, or denied peers before HTTP."""
    certfile = make_certificate(tmp_path)
    store = make_federation_store(tmp_path, certfile)
    trust_cfg = write_trust_file(tmp_path, certfile, peer_id="hub-b")
    config_path = _write_pinned_fleet_config(
        tmp_path, certfile=certfile, store=store, trust_cfg=trust_cfg, with_health=True
    )
    config = load_fleet_config(config_path)
    trust = FederationTrust.load(federation_store=store, trust_config=trust_cfg)
    probe_calls: list[object] = []

    def fake_backlog_prober(_uri: str, *, token_source: object, ssl_context: object) -> Any:
        del token_source

        async def _run() -> tuple[object, ...]:
            probe_calls.append(ssl_context)
            return ()

        return _run

    monkeypatch.setattr(forward_backlog_probes, "forward_backlog_prober", fake_backlog_prober)
    probers = forward_backlog_probes.configured_backlog_probers(
        config, {"hub-b"}, {"hub-b": trust}, clock=lambda: NOW
    )
    expected_reason = _mutate_store(store, mode, now=NOW)

    with pytest.raises(FleetTrustError, match=expected_reason):
        await probers["hub-b"]()
    assert probe_calls == []

    _rotate_pinned_cert(tmp_path, store, trust_cfg)
    assert await probers["hub-b"]() == ()
    assert len(probe_calls) == 1


@pytest.mark.parametrize("mode", ["revoked", "expired", "wrong_namespace"])
async def test_trust_dispatching_tls_prober_refuses_inactive_peer_before_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """Doctor's pinned TLS prober enforces live federation policy before opening a socket."""
    certfile = make_certificate(tmp_path)
    store = make_federation_store(tmp_path, certfile)
    trust_cfg = write_trust_file(tmp_path, certfile, peer_id="hub-b")
    trust = FederationTrust.load(federation_store=store, trust_config=trust_cfg)
    sockets_opened: list[str] = []
    default_probes: list[tuple[str, int]] = []

    def fake_tls_prober(certificate_pem: str, **_kwargs: Any) -> Any:
        async def _probe(host: str, port: int) -> float:
            del host, port
            sockets_opened.append(certificate_pem)
            return NOW + 1000.0

        return _probe

    async def fake_default_prober(host: str, port: int) -> float:
        default_probes.append((host, port))
        return NOW + 500.0

    monkeypatch.setattr(peer_transport_selection, "pinned_tls_prober_from_pem", fake_tls_prober)
    monkeypatch.setattr(peer_transport_selection, "default_tls_prober", fake_default_prober)
    prober = peer_transport_selection.trust_dispatching_prober(
        [
            PeerLink(peer_id="hub-b", uri="wss://127.0.0.1:8890"),
            PeerLink(peer_id="hub-untrusted", uri="wss://127.0.0.1:8891"),
        ],
        {"hub-b": trust},
        clock=lambda: NOW,
    )
    assert prober is not None
    assert await prober("127.0.0.1", 8891) == NOW + 500.0
    assert default_probes == [("127.0.0.1", 8891)]
    expected_reason = _mutate_store(store, mode, now=NOW)

    with pytest.raises(FleetTrustError, match=expected_reason):
        await prober("127.0.0.1", 8890)
    assert sockets_opened == []

    _rotate_pinned_cert(tmp_path, store, trust_cfg)
    assert await prober("127.0.0.1", 8890) == NOW + 1000.0
    assert len(sockets_opened) == 1


@pytest.mark.parametrize("mode", ["revoked", "expired", "wrong_namespace"])
def test_configured_fleet_health_marks_inactive_federation_peer_invalid_and_red(
    tmp_path: Path, mode: str
) -> None:
    """Configured readiness reports red and counts invalid inputs on inactive peering."""
    certfile = make_certificate(tmp_path)
    store = make_federation_store(tmp_path, certfile)
    trust_cfg = write_trust_file(tmp_path, certfile, peer_id="hub-b")
    config_path = _write_pinned_fleet_config(
        tmp_path, certfile=certfile, store=store, trust_cfg=trust_cfg
    )
    _write_green_state(tmp_path, peer_id="hub-b", written_at=NOW)

    healthy = fleet_health.build_configured_fleet_health(config_path, clock=lambda: NOW + 5.0)
    assert healthy.level == "green"
    assert healthy.invalid_peer_inputs == 0

    _mutate_store(store, mode, now=NOW + 5.0)
    degraded = fleet_health.build_configured_fleet_health(config_path, clock=lambda: NOW + 5.0)
    assert degraded.level == "red"
    assert degraded.invalid_peer_inputs == 1
    assert "hub-b" not in json.dumps(degraded.to_dict(), sort_keys=True)


@pytest.mark.parametrize("mode", ["revoked", "expired", "wrong_namespace"])
def test_maintenance_material_blocks_inactive_federation_store_peer(
    tmp_path: Path, mode: str
) -> None:
    """Maintenance material checks block revoked, expired, or denied peers."""
    certfile = make_certificate(tmp_path)
    store = make_federation_store(tmp_path, certfile)
    trust_cfg = write_trust_file(tmp_path, certfile, peer_id="hub-b")
    peer = _peer_config(certfile, store, trust_cfg)
    now = time.time()

    valid_findings = maintenance_material._peer_material_findings(peer, now, label="current")
    assert any(
        item.check == "current_trust" and item.state == "ok" and item.reason == "pinned_trust_valid"
        for item in valid_findings
    )

    _mutate_store(store, mode, now=now)
    blocked_findings = maintenance_material._peer_material_findings(peer, now, label="current")
    assert any(
        item.check == "current_trust"
        and item.state == "blocked"
        and item.reason == "pinned_trust_invalid"
        for item in blocked_findings
    )
    assert not any(item.reason == "pinned_trust_valid" for item in blocked_findings)
    if mode == "expired":
        far_future = now + 365 * 86_400
        future_findings = maintenance_material._peer_material_findings(
            peer, far_future, label="current"
        )
        future_reasons = {item.reason for item in future_findings}
        assert "certificate_expired" in future_reasons
        assert "pinned_trust_invalid" in future_reasons
