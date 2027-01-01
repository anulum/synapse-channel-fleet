# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — counts-only retained-mirror health tests

from __future__ import annotations

import json
from pathlib import Path

import pytest
from synapse_channel.core.fleet_health import build_local_fleet_health
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from multihub_serving_test_support import write_multihub_test_material
from snapshot_support import assert_matches_snapshot
from synapse_fleet.fleet_health import (
    FleetHealthError,
    build_configured_fleet_health,
    build_fleet_health,
    render_fleet_health,
)
from synapse_fleet.journal_public_view import MIRROR_VIEW
from synapse_fleet.peer_journal import JournalIntegrityError, PeerJournal
from synapse_fleet.sync_status import PeerSyncStatus, SyncStatus, write_status
from synapse_fleet.wire_compatibility import WireCompatibility


def _event(seq: int, kind: str, payload: dict[str, object]) -> StoredEvent:
    return StoredEvent(seq=seq, ts=float(seq), kind=kind, payload=payload)


def _write_config(
    tmp_path: Path,
    *,
    peer: dict[str, object] | None = None,
) -> Path:
    document = {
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
            peer
            or {
                "id": "secret-peer-name",
                "uri": "ws://127.0.0.1:8876",
                "interval": 5.0,
                "limit": 10,
            }
        ],
    }
    path = tmp_path / "fleet.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _write_ready_state(tmp_path: Path, *, written_at: float) -> None:
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events(
        "secret-peer-name",
        [_event(1, EventKind.CHAT, {"message": "secret-payload"})],
    )
    write_status(
        state,
        SyncStatus(
            local_id="secret-local-identity",
            written_at=written_at,
            peers=[
                PeerSyncStatus(
                    peer_id="secret-peer-name",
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


def test_empty_retained_fleet_is_green_and_content_minimized(tmp_path: Path) -> None:
    report = build_fleet_health(tmp_path, clock=lambda: 50.0)

    assert report.level == "green"
    assert report.peer_count == 0
    assert report.retained_events == 0
    assert report.to_dict()["telemetry"] == "none"
    assert list(tmp_path.iterdir()) == []


def test_aggregates_core_health_and_unresolved_partition_lifecycle(tmp_path: Path) -> None:
    journal = PeerJournal(tmp_path)
    journal.append_events(
        "secret-peer-name",
        [
            _event(
                1,
                EventKind.CLAIM,
                {
                    "task_id": "secret-task",
                    "owner": "secret-agent",
                    "status": "claimed",
                    "lease_expires_at": 10.0,
                },
            ),
            _event(
                2,
                EventKind.DELIVERY_RECEIPT_IMMEDIATE,
                {"dead_lettered": True, "message": "secret-message"},
            ),
            _event(3, EventKind.MULTIHUB_PARTITION, {"namespace": "secret-namespace"}),
        ],
    )

    report = build_fleet_health(tmp_path, clock=lambda: 50.0)
    encoded = json.dumps(report.to_dict(), sort_keys=True)

    assert report.level == "red"
    assert report.peer_count == 1
    assert report.retained_events == 3
    assert report.expired_claims == 1
    # View public-v3 serves the flag of an immediate receipt, so the mirror counts it.
    assert report.dead_lettered_messages == 1
    assert report.dead_letter_unmeasured_receipts == 0
    assert report.partition_events == 1
    assert report.heal_events == 0
    assert report.active_partitions == 1
    for secret in ("secret-peer-name", "secret-task", "secret-agent", "secret-namespace"):
        assert secret not in encoded


def test_a_mirrored_dead_letter_is_measured_and_moves_the_level(tmp_path: Path) -> None:
    """Under view ``public-v3`` a mirrored immediate receipt keeps its flag and is counted."""
    journal = PeerJournal(tmp_path)
    journal.append_events(
        "peer",
        [_event(1, EventKind.DELIVERY_RECEIPT_IMMEDIATE, {"dead_lettered": True})],
    )

    report = build_fleet_health(tmp_path, clock=lambda: 50.0)

    assert MIRROR_VIEW == "public-v3"
    assert report.level == "amber"
    assert report.dead_lettered_messages == 1
    assert report.dead_letter_unmeasured_receipts == 0
    assert report.retained_events == 1


@pytest.mark.parametrize("flag", [None, "true", 1])
def test_a_receipt_without_a_bool_flag_is_unmeasured_and_never_moves_the_level(
    tmp_path: Path, flag: object
) -> None:
    """A receipt stored under ``public-v2``, or with a malformed flag, is not a measurement."""
    payload: dict[str, object] = {"message_seq": 1}
    if flag is not None:
        payload["dead_lettered"] = flag
    journal = PeerJournal(tmp_path)
    journal.append_events(
        "peer",
        [
            _event(1, EventKind.DELIVERY_RECEIPT_IMMEDIATE, payload),
            _event(2, EventKind.DELIVERY_RECEIPT_IMMEDIATE, {"dead_lettered": False}),
        ],
    )

    report = build_fleet_health(tmp_path, clock=lambda: 50.0)

    assert report.level == "green"
    assert report.dead_lettered_messages == 0
    assert report.dead_letter_unmeasured_receipts == 1
    assert report.to_dict()["dead_letter_unmeasured_receipts"] == 1
    assert report.to_dict()["policy_version"] == 2
    assert "policy=2 " in render_fleet_health(report)
    assert "unmeasured_dead_letters=1 " in render_fleet_health(report)


def test_mirrored_contention_survives_the_public_view_and_is_amber(tmp_path: Path) -> None:
    """Two live claims on one path in one worktree stay visible through the view."""
    journal = PeerJournal(tmp_path)
    claim = {"status": "claimed", "lease_expires_at": 500.0, "worktree": "main"}
    journal.append_events(
        "peer",
        [
            _event(
                1,
                EventKind.CLAIM,
                {
                    **claim,
                    "task_id": "a",
                    "owner": "agent-a",
                    "paths": ["src/x.py"],
                    "quota_principal": "secret-principal",
                },
            ),
            _event(
                2,
                EventKind.CLAIM,
                {
                    **claim,
                    "task_id": "b",
                    "owner": "agent-b",
                    "paths": ["src/x.py"],
                    "via_peer": "secret-forwarder",
                },
            ),
        ],
    )

    report = build_fleet_health(tmp_path, clock=lambda: 50.0)

    assert report.contention_pairs == 1
    assert report.expired_claims == 0
    assert report.level == "amber"


def test_a_dead_letter_on_a_hubs_own_rows_is_amber() -> None:
    """Core's health over a hub's own, unviewed rows still counts the dead letter."""
    report = build_local_fleet_health(
        [_event(1, EventKind.DELIVERY_RECEIPT_IMMEDIATE, {"dead_lettered": True})],
        generated_at=50.0,
    )

    assert report.level == "amber"
    assert report.dead_lettered_messages == 1


def test_valid_heal_clears_active_partition_but_preserves_history_counts(tmp_path: Path) -> None:
    journal = PeerJournal(tmp_path)
    journal.append_events(
        "peer",
        [
            _event(1, EventKind.MULTIHUB_PARTITION, {"namespace": "PROJECT"}),
            _event(
                2,
                EventKind.MULTIHUB_HEAL,
                {"namespace": "PROJECT", "observation_refreshed": True},
            ),
        ],
    )

    report = build_fleet_health(tmp_path, clock=lambda: 50.0)

    assert report.level == "green"
    assert (report.partition_events, report.heal_events, report.active_partitions) == (1, 1, 0)
    text = render_fleet_health(report)
    assert "partitions=1 heals=1 active_partitions=0" in text
    assert_matches_snapshot("fleet-health-healed-partition", text)


def test_unproven_heal_does_not_clear_partition(tmp_path: Path) -> None:
    journal = PeerJournal(tmp_path)
    journal.append_events(
        "peer",
        [
            _event(1, EventKind.MULTIHUB_PARTITION, {"namespace": "PROJECT"}),
            _event(2, EventKind.MULTIHUB_HEAL, {"namespace": "PROJECT"}),
        ],
    )

    report = build_fleet_health(tmp_path, clock=lambda: 50.0)

    assert report.active_partitions == 1
    assert report.level == "red"


def test_partition_without_namespace_counts_history_without_false_active_state(
    tmp_path: Path,
) -> None:
    journal = PeerJournal(tmp_path)
    journal.append_events("peer", [_event(1, EventKind.MULTIHUB_PARTITION, {})])

    report = build_fleet_health(tmp_path, clock=lambda: 50.0)

    assert report.partition_events == 1
    assert report.active_partitions == 0
    assert report.level == "green"


def test_corrupt_mirror_refuses_health_instead_of_partial_projection(tmp_path: Path) -> None:
    journal = PeerJournal(tmp_path)
    journal.append_events("peer", [_event(1, EventKind.CLAIM, {"task_id": "t"})])
    (tmp_path / "journal" / "peer.jsonl").write_text("not-json\n", encoding="utf-8")

    with pytest.raises(JournalIntegrityError):
        build_fleet_health(tmp_path, clock=lambda: 50.0)


def test_configured_readiness_is_green_and_counts_only(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    _write_ready_state(tmp_path, written_at=100.0)

    report = build_configured_fleet_health(
        config,
        max_status_age=30.0,
        clock=lambda: 105.0,
    )
    encoded = json.dumps(report.to_dict(), sort_keys=True)

    assert report.level == "green"
    assert report.expected_peers == 1
    assert report.missing_peer_journals == 0
    assert report.status_present is True
    assert report.status_age_seconds == 5.0
    assert report.unpinned_peers == 1
    assert report.invalid_peer_inputs == 0
    for secret in ("secret-peer-name", "secret-local-identity", "secret-payload"):
        assert secret not in encoded


def test_configured_readiness_accepts_a_durably_observed_empty_peer(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    state = tmp_path / "state"
    PeerJournal(state).append_events("secret-peer-name", [])
    write_status(
        state,
        SyncStatus(
            local_id="secret-local-identity",
            written_at=100.0,
            peers=[
                PeerSyncStatus(
                    peer_id="secret-peer-name",
                    cursor=0,
                    last_success_at=100.0,
                    next_attempt_at=105.0,
                    caught_up=True,
                    wire_compatibility=WireCompatibility(
                        local_version=2,
                        peer_version=2,
                        effective_version=2,
                        warning=None,
                        observed_at=100.0,
                    ),
                )
            ],
        ),
    )

    report = build_configured_fleet_health(config, clock=lambda: 105.0)

    assert report.level == "green"
    assert report.peer_count == 1
    assert report.retained_events == 0
    assert report.missing_peer_journals == 0
    assert report.status_present is True


def test_configured_readiness_is_red_when_expected_evidence_is_absent(tmp_path: Path) -> None:
    config = _write_config(tmp_path)

    report = build_configured_fleet_health(config, clock=lambda: 105.0)

    assert report.level == "red"
    assert report.expected_peers == 1
    assert report.missing_peer_journals == 1
    assert report.status_present is False
    assert report.missing_status_peers == 1
    assert report.uncaught_up_peers == 1
    assert report.wire_unobserved_peers == 1
    assert not (tmp_path / "state").exists()


def test_configured_readiness_counts_stale_failing_incomplete_wire_warning(
    tmp_path: Path,
) -> None:
    config = _write_config(tmp_path)
    state = tmp_path / "state"
    PeerJournal(state).append_events(
        "secret-peer-name",
        [_event(1, EventKind.CHAT, {"message": "secret-payload"})],
    )
    write_status(
        state,
        SyncStatus(
            local_id="wrong-secret-local-identity",
            written_at=50.0,
            peers=[
                PeerSyncStatus(
                    peer_id="secret-peer-name",
                    cursor=1,
                    consecutive_failures=2,
                    last_error="secret failure detail",
                    caught_up=False,
                    wire_compatibility=WireCompatibility(
                        local_version=2,
                        peer_version=1,
                        effective_version=1,
                        warning="secret compatibility detail",
                        observed_at=50.0,
                    ),
                )
            ],
        ),
    )

    report = build_configured_fleet_health(
        config,
        max_status_age=30.0,
        clock=lambda: 105.0,
    )
    encoded = json.dumps(report.to_dict(), sort_keys=True)

    assert report.level == "red"
    assert report.stale_status is True
    assert report.failing_status_peers == 1
    assert report.uncaught_up_peers == 1
    assert report.wire_warning_peers == 1
    assert report.local_identity_mismatch is True
    for secret in (
        "secret-peer-name",
        "wrong-secret-local-identity",
        "secret failure detail",
        "secret compatibility detail",
    ):
        assert secret not in encoded


def test_configured_readiness_rejects_symlinked_status(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    target = tmp_path / "secret-status.json"
    target.write_text("{}", encoding="utf-8")
    (state / "status.json").symlink_to(target)

    with pytest.raises(FleetHealthError, match="status snapshot is invalid"):
        build_configured_fleet_health(config, clock=lambda: 105.0)


def test_configured_readiness_rejects_duplicate_status_fields(tmp_path: Path) -> None:
    config = _write_config(tmp_path)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    status_path = state / "status.json"
    status_path.write_text(
        '{"local_id":"a","local_id":"b","written_at":100,"peers":[]}',
        encoding="utf-8",
    )
    status_path.chmod(0o600)

    with pytest.raises(FleetHealthError, match="duplicate field"):
        build_configured_fleet_health(config, clock=lambda: 105.0)


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ("[]", "must be an object"),
        ('{"local_id":1,"written_at":100,"peers":[]}', "identity or peer array"),
        ('{"local_id":"a","written_at":NaN,"peers":[]}', "non-finite"),
        ('{"local_id":"a","written_at":true,"peers":[]}', "written_at must be finite"),
        (
            '{"local_id":"a","written_at":1' + "0" * 400 + ',"peers":[]}',
            "written_at must be finite",
        ),
        ('{"local_id":"a","written_at":100,"peers":[null]}', "entry 0 must be an object"),
        (
            '{"local_id":"a","written_at":100,"peers":[{"peer_id":"",'
            '"consecutive_failures":0,"last_error":null,"caught_up":true}]}',
            "invalid peer id",
        ),
        (
            '{"local_id":"a","written_at":100,"peers":['
            '{"peer_id":"p","consecutive_failures":0,"last_error":null,"caught_up":true},'
            '{"peer_id":"p","consecutive_failures":0,"last_error":null,"caught_up":true}]}',
            "names one peer twice",
        ),
        (
            '{"local_id":"a","written_at":100,"peers":[{"peer_id":"p",'
            '"consecutive_failures":true,"last_error":null,"caught_up":true}]}',
            "invalid failure count",
        ),
        (
            '{"local_id":"a","written_at":100,"peers":[{"peer_id":"p",'
            '"consecutive_failures":0,"last_error":7,"caught_up":true}]}',
            "invalid last error",
        ),
        (
            '{"local_id":"a","written_at":100,"peers":[{"peer_id":"p",'
            '"consecutive_failures":0,"last_error":null,"caught_up":"yes"}]}',
            "invalid caught-up state",
        ),
    ],
)
def test_configured_readiness_refuses_malformed_status_schema(
    tmp_path: Path,
    raw: str,
    message: str,
) -> None:
    config = _write_config(tmp_path)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    status_path = state / "status.json"
    status_path.write_text(raw, encoding="utf-8")
    status_path.chmod(0o600)

    with pytest.raises(FleetHealthError, match=message):
        build_configured_fleet_health(config, clock=lambda: 105.0)


@pytest.mark.parametrize("max_status_age", [0.0, -1.0, float("inf"), float("nan")])
def test_configured_readiness_refuses_invalid_status_age(
    tmp_path: Path,
    max_status_age: float,
) -> None:
    config = _write_config(tmp_path)

    with pytest.raises(FleetHealthError, match="positive and finite"):
        build_configured_fleet_health(config, max_status_age=max_status_age)


def test_configured_readiness_accepts_complete_pinned_peer_inputs(tmp_path: Path) -> None:
    material = write_multihub_test_material(
        tmp_path,
        hub_id="secret-peer-name",
        senders=("secret-local-identity",),
    )
    config = _write_config(
        tmp_path,
        peer={
            "id": "secret-peer-name",
            "uri": "wss://127.0.0.1:8876",
            "client_certificate_file": str(material.client_certificate),
            "client_key_file": str(material.client_key),
            "interval": 5.0,
            "limit": 10,
            "trust": {
                "config": str(material.fleet_trust_config),
                "federation_store": str(material.fleet_federation_store),
            },
        },
    )
    _write_ready_state(tmp_path, written_at=100.0)

    report = build_configured_fleet_health(config, clock=lambda: 105.0)

    assert report.level == "green"
    assert report.unpinned_peers == 0
    assert report.invalid_peer_inputs == 0


def test_configured_readiness_counts_invalid_token_without_disclosing_it(tmp_path: Path) -> None:
    config = _write_config(
        tmp_path,
        peer={
            "id": "secret-peer-name",
            "uri": "ws://127.0.0.1:8876",
            "interval": 5.0,
            "limit": 10,
            "token_file": "missing-secret-token",
        },
    )
    _write_ready_state(tmp_path, written_at=100.0)

    report = build_configured_fleet_health(config, clock=lambda: 105.0)
    encoded = json.dumps(report.to_dict(), sort_keys=True)

    assert report.level == "red"
    assert report.invalid_peer_inputs == 1
    assert "missing-secret-token" not in encoded
