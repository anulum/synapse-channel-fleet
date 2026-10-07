# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real OTel journal refusal parity
"""Exercise public snapshot validation against actual protected files on both hosts."""

from __future__ import annotations

from pathlib import Path

import pytest

from cli_offline_runtime_support import object_map
from otel_platform_fixture_support import (
    denied_status_reads,
    journal_evidence,
    publish_status,
    status_document,
    status_peers,
)
from otel_test_support import HUB_A, HUB_B, NOW, federated_logs, write_federated_state
from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_retention import prune_before_checkpoint
from synapse_fleet.otel_journal import MAX_STATUS_BYTES, load_federated_journal


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("local_id", "", "local_id"),
        ("local_id", 1, "local_id"),
        ("written_at", True, "finite number"),
        ("written_at", float("nan"), "finite number"),
        ("written_at", float("inf"), "finite number"),
        pytest.param("written_at", 10**400, "finite number", id="unrepresentable-written-at"),
        ("written_at", NOW + 1, "future"),
        ("written_at", NOW - 301, "stale"),
        ("peers", {}, "peers must be a list"),
        ("peers", ["not-an-object"], "peer row"),
    ],
)
def test_public_snapshot_refuses_invalid_envelope_and_restores(
    tmp_path: Path, field: str, value: object, message: str
) -> None:
    """Reject real malformed envelope evidence and recover the original snapshot."""
    state = tmp_path / "envelope"
    write_federated_state(state)
    original = (state / "status.json").read_bytes()
    document = status_document(state)
    document[field] = value
    publish_status(state, document)
    try:
        with pytest.raises(JournalIntegrityError, match=message):
            load_federated_journal(state, clock=lambda: NOW)
    finally:
        atomic_replace_bytes(state / "status.json", original, label="restored OTel status")
    assert load_federated_journal(state, clock=lambda: NOW).graph_event_count == 7


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("peer_id", "", "peer id"),
        ("cursor", True, "cursor"),
        ("cursor", -1, "cursor"),
        ("cursor", 1.5, "cursor"),
        ("cursor", 999, "disagree"),
        ("consecutive_failures", 1, "failure streak"),
        ("caught_up", False, "caught-up drain"),
        ("clock_skew_seconds", None, "finite number"),
        ("clock_skew_seconds", float("nan"), "finite number"),
        ("clock_skew_seconds", 6.0, "exceeds"),
        ("last_success_at", NOW, "follows status write"),
        ("last_success_at", NOW - 301, "stale"),
        pytest.param(
            "last_success_at", 10**400, "finite number", id="unrepresentable-peer-success"
        ),
    ],
)
def test_public_snapshot_refuses_invalid_peer_and_restores(
    tmp_path: Path, field: str, value: object, message: str
) -> None:
    """Refuse each malformed peer control without altering its protected journal."""
    state = tmp_path / "peer"
    write_federated_state(state)
    original = (state / "status.json").read_bytes()
    document = status_document(state)
    object_map(status_peers(document)[0])[field] = value
    publish_status(state, document)
    try:
        with pytest.raises(JournalIntegrityError, match=message):
            load_federated_journal(state, clock=lambda: NOW)
    finally:
        atomic_replace_bytes(state / "status.json", original, label="restored OTel peer")
    assert load_federated_journal(state, clock=lambda: NOW).graph_event_count == 7


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"", "strict JSON"),
        (b"\xff", "strict JSON"),
        (b"[]", "JSON object"),
        (b'{"written_at":1,"written_at":2}', "repeats field"),
        pytest.param(b"x" * (MAX_STATUS_BYTES + 1), "size bound", id="oversized-status"),
    ],
)
def test_public_snapshot_refuses_actual_invalid_status_bytes(
    tmp_path: Path, raw: bytes, message: str
) -> None:
    """Apply strict JSON and size bounds to real files and recover their valid bytes."""
    state = tmp_path / "bytes"
    write_federated_state(state)
    original = (state / "status.json").read_bytes()
    atomic_replace_bytes(state / "status.json", raw, label="invalid OTel status")
    try:
        with pytest.raises(JournalIntegrityError, match=message):
            load_federated_journal(state, clock=lambda: NOW)
    finally:
        atomic_replace_bytes(state / "status.json", original, label="restored OTel status")
    assert load_federated_journal(state, clock=lambda: NOW).graph_event_count == 7


def test_public_snapshot_refuses_missing_duplicate_and_incomplete_peer_sets(tmp_path: Path) -> None:
    """Require a real state directory, status file and exact unique two-peer inventory."""
    with pytest.raises(JournalIntegrityError, match="real directory"):
        load_federated_journal(tmp_path / "absent", clock=lambda: NOW)
    state = tmp_path / "inventory"
    write_federated_state(state)
    path = state / "status.json"
    original = path.read_bytes()
    path.unlink()
    with pytest.raises(JournalIntegrityError, match="unavailable"):
        load_federated_journal(state, clock=lambda: NOW)
    atomic_replace_bytes(path, original, label="restored OTel status")
    document = status_document(state)
    peers = status_peers(document)
    peers.append(object_map(peers[0]).copy())
    publish_status(state, document)
    with pytest.raises(JournalIntegrityError, match="repeats peer"):
        load_federated_journal(state, clock=lambda: NOW)
    peers.pop()
    peers.pop()
    publish_status(state, document)
    with pytest.raises(JournalIntegrityError, match="exactly match"):
        load_federated_journal(state, clock=lambda: NOW)
    atomic_replace_bytes(path, original, label="restored OTel inventory")
    assert len(load_federated_journal(state, clock=lambda: NOW).hubs) == 2
    logs = federated_logs()
    one = tmp_path / "one-peer"
    write_federated_state(one, logs={HUB_A: logs[HUB_A]})
    with pytest.raises(JournalIntegrityError, match="at least two"):
        load_federated_journal(one, clock=lambda: NOW)


def test_public_snapshot_enforces_real_graph_retention_and_node_limits(tmp_path: Path) -> None:
    """Qualify complete empty-peer and bounded graphs while refusing actually pruned history."""
    state = tmp_path / "bounded"
    write_federated_state(state)
    with pytest.raises(JournalIntegrityError, match="6-event"):
        load_federated_journal(state, max_nodes=6, clock=lambda: NOW)
    for limit in (None, 0, 7):
        assert (
            load_federated_journal(state, max_nodes=limit, clock=lambda: NOW).graph_event_count == 7
        )
    empty = tmp_path / "empty-peer"
    write_federated_state(empty, logs={HUB_A: federated_logs()[HUB_A], HUB_B: ()})
    snapshot = load_federated_journal(empty, clock=lambda: NOW)
    assert snapshot.hubs[1].event_count == 0 and snapshot.hubs[1].cursor == 0
    pruned = tmp_path / "pruned"
    journal = write_federated_state(
        pruned, policy=JournalPolicy(segment_max_events=1, segment_max_bytes=1_000_000)
    )
    with journal.writer_lock("owned-otel-prune"):
        journal.create_checkpoint(clock=lambda: NOW - 1)
        reports = prune_before_checkpoint(journal)
    assert reports and all(report.base_last_seq > 0 for report in reports)
    with pytest.raises(JournalIntegrityError, match="history was pruned"):
        load_federated_journal(pruned, clock=lambda: NOW)


def test_public_snapshot_validates_caller_numeric_bounds_before_state(tmp_path: Path) -> None:
    """Reject nonfinite and negative public bounds without creating any state."""
    missing = tmp_path / "missing"
    for limit in (-1, True):
        with pytest.raises(ValueError, match="graph nodes"):
            load_federated_journal(missing, max_nodes=limit)
    for value in (-1.0, float("inf"), float("nan")):
        with pytest.raises(ValueError, match="maximum status age"):
            load_federated_journal(missing, max_status_age=value)
        with pytest.raises(ValueError, match="maximum clock skew"):
            load_federated_journal(missing, max_clock_skew=value)
    for value in (True, float("nan"), float("inf")):

        def malformed_clock(current: float = value) -> float:
            """Supply this request's actual malformed caller clock sample."""
            return current

        with pytest.raises(ValueError, match="local export clock"):
            load_federated_journal(missing, clock=malformed_clock)
    assert not missing.exists()


def test_public_snapshot_refuses_directory_status_and_recovers(tmp_path: Path) -> None:
    """Reject an actual directory leaf, preserve the journal and restore valid status."""
    state = tmp_path / "directory-status"
    write_federated_state(state)
    path = state / "status.json"
    original = path.read_bytes()
    journal = journal_evidence(state)
    preserved = state / "owned-status-preserved.json"
    path.rename(preserved)
    try:
        ensure_owner_directory(path, label="owned nonregular status fixture")
        with pytest.raises(JournalIntegrityError, match="regular non-symlink"):
            load_federated_journal(state, clock=lambda: NOW)
        assert journal_evidence(state) == journal
        assert preserved.read_bytes() == original
    finally:
        if path.exists():
            path.rmdir()
        preserved.rename(path)
    assert path.read_bytes() == original
    assert load_federated_journal(state, clock=lambda: NOW).graph_event_count == 7
    assert journal_evidence(state) == journal


def test_public_snapshot_refuses_denied_status_reads_and_recovers(tmp_path: Path) -> None:
    """Reject real read denial with intact metadata, then recover bytes and healthy state."""
    state = tmp_path / "denied-status"
    write_federated_state(state)
    path = state / "status.json"
    original = path.read_bytes()
    journal = journal_evidence(state)
    with denied_status_reads(path):
        assert path.stat().st_size == len(original)
        with pytest.raises(PermissionError):
            path.read_bytes()
        with pytest.raises(JournalIntegrityError, match="unavailable"):
            load_federated_journal(state, clock=lambda: NOW)
        assert journal_evidence(state) == journal
    assert path.read_bytes() == original
    assert load_federated_journal(state, clock=lambda: NOW).graph_event_count == 7
    assert journal_evidence(state) == journal
