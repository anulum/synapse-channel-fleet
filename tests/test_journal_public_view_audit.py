# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — audit equality over a raw-then-viewed mirror
"""Witness that signed audit equality holds across an owner's upgrade to the public view.

A live owner's journal holds private accounting and withheld kinds; an older
Fleet mirrored its first rows raw, and the drain mirrored the rest as views.
The owner's signed source root of the view must equal the mirror's signed root.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.merkle import run_root
from synapse_channel.core.multihub_public_view import public_event_view
from synapse_channel.core.persistence import EventStore, StoredEvent
from synapse_channel.core.receipt_signing import generate_receipt_signing_key

from otel_test_support import HUB_A, NOW, federated_logs, write_federated_state
from synapse_fleet import cli
from synapse_fleet.journal_public_view import MIRROR_VIEW
from synapse_fleet.journal_replay import JournalReplayFollower
from synapse_fleet.otel_journal import load_federated_journal
from synapse_fleet.peer_drain import DrainBudget, drain_peer
from synapse_fleet.peer_journal import PeerJournal

PEER = "hub-b"
SECRET = "secret-"


def _private_claim(seq: int, task_id: str, owner: str) -> StoredEvent:
    """Return a raw claim snapshot carrying the private accounting Core journals."""
    return StoredEvent(
        seq=seq,
        ts=1000.0 + seq,
        kind=EventKind.CLAIM,
        payload={
            "task_id": task_id,
            "owner": owner,
            "status": "claimed",
            "claimed_at": 1000.0 + seq,
            "lease_expires_at": 9_000_000_000.0,
            "quota_principal": f"{SECRET}principal-{owner}",
            "via_peer": f"{SECRET}forwarder",
        },
    )


def _write_json_output(path: Path, capsys: pytest.CaptureFixture[str]) -> dict[str, object]:
    """Store the JSON a CLI command printed and return it."""
    document = json.loads(capsys.readouterr().out)
    path.write_text(json.dumps(document), encoding="utf-8")
    return document


async def test_audit_equality_holds_between_a_live_owner_and_a_raw_then_viewed_mirror(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A source root over the owner's view equals the mirror root, private rows included."""
    db_path = tmp_path / "owner.db"
    store = EventStore(db_path)
    try:
        for row in (_private_claim(1, "T1", "agent-a"), _private_claim(2, "T2", "agent-b")):
            store.append(row.kind, dict(row.payload), durable=True)
        store.append(EventKind.CHAT, {"payload": f"{SECRET}words"}, durable=True)
        state = tmp_path / "state"
        journal = PeerJournal(state)
        # An older Fleet mirrored the first three rows raw.
        journal.append_events(PEER, store.read_since(0))
        store.append(EventKind.TASK_UPDATE, {"task_id": "T1", "status": "done"}, durable=True)
        store.append(EventKind.CHAT, {"payload": f"{SECRET}later"}, durable=True)

        async def viewed(after_seq: int) -> Sequence[StoredEvent]:
            return [public_event_view(event) for event in store.read_since(after_seq)]

        result = await drain_peer(
            peer_id=PEER,
            batch_limit=10,
            follower=JournalReplayFollower(),
            journal=journal,
            fetcher=viewed,
            budget=DrainBudget(),
        )
        assert result.new_events == 2
    finally:
        store.close()

    source_key = tmp_path / "source.key"
    mirror_key = tmp_path / "mirror.key"
    generate_receipt_signing_key(source_key)
    generate_receipt_signing_key(mirror_key)
    source_receipt = tmp_path / "source.json"
    mirror_receipt = tmp_path / "mirror.json"

    assert (
        cli.main(
            [
                "journal",
                "source-merkle",
                "--db",
                str(db_path),
                "--source-id",
                PEER,
                "--signing-key",
                str(source_key),
                "--json",
            ]
        )
        == 0
    )
    source = _write_json_output(source_receipt, capsys)
    merkle = source["verification"]
    assert isinstance(merkle, dict)
    assert merkle["merkle"]["view"] == MIRROR_VIEW
    # Core's raw root differs: this is the comparison that failed before the view.
    assert merkle["merkle"]["root"] != run_root(db_path).root

    assert (
        cli.main(
            [
                "journal",
                "merkle",
                "--state-dir",
                str(state),
                "--peer",
                PEER,
                "--source-receipt",
                str(source_receipt),
                "--source-key",
                f"{source_key}.pub",
                "--signing-key",
                str(mirror_key),
                "--json",
            ]
        )
        == 0
    )
    mirror = _write_json_output(mirror_receipt, capsys)
    assert mirror["comparison"] == {
        "expected_root": merkle["merkle"]["root"],
        "matches_expected": True,
    }

    assert (
        cli.main(
            [
                "journal",
                "audit-equality",
                "--source-receipt",
                str(source_receipt),
                "--mirror-receipt",
                str(mirror_receipt),
                "--source-key",
                f"{source_key}.pub",
                "--mirror-key",
                f"{mirror_key}.pub",
                "--json",
            ]
        )
        == 0
    )
    verdict = json.loads(capsys.readouterr().out)
    assert verdict["status"] == "verified"
    assert verdict["view"] == MIRROR_VIEW
    assert verdict["tree_size"] == 5


def test_the_otel_snapshot_commits_the_same_root_as_the_mirror_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The federated OTel commitment equals the root `journal merkle` signs for the peer."""
    state = tmp_path / "state"
    logs = {hub: list(events) for hub, events in federated_logs().items()}
    claim = logs[HUB_A][1]
    logs[HUB_A][1] = StoredEvent(
        seq=claim.seq,
        ts=claim.ts,
        kind=claim.kind,
        payload={**claim.payload, "via_peer": f"{SECRET}forwarder"},
    )
    write_federated_state(state, logs=logs)
    hub = next(
        hub for hub in load_federated_journal(state, clock=lambda: NOW).hubs if hub.hub_id == HUB_A
    )

    assert (
        cli.main(["journal", "merkle", "--state-dir", str(state), "--peer", HUB_A, "--json"]) == 0
    )
    receipt = json.loads(capsys.readouterr().out)

    assert receipt["view"] == MIRROR_VIEW
    assert hub.merkle_root == receipt["root"]
