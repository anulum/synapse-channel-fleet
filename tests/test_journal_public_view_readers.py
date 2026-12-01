# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — mirror readers over raw and verbatim rows
"""Witness that every reader renders and exports only the view of mirrored rows.

An older Fleet journalled raw rows, which sealed segments keep, and a newer
owner's unknown kind is kept as served. Every reader that renders or exports
mirrored rows must still show only the public view.
"""

from __future__ import annotations

import json
from pathlib import Path

from synapse_channel.core.journal import EventKind
from synapse_channel.core.merkle import build_root
from synapse_channel.core.persistence import StoredEvent

from otel_test_support import HUB_A, NOW, federated_logs, write_federated_state
from synapse_fleet.journal_public_view import MIRROR_VIEW, viewed_events
from synapse_fleet.observed_view import build_observed_view, render_observed_view
from synapse_fleet.otel_journal import load_federated_journal
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.pool_adverts import mirrored_events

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


def test_pool_and_ops_mirror_reads_show_only_the_view_of_raw_rows(tmp_path: Path) -> None:
    """The mirror read behind pool advice and the ops mirror drops private fields."""
    state = tmp_path / "state"
    advert = StoredEvent(
        seq=2,
        ts=1002.0,
        kind=EventKind.ENTITLEMENT_ADVERT,
        payload={
            "advert": {"pool_alias": "gpu"},
            "advertiser": "hub-b",
            "advertiser_key_id": "k1",
            "hub_id": "hub-b",
            "note": f"{SECRET}unlisted field",
        },
    )
    chat = StoredEvent(seq=3, ts=1003.0, kind=EventKind.CHAT, payload={"payload": f"{SECRET}x"})
    PeerJournal(state).append_events(PEER, [_private_claim(1, "T1", "agent-a"), advert, chat])

    events = mirrored_events(state)

    assert [event.seq for event in events] == [1, 2, 3]
    assert SECRET not in repr(events)
    assert events[1].payload == {
        "advert": {"pool_alias": "gpu"},
        "advertiser": "hub-b",
        "advertiser_key_id": "k1",
        "hub_id": "hub-b",
    }
    assert events[2].payload == {"_withheld": MIRROR_VIEW}


async def test_the_observed_view_renders_only_the_view_of_raw_rows(tmp_path: Path) -> None:
    """The observed fleet view folds and renders a raw claim without its accounting."""
    state = tmp_path / "state"
    PeerJournal(state).append_events(PEER, [_private_claim(1, "T1", "agent-a")])

    view = await build_observed_view(state, clock=lambda: 2000.0)

    (task,) = view.tasks
    assert task.task_id == "T1"
    assert task.claimed_by == "agent-a"
    assert SECRET not in json.dumps(view.to_dict(), sort_keys=True)
    assert SECRET not in render_observed_view(view)


def test_the_federated_otel_export_holds_and_commits_only_the_view(tmp_path: Path) -> None:
    """The OTel journal snapshot exports viewed rows and commits the viewed root."""
    state = tmp_path / "state"
    logs = {hub: list(events) for hub, events in federated_logs().items()}
    claim = logs[HUB_A][1]
    logs[HUB_A][1] = StoredEvent(
        seq=claim.seq,
        ts=claim.ts,
        kind=claim.kind,
        payload={**claim.payload, "quota_principal": f"{SECRET}principal"},
    )
    logs[HUB_A].append(
        StoredEvent(seq=5, ts=NOW - 13, kind=EventKind.CHAT, payload={"payload": f"{SECRET}x"})
    )
    write_federated_state(state, logs=logs)

    snapshot = load_federated_journal(state, clock=lambda: NOW)

    hub = next(hub for hub in snapshot.hubs if hub.hub_id == HUB_A)
    assert SECRET not in repr(snapshot.logs())
    assert hub.events == tuple(viewed_events(logs[HUB_A]))
    assert hub.merkle_root == build_root(viewed_events(logs[HUB_A])).root
    assert hub.merkle_root != build_root(logs[HUB_A]).root


_UNKNOWN_KIND = "mailbox_watermark_v_next"


def test_an_unknown_kind_kept_as_served_is_read_and_exported_only_as_the_stub(
    tmp_path: Path,
) -> None:
    """A kind this Core does not know, kept as served, renders, exports and commits as the stub."""
    state = tmp_path / "state"
    logs = {hub: list(events) for hub, events in federated_logs().items()}
    unknown = StoredEvent(seq=5, ts=NOW - 13, kind=_UNKNOWN_KIND, payload={"watermark": 41})
    logs[HUB_A].append(unknown)
    journal = write_federated_state(state, logs=logs)
    assert journal.read_events(HUB_A)[-1] == unknown

    rendered = [event for event in mirrored_events(state) if event.kind == _UNKNOWN_KIND]
    snapshot = load_federated_journal(state, clock=lambda: NOW)
    hub = next(hub for hub in snapshot.hubs if hub.hub_id == HUB_A)

    stub = {"_withheld": MIRROR_VIEW}
    assert [event.payload for event in rendered] == [stub]
    assert hub.events[-1].payload == stub
    assert hub.merkle_root == build_root(viewed_events(logs[HUB_A])).root
    assert hub.merkle_root != build_root(logs[HUB_A]).root
