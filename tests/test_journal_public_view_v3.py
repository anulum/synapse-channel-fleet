# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — mirrors on Core's public view public-v3
"""Exercise the per-row view rules with real journals, stores, receipts and followers.

A row's view is read from the row: an immediate delivery receipt without its
dead-letter flag was served or stored under ``public-v2``. These tests hold the
rules that follow from it: re-served copies of one row are compared under their
pair view, a commitment names ``public-v3`` only over rows that all carry the
flag, and that view is fixed before anything is built or signed.
"""

from __future__ import annotations

import importlib.util
import json
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.merkle import build_root
from synapse_channel.core.persistence import EventStore, StoredEvent
from synapse_channel.core.receipt_signing import generate_receipt_signing_key
from synapse_channel.federation_api import peers
from synapse_channel.federation_api.models import (
    HubEvent,
)

from synapse_fleet import cli, journal_public_view
from synapse_fleet.journal_audit_signing import (
    build_signed_mirror_receipt,
    build_signed_source_receipt,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_merkle import public_view_source_root
from synapse_fleet.journal_public_view import (
    LEGACY_MIRROR_VIEW,
    MIRROR_VIEW,
    effective_view,
    lacks_dead_letter_flag,
    pair_view,
    range_view,
    viewed_events,
    viewed_hub_event,
)
from synapse_fleet.journal_replay import JournalReplayFollower
from synapse_fleet.peer_drain import _durable_overlap_for_follower
from synapse_fleet.peer_journal import PeerJournal

PEER = "hub-b"
V2 = "public-v2"
V3 = "public-v3"


def _receipt(seq: int, **flag: object) -> StoredEvent:
    """Return an immediate receipt; ``dead_lettered=...`` adds the flag, absent means v2."""
    payload: dict[str, object] = {"delivered": False, "message_seq": seq, **flag}
    return StoredEvent(
        seq=seq, ts=float(seq), kind=EventKind.DELIVERY_RECEIPT_IMMEDIATE, payload=payload
    )


def _chat(seq: int) -> StoredEvent:
    """Return a row of a kind both views read the same (a withheld stub)."""
    return StoredEvent(seq=seq, ts=float(seq), kind=EventKind.CHAT, payload={"payload": "x"})


def _fetch(rows: Sequence[StoredEvent]) -> Callable[[int], Awaitable[Sequence[StoredEvent]]]:
    """Return a fetcher that serves ``rows`` whatever the cursor."""

    async def fetch(_after_seq: int) -> Sequence[StoredEvent]:
        return list(rows)

    return fetch


def test_the_views_are_named_and_ordered() -> None:
    assert (LEGACY_MIRROR_VIEW, MIRROR_VIEW) == (V2, V3)


@pytest.mark.parametrize(
    ("row", "lacks"),
    [
        (_receipt(1), True),
        (_receipt(1, dead_lettered=True), False),
        (_receipt(1, dead_lettered=False), False),
        # Presence decides, not the type: a malformed present flag is still compared.
        (_receipt(1, dead_lettered="yes"), False),
        (_chat(1), False),
    ],
)
def test_presence_of_the_flag_decides_a_rows_view(row: StoredEvent, lacks: bool) -> None:
    assert lacks_dead_letter_flag(row) is lacks
    assert effective_view(row) == (V2 if lacks else V3)
    hub = HubEvent(hub_id=PEER, seq=row.seq, ts=row.ts, kind=row.kind, payload=row.payload)
    assert lacks_dead_letter_flag(hub) is lacks


def test_pair_and_range_views() -> None:
    old, new = _receipt(1), _receipt(1, dead_lettered=True)
    assert pair_view(old, new) == V2
    assert pair_view(new, old) == V2
    assert pair_view(new, new) == V3
    assert pair_view(_chat(1), _chat(1)) == V3
    assert range_view([]) == V3
    assert range_view([_chat(1), new]) == V3
    assert range_view([_chat(1), new, old]) == V2


def test_an_unknown_view_is_refused_by_every_helper() -> None:
    with pytest.raises(ValueError, match="unknown mirror view 'public-v1'"):
        viewed_events([_chat(1)], view="public-v1")
    hub = HubEvent(hub_id=PEER, seq=1, ts=1.0, kind=EventKind.CHAT, payload={})
    with pytest.raises(ValueError, match="unknown mirror view 'public-v9'"):
        viewed_hub_event(hub, view="public-v9")


def test_the_mirror_view_keeps_the_flag_and_the_legacy_view_drops_it() -> None:
    (kept,) = viewed_events([_receipt(1, dead_lettered=True)])
    (dropped,) = viewed_events([_receipt(1, dead_lettered=True)], view=V2)
    assert kept.payload == {"delivered": False, "message_seq": 1, "dead_lettered": True}
    assert dropped.payload == {"delivered": False, "message_seq": 1}


async def test_replay_accepts_a_row_re_served_with_the_flag_after_an_owner_upgrade() -> None:
    follower = JournalReplayFollower()
    await follower.poll(PEER, _fetch([_receipt(1)]))
    await follower.poll(PEER, _fetch([_receipt(1, dead_lettered=True), _chat(2)]))
    assert follower.cursor(PEER) == 2


async def test_replay_accepts_a_row_re_served_without_the_flag_after_a_rollback() -> None:
    follower = JournalReplayFollower()
    await follower.poll(PEER, _fetch([_receipt(1, dead_lettered=False)]))
    await follower.poll(PEER, _fetch([_receipt(1)]))
    assert follower.cursor(PEER) == 1


async def test_replay_refuses_a_flipped_flag_when_both_copies_carry_it() -> None:
    follower = JournalReplayFollower()
    await follower.poll(PEER, _fetch([_receipt(1, dead_lettered=False)]))
    with pytest.raises(JournalIntegrityError, match="equivocated at sequence 1"):
        await follower.poll(PEER, _fetch([_receipt(1, dead_lettered=True)]))


async def test_replay_refuses_a_changed_field_across_views() -> None:
    follower = JournalReplayFollower()
    await follower.poll(PEER, _fetch([_receipt(1)]))
    changed = StoredEvent(
        seq=1,
        ts=1.0,
        kind=EventKind.DELIVERY_RECEIPT_IMMEDIATE,
        payload={"delivered": True, "message_seq": 1, "dead_lettered": False},
    )
    with pytest.raises(JournalIntegrityError, match="equivocated at sequence 1"):
        await follower.poll(PEER, _fetch([changed]))


def _overlap(journal: PeerJournal, wire: Sequence[StoredEvent]) -> list[StoredEvent]:
    return _durable_overlap_for_follower(
        journal, PEER, after_seq=0, durable_before=len(wire), wire_overlap=wire
    )


def test_drain_overlap_accepts_a_stored_v2_row_re_served_with_the_flag(tmp_path: Path) -> None:
    journal = PeerJournal(tmp_path)
    journal.append_events(PEER, [_receipt(1)])
    forwarded = _overlap(journal, [_receipt(1, dead_lettered=True)])
    # The follower receives the row as stored: no flag is invented for it.
    assert [event.payload for event in forwarded] == [{"delivered": False, "message_seq": 1}]


def test_drain_overlap_forwards_a_stored_v3_row_unchanged_after_a_rollback(
    tmp_path: Path,
) -> None:
    journal = PeerJournal(tmp_path)
    journal.append_events(PEER, [_receipt(1, dead_lettered=True)])
    forwarded = _overlap(journal, [_receipt(1)])
    assert [event.payload for event in forwarded] == [
        {"delivered": False, "message_seq": 1, "dead_lettered": True}
    ]


@pytest.mark.parametrize(
    "wire",
    [
        _receipt(1, dead_lettered=True),
        StoredEvent(
            seq=1,
            ts=1.0,
            kind=EventKind.DELIVERY_RECEIPT_IMMEDIATE,
            payload={"delivered": True, "message_seq": 1},
        ),
    ],
)
def test_drain_overlap_still_refuses_a_real_disagreement(tmp_path: Path, wire: StoredEvent) -> None:
    journal = PeerJournal(tmp_path)
    journal.append_events(PEER, [_receipt(1, dead_lettered=False)])
    with pytest.raises(JournalIntegrityError, match="disagreeing with durable journal"):
        _overlap(journal, [wire])


def _mirror_json(state: Path, capsys: pytest.CaptureFixture[str], *extra: str) -> dict[str, object]:
    code = cli.main(
        ["journal", "merkle", "--state-dir", str(state), "--peer", PEER, "--json", *extra]
    )
    assert code == 0
    document = json.loads(capsys.readouterr().out)
    assert isinstance(document, dict)
    return document


@pytest.mark.parametrize(
    ("rows", "view"),
    [
        ([_chat(1), _receipt(2, dead_lettered=True)], V3),
        ([_chat(1), _receipt(2)], V2),
    ],
)
def test_a_mirror_commitment_names_the_view_of_its_whole_range(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    rows: list[StoredEvent],
    view: str,
) -> None:
    PeerJournal(tmp_path).append_events(PEER, rows)
    document = _mirror_json(tmp_path, capsys)
    assert document["view"] == view
    assert document["root"] == build_root(viewed_events(rows, view=view)).root


def test_a_mirror_signed_under_the_legacy_view_keeps_its_root_after_the_switch(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Rows stored under public-v2 commit, under public-v2, exactly what they committed before."""
    stored = [_chat(1), _receipt(2)]
    PeerJournal(tmp_path).append_events(PEER, stored)
    key = tmp_path / "mirror.key"
    generate_receipt_signing_key(key)
    document = _mirror_json(tmp_path, capsys, "--signing-key", str(key))
    merkle = document["verification"]
    assert isinstance(merkle, dict)
    assert merkle["merkle"]["view"] == V2
    assert merkle["merkle"]["root"] == build_root(viewed_events(stored, view=V2)).root


def test_a_v3_source_over_a_range_without_flags_is_refused_before_signing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [_chat(1), _receipt(2)]
    PeerJournal(tmp_path / "state").append_events(PEER, rows)
    source_key = tmp_path / "source.key"
    generate_receipt_signing_key(source_key)
    source = tmp_path / "source.json"
    # Equal roots would not rescue the label: the view is fixed from the rows first.
    source.write_text(
        json.dumps(
            build_signed_source_receipt(
                source_id=PEER,
                root=build_root(viewed_events(rows, view=V3)),
                view=V3,
                signing_key_path=source_key,
            )
        ),
        encoding="utf-8",
    )
    mirror_key = tmp_path / "mirror.key"
    generate_receipt_signing_key(mirror_key)
    code = cli.main(
        [
            "journal",
            "merkle",
            "--state-dir",
            str(tmp_path / "state"),
            "--peer",
            PEER,
            "--source-receipt",
            str(source),
            "--source-key",
            f"{source_key}.pub",
            "--signing-key",
            str(mirror_key),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code != 0
    assert captured.out == ""
    assert "--view public-v2" in captured.err


def test_a_v2_source_over_a_range_with_flags_verifies_under_v2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [_chat(1), _receipt(2, dead_lettered=True)]
    PeerJournal(tmp_path / "state").append_events(PEER, rows)
    source_key = tmp_path / "source.key"
    generate_receipt_signing_key(source_key)
    source = tmp_path / "source.json"
    source.write_text(
        json.dumps(
            build_signed_source_receipt(
                source_id=PEER,
                root=build_root(viewed_events(rows, view=V2)),
                view=V2,
                signing_key_path=source_key,
            )
        ),
        encoding="utf-8",
    )
    document = _mirror_json(
        tmp_path / "state",
        capsys,
        "--source-receipt",
        str(source),
        "--source-key",
        f"{source_key}.pub",
    )
    assert document["view"] == V2
    assert document["matches_expected"] is True


def _store_with(tmp_path: Path, payloads: Sequence[dict[str, object]]) -> Path:
    db = tmp_path / "owner.db"
    store = EventStore(db)
    try:
        store.append(EventKind.CHAT, {"payload": "x"}, durable=True)
        for payload in payloads:
            store.append(EventKind.DELIVERY_RECEIPT_IMMEDIATE, payload, durable=True)
    finally:
        store.close()
    return db


def test_source_merkle_refuses_v3_over_receipts_written_without_the_flag(tmp_path: Path) -> None:
    db = _store_with(tmp_path, [{"delivered": False, "message_seq": 1}])
    with pytest.raises(JournalIntegrityError, match="--view public-v2"):
        public_view_source_root(db, view=V3)
    v2_root = public_view_source_root(db, view=V2)
    assert v2_root.tree_size == 2


def test_source_merkle_cli_takes_the_view(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _store_with(tmp_path, [{"delivered": False, "message_seq": 1, "dead_lettered": True}])
    key = tmp_path / "source.key"
    generate_receipt_signing_key(key)
    for view in (V2, V3):
        code = cli.main(
            [
                "journal",
                "source-merkle",
                "--db",
                str(db),
                "--source-id",
                PEER,
                "--signing-key",
                str(key),
                "--view",
                view,
                "--json",
            ]
        )
        assert code == 0
        receipt = json.loads(capsys.readouterr().out)
        assert receipt["verification"]["merkle"]["view"] == view
        assert (
            receipt["verification"]["merkle"]["root"] == public_view_source_root(db, view=view).root
        )


def test_a_signer_refuses_a_view_no_mirror_commits(tmp_path: Path) -> None:
    """The view is checked before the key is even read."""
    with pytest.raises(ValueError, match="unknown mirror view 'public-v9'"):
        build_signed_mirror_receipt(
            peer_id=PEER,
            root=build_root([]),
            view="public-v9",
            signing_key_path=tmp_path / "never-read.key",
        )


def test_fleet_refuses_to_load_when_core_no_longer_releases_a_mirror_view(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Core that dropped a view Fleet commits stops Fleet at import, not at verification."""
    monkeypatch.setattr(peers, "PUBLIC_VIEW_VERSIONS", ("public-v3",))
    path = journal_public_view.__file__
    assert path is not None
    spec = importlib.util.spec_from_file_location("journal_public_view_without_v2", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with pytest.raises(RuntimeError, match="are not all released Core views"):
        spec.loader.exec_module(module)
