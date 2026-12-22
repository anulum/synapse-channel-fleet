# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — the replay follower gives the answers of its proved model
"""Hold ``JournalReplayFollower`` to the model that the Lean theorems are about.

``formal/lean/conformance.json`` holds what the model answers for every batch of
up to three events, with three sequence numbers and two contents, from a new
follower and from three that a checkpoint seeded. The ``formal`` workflow
computes the table again and fails on any difference. Here the real follower
answers the same questions.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_merge import HubEvent
from synapse_channel.core.persistence import StoredEvent
from tools.check_lean_axioms import claimed_theorems

from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_replay import JournalReplayFollower

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "formal" / "lean"
PEER = "hub-a"
TABLE: dict[str, Any] = json.loads((LEAN / "conformance.json").read_text(encoding="utf-8"))


def _events(text: str) -> list[StoredEvent]:
    """Read ``1a3b`` as two claims: sequence 1 held by ``a`` and sequence 3 held by ``b``."""
    return [
        StoredEvent(
            seq=int(seq), ts=float(seq), kind=EventKind.CLAIM, payload={"task_id": "t", "owner": c}
        )
        for seq, c in re.findall(r"(\d)([ab])", text)
    ]


def _follower(start: str) -> JournalReplayFollower:
    cursor, kept = start.split(":")
    anchors = [HubEvent.from_stored(PEER, event) for event in _events(kept)]
    return JournalReplayFollower(cursors={PEER: int(cursor)}, anchors=anchors)


def _shown(follower: JournalReplayFollower) -> str:
    kept = follower.events_after(PEER, 0)
    return f"{follower.cursor(PEER)}:" + "".join(f"{e.seq}{e.payload['owner']}" for e in kept)


async def _answer(start: str, batch: str) -> str:
    follower = _follower(start)
    assert _shown(follower) == start

    async def fetch(_after_seq: int) -> list[StoredEvent]:
        return _events(batch)

    try:
        await follower.poll(PEER, fetch)
    except JournalIntegrityError:
        assert _shown(follower) == start, "a refused batch must change nothing"
        return "refused"
    return _shown(follower)


@pytest.mark.parametrize(
    ("start", "expected"), list(zip(TABLE["starts"], TABLE["results"], strict=True))
)
async def test_the_follower_answers_every_batch_as_the_model(start: str, expected: str) -> None:
    assert [await _answer(start, batch) for batch in TABLE["batches"]] == expected.split(" ")


def test_the_table_reaches_every_rule() -> None:
    batches = TABLE["batches"]
    assert TABLE["schema"] == "fleet-lean-conformance.v1"
    assert len(batches) == len(set(batches)) == 1 + 6 + 6**2 + 6**3
    answers = {
        start: dict(zip(batches, results.split(" "), strict=True))
        for start, results in zip(TABLE["starts"], TABLE["results"], strict=True)
    }
    assert answers["0:"]["1a3b"] == "3:1a3b", "a gap in the numbers is taken"
    assert answers["0:"]["1a1a"] == "1:1a", "a repeated event has no effect"
    assert answers["0:"]["1a1b"] == "refused", "one number cannot have two contents"
    assert answers["2:"]["1a"] == "refused", "unseen history is refused"
    assert answers["2:1b2a"]["1b3a"] == "3:1b2a3a", "kept history is passed over"


def test_the_page_names_every_checked_theorem() -> None:
    page = (ROOT / "docs" / "formal-verification.md").read_text(encoding="utf-8")
    checked = claimed_theorems((LEAN / "Axioms.lean").read_text(encoding="utf-8"))
    assert re.findall(r"`(Fleet\.Replay\.\w+)`", page) == checked
