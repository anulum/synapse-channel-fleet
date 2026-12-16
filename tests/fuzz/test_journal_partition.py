# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — generated journal batch boundaries
"""Vary valid peer batches while holding their logical event stream fixed."""

import os
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from hypothesis import example, given, settings
from hypothesis import strategies as st
from synapse_channel.federation_api.models import JournalInstance, StoredEvent

from synapse_fleet.journal_codec import decode_journal, encode_event_batch
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.peer_journal import PeerJournal

_PEER = "hub-b"
_INSTANCE = JournalInstance(instance="b" * 32, floor=0)
_Batches = list[list[tuple[int, str]]]
_SCALE = int(os.environ.get("FLEET_FUZZ_SCALE", "1"))
"""Multiplies every example count; the weekly fuzz job sets it to run far more cases."""
_batches = st.lists(
    st.lists(st.tuples(st.integers(1, 1000), st.text(max_size=32)), max_size=4),
    min_size=1,
    max_size=5,
)


def _stream(batches: _Batches) -> list[list[StoredEvent]]:
    """Keep sparse sequence numbers independent of empty polls and segment limits."""
    seq = 0
    stream: list[list[StoredEvent]] = []
    for batch in batches:
        events: list[StoredEvent] = []
        for step, text in batch:
            seq += step
            events.append(
                StoredEvent(
                    seq=seq,
                    ts=1000.0 + seq / 8,
                    kind="task_update",
                    payload={"label": text, "progress": [seq, None, True]},
                )
            )
        stream.append(events)
    return stream


@settings(max_examples=150 * _SCALE, database=None, deadline=None)
@given(batches=_batches)
@example(batches=[[], [(1, "a\nb")], [], [(7, "λ"), (1, "🚀")], []])
def test_batch_boundaries_preserve_journal_bytes(batches: _Batches) -> None:
    """Concatenated batches must equal a single append byte for byte."""
    stream = _stream(batches)
    events = [event for batch in stream for event in batch]
    expected = deepcopy(events)
    whole, final = encode_event_batch(_PEER, events, after_seq=0)
    parts = []
    tail = 0
    for batch in stream:
        raw, tail = encode_event_batch(_PEER, batch, after_seq=tail)
        parts.append(raw)
    assert b"".join(parts) == whole
    assert final == tail == (expected[-1].seq if expected else 0)
    assert decode_journal(_PEER, whole) == expected


@settings(max_examples=24 * _SCALE, database=None, deadline=None)
@given(batches=_batches, limit=st.integers(1, 5))
@example(batches=[[], [(1, "a"), (4, "b")], [], [(2, "c")], []], limit=2)
@example(batches=[[(2, "λ")], [(3, "🚀")], [(4, "a\nb")]], limit=1)
def test_reopened_journal_preserves_every_prefix(batches: _Batches, limit: int) -> None:
    """Check every durable prefix against the original events before the next poll."""
    policy = JournalPolicy(segment_max_events=limit)
    expected: list[StoredEvent] = []
    with TemporaryDirectory() as directory:
        state = Path(directory) / "mirror"
        journal = PeerJournal(state, policy=policy)
        for batch in _stream(batches):
            expected.extend(deepcopy(batch))
            tail = expected[-1].seq if expected else 0
            with journal.writer_lock("mirror"):
                assert (
                    journal.append_events(
                        _PEER, batch, journal_instance=_INSTANCE, verify_journal_instance=True
                    )
                    == tail
                )
            journal = PeerJournal(state, policy=policy, create=False)
            assert journal.cursor(_PEER) == tail
            assert journal.read_events(_PEER, recover=False) == expected
