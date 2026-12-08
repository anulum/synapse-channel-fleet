# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — properties of the journal codec and the retry policies
"""Hold the journal codec and the two retry policies to properties over generated inputs.

- **Journal codec:** every valid batch round-trips through ``encode_event_batch``
  and ``decode_journal`` unchanged, including strings that hold lone surrogates.
  Consecutive batches chained on the returned tail decode to their concatenation,
  and a batch whose sequence does not rise past the tail is refused before any
  bytes exist.
- **BackoffPolicy and RetryPolicy:** every delay lies between the initial delay and
  the bound, and never falls as the failure or retry count rises.

No example database is written. Hypothesis keeps only its caches of collected
constants and Unicode data, in ``.hypothesis/``, a directory that ignores itself.
"""

from __future__ import annotations

from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from synapse_channel.federation_api.models import StoredEvent

from synapse_fleet import BackoffPolicy, RetryPolicy
from synapse_fleet.journal_codec import (
    JournalIntegrityError,
    decode_journal,
    encode_event_batch,
)

PROPERTY_SETTINGS = settings(database=None, deadline=None, max_examples=150)

_alphabet = st.characters(exclude_categories=()) | st.integers(0xD800, 0xDFFF).map(chr)
"""Any code point, with lone surrogates drawn often.

Hypothesis leaves surrogates out of ``st.text()`` by default, and merges two
``characters()`` strategies into one uniform set where 2048 surrogates are rare.
The codec writes them as JSON escapes, so they must round-trip: half of this
alphabet is drawn from them on purpose, by a strategy Hypothesis cannot merge.
"""


def _json_representable(text: str) -> str:
    """Break every high surrogate directly followed by a low one with a space.

    JSON reads the escapes of such a pair as one astral character, so a Python
    string holding the two code points cannot round-trip through any JSON text,
    and none can come out of a decoded hub event.
    ``test_an_adjacent_surrogate_pair_reads_back_as_one_character`` pins that.
    """
    out: list[str] = []
    for char in text:
        if out and "\udc00" <= char <= "\udfff" and "\ud800" <= out[-1] <= "\udbff":
            out.append(" ")
        out.append(char)
    return "".join(out)


def _strings(*, min_size: int = 0, max_size: int | None = None) -> st.SearchStrategy[str]:
    """Draw strings over :data:`_alphabet` that JSON can represent."""
    return st.text(alphabet=_alphabet, min_size=min_size, max_size=max_size).map(
        _json_representable
    )


_scalars = (
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | _strings()
)
_keys = _strings(max_size=8)
_json = st.recursive(
    _scalars,
    lambda children: st.lists(children, max_size=4) | st.dictionaries(_keys, children, max_size=4),
    max_leaves=12,
)
_payloads = st.dictionaries(_keys, _json, max_size=5)
_kinds = _strings(min_size=1, max_size=24)
_timestamps = st.floats(allow_nan=False, allow_infinity=False)


@st.composite
def _batch(draw: st.DrawFn, after: int) -> list[StoredEvent]:
    """Draw events whose sequence numbers rise strictly past ``after``."""
    steps = draw(st.lists(st.integers(min_value=1, max_value=1_000), min_size=1, max_size=8))
    events: list[StoredEvent] = []
    seq = after
    for step in steps:
        seq += step
        events.append(
            StoredEvent(seq=seq, ts=draw(_timestamps), kind=draw(_kinds), payload=draw(_payloads))
        )
    return events


def _same(left: list[StoredEvent], right: list[StoredEvent]) -> bool:
    def fields(events: list[StoredEvent]) -> list[tuple[Any, ...]]:
        return [(event.seq, event.ts, event.kind, event.payload) for event in events]

    return fields(left) == fields(right)


@PROPERTY_SETTINGS
@given(
    after=st.integers(min_value=0, max_value=10**12),
    data=st.data(),
)
def test_a_valid_batch_round_trips_through_the_journal_codec(
    after: int, data: st.DataObject
) -> None:
    events = data.draw(_batch(after))
    raw, last = encode_event_batch("peer-a", events, after_seq=after)
    assert last == events[-1].seq
    assert _same(decode_journal("peer-a", raw), events)


@pytest.mark.parametrize("text", ["\ud800", "a\udfff", "\udc00\ud83d", "\U0001f600"])
def test_lone_surrogates_round_trip_in_the_kind_the_keys_and_the_values(text: str) -> None:
    events = [StoredEvent(seq=1, ts=1.0, kind=f"k{text}", payload={text: [text, {text: text}]})]
    raw, last = encode_event_batch("peer-a", events, after_seq=0)
    assert last == 1
    assert raw.isascii()
    assert _same(decode_journal("peer-a", raw), events)


def test_an_adjacent_surrogate_pair_reads_back_as_one_character() -> None:
    events = [StoredEvent(seq=1, ts=1.0, kind="k", payload={"s": "\ud800\udc00"})]
    raw, _ = encode_event_batch("peer-a", events, after_seq=0)
    (decoded,) = decode_journal("peer-a", raw)
    assert decoded.payload == {"s": "\U00010000"}
    assert _json_representable("\ud800\udc00") == "\ud800 \udc00"
    assert _json_representable("\udc00\ud800") == "\udc00\ud800"


@PROPERTY_SETTINGS
@given(data=st.data())
def test_batches_chained_on_the_tail_decode_to_their_concatenation(data: st.DataObject) -> None:
    first = data.draw(_batch(0))
    first_raw, tail = encode_event_batch("peer-a", first, after_seq=0)
    second = data.draw(_batch(tail))
    second_raw, _ = encode_event_batch("peer-a", second, after_seq=tail)
    assert _same(decode_journal("peer-a", first_raw + second_raw), first + second)


@PROPERTY_SETTINGS
@given(data=st.data(), after=st.integers(min_value=1, max_value=10**6))
def test_a_batch_that_does_not_rise_past_the_tail_is_refused(
    data: st.DataObject, after: int
) -> None:
    events = data.draw(_batch(after))
    stale = data.draw(st.integers(min_value=0, max_value=after))
    events[0] = StoredEvent(
        seq=stale, ts=events[0].ts, kind=events[0].kind, payload=events[0].payload
    )
    with pytest.raises(JournalIntegrityError):
        encode_event_batch("peer-a", events, after_seq=after)


_positive = st.floats(min_value=1e-3, max_value=1e3, allow_nan=False, allow_infinity=False)
_factors = st.floats(min_value=1.0, max_value=10.0, allow_nan=False, allow_infinity=False)


@PROPERTY_SETTINGS
@given(
    initial=_positive,
    factor=_factors,
    headroom=_positive,
    counts=st.lists(st.integers(min_value=1, max_value=5_000), min_size=2, max_size=10),
)
def test_backoff_delays_are_bounded_and_never_fall(
    initial: float, factor: float, headroom: float, counts: list[int]
) -> None:
    policy = BackoffPolicy(initial=initial, factor=factor, maximum=initial + headroom)
    delays = [policy.delay(count) for count in sorted(counts)]
    assert all(policy.initial <= delay <= policy.maximum for delay in delays)
    assert delays == sorted(delays)


@PROPERTY_SETTINGS
@given(
    attempts=st.integers(min_value=2, max_value=50),
    initial=_positive,
    factor=_factors,
    headroom=_positive,
)
def test_retry_backoffs_are_bounded_and_never_fall(
    attempts: int, initial: float, factor: float, headroom: float
) -> None:
    policy = RetryPolicy(
        attempts=attempts,
        initial_backoff=initial,
        factor=factor,
        max_backoff=initial + headroom,
    )
    delays = [policy.backoff(index) for index in range(1, attempts)]
    assert all(policy.initial_backoff <= delay <= policy.max_backoff for delay in delays)
    assert delays == sorted(delays)
