# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict peer-journal codec tests
"""Exercise exact batch and journal validation without filesystem I/O."""

import json
from typing import Any, cast

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent
from typeguard import CollectionCheckStrategy, TypeCheckError, config

from journal_test_support import event
from runtime_type_support import raises_for_invalid_argument
from synapse_fleet.journal_codec import (
    KNOWN_EVENT_KINDS,
    JournalIntegrityError,
    decode_journal,
    encode_event_batch,
    is_known_kind,
    unknown_kinds,
)


def _line(**changes: object) -> bytes:
    body: dict[str, object] = {
        "seq": 1,
        "ts": 1001.0,
        "kind": EventKind.TASK_UPDATE,
        "payload": {"n": 1},
    }
    body.update(changes)
    return (json.dumps(body) + "\n").encode()


def test_valid_batch_round_trips_exactly() -> None:
    events = [event(2, payload={"score": 1.25}), event(5, payload={"task": "T5"})]

    encoded, tail = encode_event_batch("hub-b", events, after_seq=1)

    assert tail == 5
    assert decode_journal("hub-b", encoded) == events


@pytest.mark.parametrize(
    ("candidate", "after_seq", "reason"),
    [
        (StoredEvent(True, 1.0, EventKind.TASK_UPDATE, {}), 0, "integer seq"),
        (event(1), 1, "non-monotonic"),
        (StoredEvent(2, True, EventKind.TASK_UPDATE, {}), 1, "non-numeric ts"),
        (event(2, ts=float("inf")), 1, "non-finite ts"),
        (StoredEvent(2, 10**400, EventKind.TASK_UPDATE, {}), 1, "non-finite ts"),
        (StoredEvent(2, 2.0, "", {}), 1, "non-string or empty kind"),
        (StoredEvent(2, 2.0, cast(str, 7), {}), 1, "non-string or empty kind"),
        (
            StoredEvent(2, 2.0, EventKind.TASK_UPDATE, {"nested": [{1: "coerced"}]}),
            1,
            "string keys",
        ),
        (
            StoredEvent(2, 2.0, EventKind.TASK_UPDATE, {"tuple": (1, 2)}),
            1,
            "not strict JSON",
        ),
        (
            StoredEvent(2, 2.0, EventKind.TASK_UPDATE, {"nested": [float("nan")]}),
            1,
            "non-finite",
        ),
        (
            StoredEvent(2, 2.0, EventKind.TASK_UPDATE, {"value": object()}),
            1,
            "not strict JSON",
        ),
    ],
)
def test_encode_refuses_invalid_event_fields(
    candidate: StoredEvent, after_seq: int, reason: str
) -> None:
    with raises_for_invalid_argument(
        JournalIntegrityError, match=reason, untyped=not isinstance(candidate.kind, str)
    ):
        encode_event_batch("hub-b", [candidate], after_seq=after_seq)


@pytest.mark.parametrize(
    ("invalid", "reason", "type_error"),
    [
        (object(), "must be a StoredEvent", r"is not a named tuple of type .*\.StoredEvent"),
        (
            StoredEvent(2, 2.0, EventKind.TASK_UPDATE, cast(dict[str, Any], [])),
            "payload must be an object",
            "attribute 'payload'",
        ),
        (
            StoredEvent(
                2,
                2.0,
                EventKind.TASK_UPDATE,
                cast(dict[str, Any], {"valid": True, 1: "not-string-key"}),
            ),
            "string keys",
            "attribute 'payload'",
        ),
    ],
)
def test_batch_rejects_invalid_second_event(
    invalid: object, reason: str, type_error: str, pytestconfig: pytest.Config
) -> None:
    """Reject a malformed second event, including a bad key after a valid key."""
    events = [event(1), cast(StoredEvent, invalid)]
    if (
        pytestconfig.getoption("typeguard_packages", default=None) == "synapse_fleet"
        and config.collection_check_strategy is CollectionCheckStrategy.ALL_ITEMS
    ):
        with pytest.raises(TypeCheckError, match=type_error):
            encode_event_batch("hub-b", events, after_seq=0)
    else:
        with pytest.raises(JournalIntegrityError, match=reason):
            encode_event_batch("hub-b", events, after_seq=0)


def test_encode_refuses_non_event_objects_and_duplicate_batch_sequences() -> None:
    with raises_for_invalid_argument(
        JournalIntegrityError, match="must be a StoredEvent", untyped=True
    ):
        encode_event_batch("hub-b", [cast(StoredEvent, object())], after_seq=0)

    with pytest.raises(JournalIntegrityError, match="non-monotonic"):
        encode_event_batch("hub-b", [event(1), event(1)], after_seq=0)


def test_encode_refuses_cyclic_payloads_without_recursion_failure() -> None:
    payload: dict[str, object] = {}
    payload["self"] = payload

    with pytest.raises(JournalIntegrityError, match="cyclic"):
        encode_event_batch(
            "hub-b",
            [StoredEvent(1, 1.0, EventKind.TASK_UPDATE, payload)],
            after_seq=0,
        )


def test_encode_reports_json_depth_failure_as_an_integrity_error() -> None:
    nested: object = "leaf"
    for _index in range(10_000):
        nested = [nested]

    with pytest.raises(JournalIntegrityError, match="not strict JSON"):
        encode_event_batch(
            "hub-b",
            [StoredEvent(1, 1.0, EventKind.TASK_UPDATE, {"nested": nested})],
            after_seq=0,
        )


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b"\xff", "not UTF-8"),
        (b"{", "corrupt at line 1"),
        (b"[]\n", "must contain only"),
        (_line(extra=True), "must contain only"),
        (
            json.dumps(
                {
                    "seq": 1,
                    "ts": 1.0,
                    "kind": EventKind.TASK_UPDATE,
                }
            ).encode(),
            "must contain only",
        ),
        (_line(seq=True), "integer seq"),
        (_line(ts=True), "non-numeric ts"),
        (_line(kind=""), "non-string or empty kind"),
        (_line(kind=7), "non-string or empty kind"),
        (_line(payload=[]), "payload must be an object"),
        (b'{"kind":"task_update","payload":{},"seq":1,"ts":NaN}\n', "non-finite"),
        (_line(ts=10**400), "non-finite ts"),
    ],
)
def test_decode_refuses_corrupt_or_coerced_lines(raw: bytes, reason: str) -> None:
    with pytest.raises(JournalIntegrityError, match=reason):
        decode_journal("hub-b", raw)


def test_decode_refuses_duplicate_and_out_of_order_sequences() -> None:
    duplicate = _line(seq=2) + _line(seq=2)
    out_of_order = _line(seq=3) + _line(seq=2)

    with pytest.raises(JournalIntegrityError, match="non-monotonic"):
        decode_journal("hub-b", duplicate)
    with pytest.raises(JournalIntegrityError, match="non-monotonic"):
        decode_journal("hub-b", out_of_order)


def test_blank_lines_are_tolerated_between_strict_events() -> None:
    raw = b"\n" + _line(seq=1) + b"  \n" + _line(seq=2)

    assert [stored.seq for stored in decode_journal("hub-b", raw)] == [1, 2]


def test_a_forward_compatible_kind_from_a_newer_peer_round_trips() -> None:
    """A peer kind this core does not define is stored and forwarded, not rejected.

    The 2026-07-10 mixed-version freeze: a 0.99.x hub emitted ``mailbox_watermark``
    into a follower pinned to an older core, and the strict enum gate rejected the
    whole batch, freezing the cursor. Structural validation now carries the event
    through verbatim so an additive core kind never breaks a mixed-version fleet.
    """
    newer = StoredEvent(2, 2.0, "mailbox_watermark_v_next", {"watermark": 41})
    known = event(3, payload={"task": "T3"})

    encoded, tail = encode_event_batch("newer-hub", [newer, known], after_seq=1)

    assert tail == 3
    decoded = decode_journal("newer-hub", encoded)
    assert decoded == [newer, known]
    assert decoded[0].kind == "mailbox_watermark_v_next"


def test_is_known_kind_separates_local_semantics_from_forward_compatibility() -> None:
    assert is_known_kind(EventKind.TASK_UPDATE) is True
    assert is_known_kind("mailbox_watermark") is True
    assert is_known_kind("mailbox_watermark_from_the_future") is False
    assert EventKind.TASK_UPDATE in KNOWN_EVENT_KINDS
    # Only the upper-case kind constants count, never the class's own metadata strings.
    assert is_known_kind(EventKind.__module__) is False
    assert EventKind.__doc__ not in KNOWN_EVENT_KINDS


def test_a_journal_line_is_sorted_compact_ascii_json() -> None:
    """The persisted line is part of the journal format: key order and escapes are fixed."""
    stored = StoredEvent(
        seq=3, ts=1.5, kind=EventKind.TASK_UPDATE, payload={"b": 1, "a": [2, None, "é"]}
    )
    assert encode_event_batch("hub-b", [stored], after_seq=0) == (
        b'{"kind":"task_update","payload":{"a":[2,null,"\\u00e9"],"b":1},"seq":3,"ts":1.5}\n',
        3,
    )


def test_unknown_kinds_reports_only_the_forward_compatible_tags() -> None:
    events = [
        event(2, payload={}),
        StoredEvent(3, 3.0, "brand_new_kind", {}),
        StoredEvent(4, 4.0, "another_new_kind", {}),
        StoredEvent(5, 5.0, "brand_new_kind", {}),
    ]

    assert unknown_kinds(events) == frozenset({"brand_new_kind", "another_new_kind"})
    assert unknown_kinds([event(2, payload={})]) == frozenset()
