# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — strict peer-journal event codec
"""Validate complete event batches before I/O and decode journals exactly."""

from __future__ import annotations

import json
import math
from collections.abc import Sequence
from typing import NoReturn, cast

from synapse_channel.federation_api.models import (
    EventKind,
    StoredEvent,
)

from synapse_fleet.finite_numbers import finite_float
from synapse_fleet.json_bounds import bounded_json_text, check_json_value_depth

_EVENT_FIELDS = frozenset({"seq", "ts", "kind", "payload"})
KNOWN_EVENT_KINDS = frozenset(
    value for name, value in vars(EventKind).items() if name.isupper() and isinstance(value, str)
)
"""The event kinds this build of the pinned core understands.

A follower observes a *peer* hub whose core may be newer, so its journal can
legitimately carry a kind absent from this set — the 2026-07-10 case was a
0.99.x hub emitting ``mailbox_watermark`` into a follower pinned to an older
core. The codec therefore validates a kind *structurally* (a non-empty string)
and never gates on membership here; this set exists only so the follower can
recognise, count, and warn about forward-compatible kinds it will store and
forward but not interpret. Semantic gating stays in the interpreters (checkpoint
folding, claim tracking), which already match on the kinds they know.
"""


class JournalIntegrityError(RuntimeError):
    """The on-disk mirror or proposed event batch violates its contract."""


class _NonFiniteJsonConstant(ValueError):
    """Mark an authored refusal of JSON constants outside the finite-number contract."""


def is_known_kind(kind: str) -> bool:
    """Return whether ``kind`` is a kind this pinned core interprets.

    Parameters
    ----------
    kind : str
        The event kind tag.

    Returns
    -------
    bool
        ``True`` when the local core defines the kind; ``False`` for a
        structurally valid but forward-compatible kind from a newer peer.
    """
    return kind in KNOWN_EVENT_KINDS


def unknown_kinds(events: Sequence[StoredEvent]) -> frozenset[str]:
    """Return the distinct kinds in ``events`` this core does not interpret.

    A follower uses this to warn — loudly and once per kind — that a peer is
    ahead, rather than treating forward-compatible data as corruption.

    Parameters
    ----------
    events : Sequence[StoredEvent]
        Events already structurally validated by the codec.

    Returns
    -------
    frozenset[str]
        The forward-compatible kinds present, empty when the peer is aligned.
    """
    return frozenset(event.kind for event in events if event.kind not in KNOWN_EVENT_KINDS)


def _reject_json_constant(value: str) -> NoReturn:
    """Reject non-standard JSON constants such as NaN and Infinity."""
    raise _NonFiniteJsonConstant("non-finite JSON constant")


def _validate_json_payload(payload: dict[object, object], *, peer_id: str, location: str) -> None:
    """Reject payload values that JSON would coerce or cannot represent exactly."""
    stack: list[tuple[object, bool]] = [(payload, False)]
    active_containers: set[int] = set()
    while stack:
        value, leaving = stack.pop()
        if leaving:
            active_containers.remove(id(value))
            continue
        if value is None or isinstance(value, (str, bool, int)):
            continue
        if isinstance(value, float):
            if not math.isfinite(value):
                raise JournalIntegrityError(
                    f"{location} for {peer_id!r} payload has a non-finite number"
                )
            continue
        children: list[object]
        if isinstance(value, dict):
            mapping = cast("dict[object, object]", value)
            if not all(isinstance(key, str) for key in mapping):
                raise JournalIntegrityError(
                    f"{location} for {peer_id!r} payload objects require string keys"
                )
            children = list(mapping.values())
        elif isinstance(value, list):
            children = cast("list[object]", value)
        else:
            raise JournalIntegrityError(
                f"{location} for {peer_id!r} payload is not strict JSON: "
                f"unsupported {type(value).__name__}"
            )
        identity = id(value)
        if identity in active_containers:
            raise JournalIntegrityError(f"{location} for {peer_id!r} payload is cyclic")
        active_containers.add(identity)
        stack.append((value, True))
        stack.extend((child, False) for child in children)


def _event_values(
    *,
    seq: object,
    ts: object,
    kind: object,
    payload: object,
    peer_id: str,
    location: str,
    after_seq: int,
) -> StoredEvent:
    """Validate one event without numeric or mapping coercion."""
    if isinstance(seq, bool) or not isinstance(seq, int) or seq <= after_seq:
        raise JournalIntegrityError(
            f"{location} for {peer_id!r} has non-monotonic integer seq {seq!r} after {after_seq}"
        )
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        raise JournalIntegrityError(f"{location} for {peer_id!r} has non-numeric ts {ts!r}")
    timestamp = finite_float(ts)
    if timestamp is None:
        raise JournalIntegrityError(f"{location} for {peer_id!r} has non-finite ts {ts!r}")
    if not isinstance(kind, str) or not kind:
        raise JournalIntegrityError(
            f"{location} for {peer_id!r} has a non-string or empty kind {kind!r}"
        )
    if not isinstance(payload, dict):
        raise JournalIntegrityError(
            f"{location} for {peer_id!r} payload must be an object with string keys"
        )
    _validate_json_payload(
        cast("dict[object, object]", payload), peer_id=peer_id, location=location
    )
    return StoredEvent(
        seq=seq,
        ts=timestamp,
        kind=kind,
        payload=cast("dict[str, object]", payload),
    )


def canonical_event_json(event: StoredEvent, *, peer_id: str, location: str) -> str:
    """Serialise one validated event to canonical strict JSON without a trailing newline.

    Parameters
    ----------
    event : StoredEvent
        Structurally validated event.
    peer_id : str
        Peer named in error messages.
    location : str
        Event position label for error reporting.

    Returns
    -------
    str
        Canonical UTF-8 JSON representation suitable for exact equality comparison.

    Raises
    ------
    JournalIntegrityError
        If JSON serialisation fails under strict finite-number rules.
    """
    value = {
        "seq": event.seq,
        "ts": event.ts,
        "kind": event.kind,
        "payload": event.payload,
    }
    try:
        check_json_value_depth(value)
        return json.dumps(
            value,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (RecursionError, TypeError, ValueError):
        raise JournalIntegrityError(f"{location} for {peer_id!r} is not strict JSON") from None


def validate_event_batch(
    peer_id: str,
    events: Sequence[StoredEvent],
    *,
    after_seq: int = 0,
) -> list[StoredEvent]:
    """Validate a candidate event batch for exact types and strictly increasing sequences.

    Parameters
    ----------
    peer_id : str
        Peer whose journal or drain is validating the batch.
    events : Sequence[StoredEvent]
        Candidate events to validate before durable write or follower delivery.
    after_seq : int, default=0
        Exclusive lower bound required for the first sequence number.

    Returns
    -------
    list[StoredEvent]
        Validated events with normalised finite float timestamps in input order.

    Raises
    ------
    JournalIntegrityError
        If any entry is not a ``StoredEvent`` or has invalid fields, types,
        non-strict-JSON payloads, or non-monotonic sequence numbers.
    """
    last = after_seq
    validated: list[StoredEvent] = []
    for index, event in enumerate(events, start=1):
        if not isinstance(event, StoredEvent):
            raise JournalIntegrityError(
                f"batch event {index} for {peer_id!r} must be a StoredEvent"
            )
        checked = _event_values(
            seq=event.seq,
            ts=event.ts,
            kind=event.kind,
            payload=event.payload,
            peer_id=peer_id,
            location=f"batch event {index}",
            after_seq=last,
        )
        validated.append(checked)
        last = checked.seq
    return validated


def encode_event_batch(
    peer_id: str,
    events: Sequence[StoredEvent],
    *,
    after_seq: int,
) -> tuple[bytes, int]:
    """Validate and serialise a complete append batch.

    Parameters
    ----------
    peer_id : str
        Peer whose journal receives the events.
    events : Sequence[StoredEvent]
        Candidate events in strictly increasing sequence order.
    after_seq : int
        Verified current journal tail.

    Returns
    -------
    tuple[bytes, int]
        UTF-8 JSONL bytes and the final sequence number.

    Raises
    ------
    JournalIntegrityError
        If any field, event kind, payload, timestamp, or sequence is invalid.
        The caller can therefore refuse the entire batch before write I/O.
    """
    validated = validate_event_batch(peer_id, events, after_seq=after_seq)
    lines: list[str] = []
    last = after_seq
    for index, event in enumerate(validated, start=1):
        line = canonical_event_json(event, peer_id=peer_id, location=f"batch event {index}")
        lines.append(line + "\n")
        last = event.seq
    return "".join(lines).encode("utf-8"), last


def decode_journal(peer_id: str, raw: bytes) -> list[StoredEvent]:
    """Decode a peer journal with exact types and monotonic ordering.

    Parameters
    ----------
    peer_id : str
        Peer named in operator-facing errors.
    raw : bytes
        Complete captured journal file.

    Returns
    -------
    list[StoredEvent]
        Events in strict file order.

    Raises
    ------
    JournalIntegrityError
        If UTF-8, JSON, fields, types, event kinds, timestamps, payloads, or
        sequence order are invalid.
    """
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise JournalIntegrityError(f"journal for {peer_id!r} is not UTF-8") from None
    events: list[StoredEvent] = []
    last = 0
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            decoded: object = json.loads(
                bounded_json_text(line), parse_constant=_reject_json_constant
            )
        except _NonFiniteJsonConstant:
            raise JournalIntegrityError(
                f"journal for {peer_id!r} corrupt at line {line_number}: non-finite JSON constant"
            ) from None
        except (json.JSONDecodeError, RecursionError, ValueError):
            raise JournalIntegrityError(
                f"journal for {peer_id!r} corrupt at line {line_number}"
            ) from None
        if not isinstance(decoded, dict) or set(decoded) != _EVENT_FIELDS:
            raise JournalIntegrityError(
                f"journal for {peer_id!r} line {line_number} must contain only "
                "seq, ts, kind, and payload"
            )
        body = cast("dict[str, object]", decoded)
        event = _event_values(
            seq=body["seq"],
            ts=body["ts"],
            kind=body["kind"],
            payload=body["payload"],
            peer_id=peer_id,
            location=f"journal line {line_number}",
            after_seq=last,
        )
        events.append(event)
        last = event.seq
    return events
