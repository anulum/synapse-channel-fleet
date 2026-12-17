# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — versioned observed-state journal checkpoint
"""Persist a self-verifying Core fold plus order-preserving replay anchors."""

from __future__ import annotations

import hashlib
import json
import math
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn, cast

from synapse_channel.federation_api.models import (
    EventKind,
    HubEvent,
    JournalInstance,
    StoredEvent,
)
from synapse_channel.federation_api.peers import (
    fold_observed_state,
    merge_event_logs,
)

from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    atomic_replace_bytes_at,
    durable_unlink,
    durable_unlink_at,
    ensure_owner_directory,
    ensure_owner_subdirectory,
    open_owner_directory_nofollow,
    open_owner_subdirectory_nofollow,
)
from synapse_fleet.journal_checkpoint_causality import select_board_anchors
from synapse_fleet.journal_codec import (
    JournalIntegrityError,
    encode_event_batch,
    is_known_kind,
)
from synapse_fleet.journal_filesystem import stat_at
from synapse_fleet.journal_instance_binding import (
    checked_journal_instance,
    journal_instance_from_json,
    journal_instance_to_json,
)
from synapse_fleet.journal_public_view import journalled_hub_events
from synapse_fleet.journal_schema_versions import SchemaTable, readable_body
from synapse_fleet.json_bounds import bounded_json_text, check_json_value_depth
from synapse_fleet.safe_input_files import (
    UnsafeInputFileError,
    read_owner_only_file_at,
)

CHECKPOINT_VERSION = 3
"""Current observed-state checkpoint schema version."""

CHECKPOINT_FILE_NAME = "observed.json"
"""Checkpoint filename for version three and every later version.

The name carries no version, so an older reader still finds a newer writer's
checkpoint and decides from its ``min_reader_version`` whether it may read it.
"""

LEGACY_CHECKPOINT_VERSION = 2
"""Version written by Fleet releases before the journal-instance binding."""

LEGACY_CHECKPOINT_FILE_NAME = "observed-v2.json"
"""Version-two checkpoint, read only when no current checkpoint exists."""

MAX_OPAQUE_ANCHORS = 1_024
"""Maximum uninterpreted peer events retained verbatim in one checkpoint."""

MAX_CHECKPOINT_BYTES = 8 * 1024 * 1024
"""Maximum accepted durable checkpoint representation."""

_CLAIM_KINDS = frozenset({EventKind.CLAIM, EventKind.TASK_UPDATE, EventKind.RELEASE})
_BASELINE_KINDS = frozenset(
    {
        "chat",
        "checkpoint",
        "claim",
        "dead_letter_escalation",
        "dead_letter_forwarding",
        "delivery_receipt_deferred",
        "delivery_receipt_expired",
        "delivery_receipt_immediate",
        "delivery_receipt_requested",
        "finding",
        "handoff",
        "idempotency",
        "identity_pin_reclaim",
        "ledger_progress",
        "ledger_task",
        "mailbox_watermark",
        "operator_relay",
        "recall",
        "release",
        "resource",
        "sandbox_run",
        "task_update",
    }
)
"""Event kinds Core 0.99.5, the oldest Core Fleet supports, already knew.

No supported Core kept these opaque, so a surplus anchor of one is never legitimate.
"""
_SHA256_CHARS = frozenset("0123456789abcdef")
_PEER_FIELDS_V2 = frozenset(
    {
        "cursor",
        "base_last_seq",
        "base_chain_sha256",
        "sealed_last_seq",
        "sealed_chain_sha256",
        "event_count",
    }
)
_PEER_FIELDS_V3 = _PEER_FIELDS_V2 | {"journal_instance"}
_ANCHOR_FIELDS = frozenset({"hub_id", "seq", "ts", "kind", "payload"})
_LEGACY_STATE_FIELDS = frozenset({"board", "progress", "observed_claims"})
_CHECKPOINT_FIELDS_V2 = frozenset({"version", "created_at", "peers", "anchors", "observed_state"})
_CHECKPOINT_FIELDS_V3 = _CHECKPOINT_FIELDS_V2 | {"min_reader_version"}
_ENVELOPE_FIELDS = frozenset({"checkpoint", "sha256"})
CHECKPOINT_SCHEMA = SchemaTable(
    label="journal checkpoint",
    current=CHECKPOINT_VERSION,
    fields={CHECKPOINT_VERSION: _CHECKPOINT_FIELDS_V3},
    min_reader={CHECKPOINT_VERSION: CHECKPOINT_VERSION},
)
"""Versions readable from the stable checkpoint file; version two lives only in the legacy file."""


class _DuplicateField(ValueError):
    """Internal signal carrying one duplicate JSON field."""


def _object_without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build one object while rejecting duplicate keys at every depth."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateField(key)
        result[key] = value
    return result


def _reject_constant(value: str) -> NoReturn:
    """Reject NaN and infinity spellings outside strict JSON."""
    raise ValueError(f"non-finite JSON constant {value!r}")


def _canonical_bytes(value: object) -> bytes:
    """Return strict deterministic JSON bytes."""
    try:
        check_json_value_depth(value)
        rendered = json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (RecursionError, TypeError, ValueError):
        raise JournalIntegrityError("journal checkpoint is not strict JSON") from None
    return rendered.encode("ascii")


def _sha256(data: bytes) -> str:
    """Return one lowercase SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def _integer(value: object, label: str) -> int:
    """Return one exact non-negative integer."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise JournalIntegrityError(f"{label} must be a non-negative integer")
    return value


def _finite_float(value: object, label: str) -> float:
    """Return one exact finite numeric value."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise JournalIntegrityError(f"{label} must be a finite number")
    return float(value)


def _digest(value: object, label: str, *, optional: bool = False) -> str | None:
    """Return one lowercase SHA-256 digest."""
    if optional and value is None:
        return None
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in _SHA256_CHARS for character in value)
    ):
        raise JournalIntegrityError(f"{label} must be a lowercase SHA-256 digest")
    return value


def _task_id(event: HubEvent) -> str:
    """Return one anchor candidate's stripped task identifier."""
    return str(event.payload.get("task_id", "")).strip()


def _pool_alias(event: HubEvent) -> str:
    """Return an advertisement's alias, or ``""`` for a malformed row (kept per hub)."""
    advert = event.payload.get("advert")
    alias = advert.get("pool_alias") if isinstance(advert, Mapping) else None
    return alias if isinstance(alias, str) else ""


def checkpoint_anchors(events: Iterable[HubEvent]) -> tuple[HubEvent, ...]:
    """Reduce a full event union to the exact anchors needed for future folds.

    Parameters
    ----------
    events : Iterable[HubEvent]
        Existing checkpoint anchors plus newly retained suffix events.

    Returns
    -------
    tuple[HubEvent, ...]
        The latest board snapshot per hub/task plus its available causal-parent
        closure, canonical intermediate same-hub causal-parent bridges and
        cycle witnesses needed to preserve exact Core board-fold semantics,
        every grow-only progress event, the latest claim-or-release
        event per task, the latest pool advertisement per hub/alias (each is a
        full snapshot of that pool), and every event kind unknown to this pinned
        Core, in deterministic order. Unknown events stay opaque until an upgraded Core
        can interpret or safely compact them.

    Raises
    ------
    JournalIntegrityError
        If the checkpoint carries more forward-compatible events than the opaque-anchor
        limit.
    """
    merged = merge_event_logs(events)
    board_events: dict[tuple[str, int], HubEvent] = {}
    board_heads: dict[tuple[str, str], HubEvent] = {}
    claims: dict[str, HubEvent] = {}
    adverts: dict[tuple[str, str], HubEvent] = {}
    progress: list[HubEvent] = []
    opaque: list[HubEvent] = []
    for event in merged:
        if not is_known_kind(event.kind):
            opaque.append(event)
            continue
        task_id = _task_id(event)
        if event.kind == EventKind.LEDGER_TASK and task_id:
            board_events[event.identity] = event
            identity = (event.hub_id, task_id)
            previous = board_heads.get(identity)
            if previous is None or event.seq > previous.seq:
                board_heads[identity] = event
        elif event.kind == EventKind.LEDGER_PROGRESS:
            progress.append(event)
        elif event.kind in _CLAIM_KINDS and task_id:
            claims[task_id] = event
        elif event.kind == EventKind.ENTITLEMENT_ADVERT:
            adverts[(event.hub_id, _pool_alias(event))] = event

    retained_board = select_board_anchors(board_events, board_heads)
    if len(opaque) > MAX_OPAQUE_ANCHORS:
        raise JournalIntegrityError(
            f"checkpoint has {len(opaque)} forward-compatible events, exceeding the "
            f"opaque-anchor limit {MAX_OPAQUE_ANCHORS}; upgrade Fleet's pinned Core "
            "before checkpointing or pruning this peer journal"
        )
    return merge_event_logs(
        retained_board.values(), progress, claims.values(), adverts.values(), opaque
    )


def _verify_minimal(anchors: tuple[HubEvent, ...]) -> None:
    """Refuse anchors that are not the reduction of themselves, allowing upgraded opaques.

    A checkpoint written under an older pinned Core keeps every event kind that Core did
    not know, verbatim and bounded. After the pin advances, a kind the new Core knows but
    does not fold would be compacted away by :func:`checkpoint_anchors`, so the strict
    equality would refuse an honest checkpoint and every replay built on it. Such surplus
    anchors are accepted while their kind is known now but was unknown to Core 0.99.5, the
    oldest supported Core, and while they stay within the opaque-anchor limit; the next
    checkpoint compacts them. A surplus of any kind every supported Core knew (a board,
    progress, claim or chat event) is never legitimate and still refuses.
    """
    canonical = checkpoint_anchors(anchors)
    if canonical == anchors:
        return
    kept = {event.identity for event in canonical}
    surplus = [event for event in anchors if event.identity not in kept]
    # Both sequences are in merge order, so a mismatch always leaves a surplus.
    if len(surplus) > MAX_OPAQUE_ANCHORS or any(
        not is_known_kind(event.kind) or event.kind in _BASELINE_KINDS for event in surplus
    ):
        raise JournalIntegrityError("checkpoint anchors are not a minimal fold basis")


@dataclass(frozen=True)
class CheckpointPeer:
    """One peer cursor and the segment-chain range proven by a checkpoint.

    ``journal_instance`` is the peer journal the manifest was bound to when the
    checkpoint was written, or ``None`` for an unbound peer and for every peer
    of a version-two checkpoint.
    """

    cursor: int
    base_last_seq: int
    base_chain_sha256: str | None
    sealed_last_seq: int
    sealed_chain_sha256: str | None
    event_count: int = 0
    journal_instance: JournalInstance | None = None

    def __post_init__(self) -> None:
        """Validate cursor ordering, paired sequence/digest fields and the instance."""
        checked_journal_instance(self.journal_instance, "checkpoint peer journal_instance")
        _integer(self.cursor, "checkpoint peer cursor")
        _integer(self.base_last_seq, "checkpoint peer base_last_seq")
        _integer(self.sealed_last_seq, "checkpoint peer sealed_last_seq")
        _integer(self.event_count, "checkpoint peer event_count")
        base_chain = _digest(
            self.base_chain_sha256,
            "checkpoint peer base_chain_sha256",
            optional=True,
        )
        sealed_chain = _digest(
            self.sealed_chain_sha256,
            "checkpoint peer sealed_chain_sha256",
            optional=True,
        )
        if (self.base_last_seq == 0) != (base_chain is None):
            raise JournalIntegrityError("checkpoint peer base sequence and chain disagree")
        if (self.sealed_last_seq == 0) != (sealed_chain is None):
            raise JournalIntegrityError("checkpoint peer sealed sequence and chain disagree")
        if not self.base_last_seq <= self.sealed_last_seq <= self.cursor:
            raise JournalIntegrityError("checkpoint peer sequence bounds are out of order")

    def to_dict(self) -> dict[str, object]:
        """Return the strict peer proof mapping."""
        return {
            "cursor": self.cursor,
            "base_last_seq": self.base_last_seq,
            "base_chain_sha256": self.base_chain_sha256,
            "sealed_last_seq": self.sealed_last_seq,
            "sealed_chain_sha256": self.sealed_chain_sha256,
            "event_count": self.event_count,
            "journal_instance": journal_instance_to_json(self.journal_instance),
        }

    @classmethod
    def from_dict(cls, value: object, *, legacy: bool = False) -> CheckpointPeer:
        """Decode one exact peer proof mapping.

        Parameters
        ----------
        value : object
            Candidate decoded JSON object.
        legacy : bool, default=False
            Decode a version-two proof, which carries no journal instance.

        Returns
        -------
        CheckpointPeer
            The decoded peer proof.

        Raises
        ------
        JournalIntegrityError
            If the mapping's fields are not exactly the proof's, or a field is
            malformed.
        """
        fields = _PEER_FIELDS_V2 if legacy else _PEER_FIELDS_V3
        if not isinstance(value, dict) or set(value) != fields:
            raise JournalIntegrityError("checkpoint peer fields are invalid")
        peer = cast("dict[str, object]", value)
        return cls(
            cursor=_integer(peer["cursor"], "checkpoint peer cursor"),
            base_last_seq=_integer(peer["base_last_seq"], "checkpoint peer base_last_seq"),
            base_chain_sha256=_digest(
                peer["base_chain_sha256"],
                "checkpoint peer base_chain_sha256",
                optional=True,
            ),
            sealed_last_seq=_integer(peer["sealed_last_seq"], "checkpoint peer sealed_last_seq"),
            sealed_chain_sha256=_digest(
                peer["sealed_chain_sha256"],
                "checkpoint peer sealed_chain_sha256",
                optional=True,
            ),
            event_count=_integer(peer["event_count"], "checkpoint peer event_count"),
            journal_instance=(
                None
                if legacy
                else journal_instance_from_json(
                    peer["journal_instance"], "checkpoint peer journal_instance"
                )
            ),
        )


@dataclass(frozen=True)
class JournalCheckpoint:
    """Core-observed state plus exact causal replay anchors."""

    created_at: float
    peers: Mapping[str, CheckpointPeer]
    anchors: tuple[HubEvent, ...]
    observed_state: Mapping[str, object]

    def __post_init__(self) -> None:
        """Verify anchor order/types, cursors, minimality, and folded state."""
        _finite_float(self.created_at, "checkpoint created_at")
        if not isinstance(self.peers, Mapping):
            raise JournalIntegrityError("checkpoint peers must be an object")
        peers = dict(self.peers)
        if any(not isinstance(peer_id, str) or not peer_id for peer_id in peers):
            raise JournalIntegrityError("checkpoint peer ids must be non-empty strings")
        if any(not isinstance(peer, CheckpointPeer) for peer in peers.values()):
            raise JournalIntegrityError("checkpoint peer proofs are invalid")
        if tuple(merge_event_logs(self.anchors)) != self.anchors:
            raise JournalIntegrityError("checkpoint anchors are duplicated or reordered")
        grouped: dict[str, list[StoredEvent]] = {}
        for anchor in self.anchors:
            peer = peers.get(anchor.hub_id)
            if peer is None or anchor.seq > peer.cursor:
                raise JournalIntegrityError("checkpoint anchor exceeds its peer cursor")
            grouped.setdefault(anchor.hub_id, []).append(
                StoredEvent(
                    seq=anchor.seq,
                    ts=anchor.ts,
                    kind=anchor.kind,
                    payload=dict(anchor.payload),
                )
            )
        for peer_id, events in grouped.items():
            encode_event_batch(
                peer_id,
                sorted(events, key=lambda event: event.seq),
                after_seq=0,
            )
        _verify_minimal(self.anchors)
        if not isinstance(self.observed_state, Mapping):
            raise JournalIntegrityError("checkpoint observed_state fields are invalid")
        expected_state = fold_observed_state(self.anchors).to_dict()
        state_fields = set(self.observed_state)
        expected_fields = set(expected_state)
        if state_fields == expected_fields:
            comparable_state = expected_state
        elif state_fields == _LEGACY_STATE_FIELDS and _LEGACY_STATE_FIELDS < expected_fields:
            # Pre-additive v1 files remain safe because anchors, not this
            # redundant projection, seed every replay under the current Core.
            comparable_state = {
                field: expected_state[field] for field in sorted(_LEGACY_STATE_FIELDS)
            }
        else:
            raise JournalIntegrityError("checkpoint observed_state fields are invalid")
        if _canonical_bytes(self.observed_state) != _canonical_bytes(comparable_state):
            raise JournalIntegrityError("checkpoint observed_state does not match its anchors")

    @classmethod
    def create(
        cls,
        *,
        created_at: float,
        peers: Mapping[str, CheckpointPeer],
        events: Iterable[HubEvent],
    ) -> JournalCheckpoint:
        """Build a checkpoint from the public view of prior anchors and suffix events.

        Every event of a kind this Core knows is anchored and folded as its view,
        so the first checkpoint written after a peer's rows were mirrored raw
        removes every private field from the anchors and the fold. A kind this
        Core does not know stays an opaque anchor exactly as served. An anchor
        stays an event, so a checkpoint an older Fleet wrote with raw anchors
        still verifies and seeds a replay.

        Parameters
        ----------
        created_at : float
            Checkpoint wall-clock creation time.
        peers : Mapping[str, CheckpointPeer]
            Current per-peer cursors and segment proofs.
        events : Iterable[HubEvent]
            Prior anchors and new suffix events, raw or already viewed.

        Returns
        -------
        JournalCheckpoint
            Minimal viewed anchors with the exact Core fold captured alongside them.
        """
        anchors = checkpoint_anchors(journalled_hub_events(events))
        return cls(
            created_at=created_at,
            peers=dict(peers),
            anchors=anchors,
            observed_state=fold_observed_state(anchors).to_dict(),
        )

    def to_dict(self) -> dict[str, object]:
        """Return the strict current-version checkpoint mapping."""
        return {
            "version": CHECKPOINT_VERSION,
            "min_reader_version": CHECKPOINT_SCHEMA.min_reader[CHECKPOINT_VERSION],
            "created_at": self.created_at,
            "peers": {peer_id: peer.to_dict() for peer_id, peer in sorted(self.peers.items())},
            "anchors": [
                {
                    "hub_id": event.hub_id,
                    "seq": event.seq,
                    "ts": event.ts,
                    "kind": event.kind,
                    "payload": dict(event.payload),
                }
                for event in self.anchors
            ],
            "observed_state": dict(self.observed_state),
        }

    def to_bytes(self, *, max_bytes: int | None = None) -> bytes:
        """Return the checksummed canonical JSON checkpoint."""
        limit = MAX_CHECKPOINT_BYTES if max_bytes is None else _positive_limit(max_bytes)
        body = self.to_dict()
        encoded = (
            _canonical_bytes({"checkpoint": body, "sha256": _sha256(_canonical_bytes(body))})
            + b"\n"
        )
        if len(encoded) > limit:
            raise JournalIntegrityError(
                f"journal checkpoint exceeds {limit} bytes; retain the full "
                "journal and raise the reviewed checkpoint limit before pruning"
            )
        return encoded


def _positive_limit(value: int) -> int:
    """Validate that an explicit checkpoint byte limit is a positive integer."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError("checkpoint max_bytes must be a positive integer")
    return value


def _decode_anchor(value: object) -> HubEvent:
    """Decode one exact hub-tagged anchor mapping."""
    if not isinstance(value, dict) or set(value) != _ANCHOR_FIELDS:
        raise JournalIntegrityError("checkpoint anchor fields are invalid")
    anchor = cast("dict[str, object]", value)
    hub_id = anchor["hub_id"]
    kind = anchor["kind"]
    payload = anchor["payload"]
    if not isinstance(hub_id, str) or not hub_id:
        raise JournalIntegrityError("checkpoint anchor hub_id must be non-empty")
    if not isinstance(kind, str):
        raise JournalIntegrityError("checkpoint anchor kind must be a string")
    if not isinstance(payload, dict):
        raise JournalIntegrityError("checkpoint anchor payload must be an object")
    return HubEvent(
        hub_id=hub_id,
        seq=_integer(anchor["seq"], "checkpoint anchor seq"),
        ts=_finite_float(anchor["ts"], "checkpoint anchor ts"),
        kind=kind,
        payload=cast("dict[str, object]", payload),
    )


def decode_checkpoint(raw: bytes, *, legacy: bool = False) -> JournalCheckpoint:
    """Decode and self-verify one journal checkpoint.

    Parameters
    ----------
    raw : bytes
        Exact checkpoint bytes.
    legacy : bool, default=False
        Read the version-two document of ``LEGACY_CHECKPOINT_FILE_NAME``, and
        only that version. Otherwise read the current version, or a newer one
        that declares this reader old enough
        (:mod:`synapse_fleet.journal_schema_versions`).

    Returns
    -------
    JournalCheckpoint
        Verified segment proofs, anchors, and Core fold.

    Raises
    ------
    JournalIntegrityError
        If the envelope or its fields are invalid, the checksum does not match the
        content, or the peers or anchors are malformed.
    """
    try:
        decoded: object = json.loads(
            bounded_json_text(raw),
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_constant,
        )
    except _DuplicateField as exc:
        raise JournalIntegrityError(f"journal checkpoint repeats field {exc.args[0]!r}") from None
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
        raise JournalIntegrityError("journal checkpoint is invalid JSON") from None
    if not isinstance(decoded, dict) or set(decoded) != _ENVELOPE_FIELDS:
        raise JournalIntegrityError("journal checkpoint envelope fields are invalid")
    envelope = cast("dict[str, object]", decoded)
    body = envelope["checkpoint"]
    if not isinstance(body, dict):
        raise JournalIntegrityError("journal checkpoint fields are invalid")
    stored = cast("dict[str, object]", body)
    if legacy:
        if set(stored) != _CHECKPOINT_FIELDS_V2:
            raise JournalIntegrityError("journal checkpoint fields are invalid")
        checkpoint = stored
    else:
        _version, checkpoint = readable_body(stored, CHECKPOINT_SCHEMA)
    if _digest(envelope["sha256"], "journal checkpoint sha256") != _sha256(
        _canonical_bytes(stored)
    ):
        raise JournalIntegrityError("journal checkpoint checksum does not match its content")
    if legacy:
        version = _integer(checkpoint["version"], "journal checkpoint version")
        if version != LEGACY_CHECKPOINT_VERSION:
            raise JournalIntegrityError(f"unsupported journal checkpoint version {version}")
    raw_peers = checkpoint["peers"]
    raw_anchors = checkpoint["anchors"]
    observed_state = checkpoint["observed_state"]
    if not isinstance(raw_peers, dict):
        raise JournalIntegrityError("journal checkpoint peers must be an object")
    if not isinstance(raw_anchors, list):
        raise JournalIntegrityError("journal checkpoint anchors must be a list")
    if not isinstance(observed_state, dict):
        raise JournalIntegrityError("journal checkpoint observed_state must be an object")
    return JournalCheckpoint(
        created_at=_finite_float(checkpoint["created_at"], "checkpoint created_at"),
        peers={
            str(peer_id): CheckpointPeer.from_dict(peer, legacy=legacy)
            for peer_id, peer in raw_peers.items()
        },
        anchors=tuple(_decode_anchor(anchor) for anchor in raw_anchors),
        observed_state=cast("dict[str, object]", observed_state),
    )


def checkpoint_path(state_dir: str | Path) -> Path:
    """Return the canonical current checkpoint path."""
    return Path(state_dir) / "checkpoint" / CHECKPOINT_FILE_NAME


def _read_leaf(directory_descriptor: int, name: str, limit: int) -> bytes | None:
    """Return one owner-only checkpoint leaf, or ``None`` when it does not exist."""
    try:
        stat_at(directory_descriptor, name)
        return read_owner_only_file_at(
            directory_descriptor,
            name,
            label="journal checkpoint",
            max_bytes=limit,
            expected_posix_mode=0o600,
            require_single_link=True,
        )
    except FileNotFoundError:
        return None
    except UnsafeInputFileError as exc:
        raise JournalIntegrityError(f"journal checkpoint is unreadable: {exc}") from None
    except OSError:
        raise JournalIntegrityError("journal checkpoint is unreadable") from None


def _load_from_directory(directory_descriptor: int, limit: int) -> JournalCheckpoint | None:
    """Read the current checkpoint, or the legacy one only when none exists.

    A current checkpoint that exists but cannot be read or decoded refuses; it
    never falls back to the legacy file, which may be older than it.
    """
    raw = _read_leaf(directory_descriptor, CHECKPOINT_FILE_NAME, limit)
    if raw is not None:
        return decode_checkpoint(raw)
    legacy = _read_leaf(directory_descriptor, LEGACY_CHECKPOINT_FILE_NAME, limit)
    return None if legacy is None else decode_checkpoint(legacy, legacy=True)


def load_checkpoint_at(
    state_descriptor: int,
    *,
    max_bytes: int | None = None,
) -> JournalCheckpoint | None:
    """Read the checkpoint beneath one held owner state root.

    Parameters
    ----------
    state_descriptor : int
        Open owner-validated state root directory descriptor.
    max_bytes : int | None, default=None
        Reviewed upper bound on checkpoint bytes. Defaults to
        ``MAX_CHECKPOINT_BYTES``.

    Returns
    -------
    JournalCheckpoint | None
        Decoded checkpoint or ``None`` if no checkpoint exists yet.
    """
    limit = MAX_CHECKPOINT_BYTES if max_bytes is None else _positive_limit(max_bytes)
    directory_descriptor = open_owner_subdirectory_nofollow(
        state_descriptor,
        "checkpoint",
        label="journal checkpoint directory",
        missing_ok=True,
    )
    if directory_descriptor is None:
        return None
    try:
        return _load_from_directory(directory_descriptor, limit)
    finally:
        os.close(directory_descriptor)


def write_checkpoint_at(
    state_descriptor: int,
    checkpoint: JournalCheckpoint,
    *,
    max_bytes: int | None = None,
) -> None:
    """Persist one checkpoint beneath a held owner state root.

    The legacy version-two file is removed only after the current file and
    its directory entry are durable, so a crash leaves either both files, of
    which the current one is read, or the current one alone.

    Parameters
    ----------
    state_descriptor : int
        Open owner-validated state root directory descriptor.
    checkpoint : JournalCheckpoint
        Fully self-verified replacement checkpoint.
    max_bytes : int | None, default=None
        Reviewed upper bound on checkpoint bytes. Defaults to
        ``MAX_CHECKPOINT_BYTES``.
    """
    payload = checkpoint.to_bytes(max_bytes=max_bytes)
    directory_descriptor = ensure_owner_subdirectory(
        state_descriptor,
        "checkpoint",
        label="journal checkpoint directory",
    )
    try:
        atomic_replace_bytes_at(
            directory_descriptor,
            CHECKPOINT_FILE_NAME,
            payload,
            label="journal checkpoint",
        )
        durable_unlink_at(
            directory_descriptor,
            LEGACY_CHECKPOINT_FILE_NAME,
            label="legacy journal checkpoint",
            missing_ok=True,
        )
    finally:
        os.close(directory_descriptor)


def load_checkpoint(
    state_dir: str | Path,
    *,
    max_bytes: int | None = None,
) -> JournalCheckpoint | None:
    """Read the current checkpoint or return ``None`` before creation.

    Parameters
    ----------
    state_dir : str | Path
        Fleet daemon state directory.
    max_bytes : int | None, default=None
        Reviewed upper bound on checkpoint bytes. Defaults to
        ``MAX_CHECKPOINT_BYTES``.

    Returns
    -------
    JournalCheckpoint | None
        Decoded checkpoint or ``None`` if no checkpoint exists yet.
    """
    limit = MAX_CHECKPOINT_BYTES if max_bytes is None else _positive_limit(max_bytes)
    path = checkpoint_path(state_dir)
    directory_descriptor = open_owner_directory_nofollow(
        path.parent,
        label="journal checkpoint directory",
        missing_ok=True,
    )
    if directory_descriptor is None:
        return None
    try:
        return _load_from_directory(directory_descriptor, limit)
    finally:
        os.close(directory_descriptor)


def write_checkpoint(
    state_dir: str | Path,
    checkpoint: JournalCheckpoint,
    *,
    max_bytes: int | None = None,
) -> Path:
    """Atomically persist one owner-only versioned checkpoint.

    As :func:`write_checkpoint_at`, the legacy version-two file is removed
    only after the current one is durable.

    Parameters
    ----------
    state_dir : str | Path
        Fleet daemon state directory.
    checkpoint : JournalCheckpoint
        Fully self-verified replacement checkpoint.
    max_bytes : int | None, default=None
        Reviewed upper bound on checkpoint bytes. Defaults to
        ``MAX_CHECKPOINT_BYTES``.

    Returns
    -------
    Path
        Canonical checkpoint path.
    """
    payload = checkpoint.to_bytes(max_bytes=max_bytes)
    path = checkpoint_path(state_dir)
    ensure_owner_directory(path.parent, label="journal checkpoint directory")
    atomic_replace_bytes(path, payload, label="journal checkpoint")
    durable_unlink(
        path.with_name(LEGACY_CHECKPOINT_FILE_NAME),
        label="legacy journal checkpoint",
        missing_ok=True,
    )
    return path
