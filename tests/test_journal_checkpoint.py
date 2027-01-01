# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for versioned observed-state checkpoints
"""Core-fold parity, late ordering, tombstones, strict codec, and real files."""

import hashlib
import json
import os
import stat
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, NoReturn, cast

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.multihub_equivocation import event_fingerprint
from synapse_channel.core.multihub_fold import fold_observed_state
from synapse_channel.core.multihub_merge import HubEvent, merge_event_logs
from synapse_channel.core.task_causality import TASK_CAUSAL_PARENT_FIELD
from synapse_channel.federation_api.models import (
    JournalInstance,
)

from runtime_type_support import raises_for_invalid_argument
from synapse_fleet import journal_checkpoint
from synapse_fleet.journal_atomic import open_owner_directory_nofollow
from synapse_fleet.journal_checkpoint import (
    CHECKPOINT_VERSION,
    LEGACY_CHECKPOINT_FILE_NAME,
    MAX_CHECKPOINT_BYTES,
    MAX_OPAQUE_ANCHORS,
    CheckpointPeer,
    JournalCheckpoint,
    checkpoint_anchors,
    checkpoint_path,
    decode_checkpoint,
    load_checkpoint,
    load_checkpoint_at,
    write_checkpoint,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.safe_input_files import UnsafeInputFileError, read_owner_only_file_at


def _hub_event(hub_id: str, seq: int, ts: float, kind: str, **payload: object) -> HubEvent:
    return HubEvent(hub_id=hub_id, seq=seq, ts=ts, kind=kind, payload=payload)


def _peer(cursor: int) -> CheckpointPeer:
    return CheckpointPeer(
        cursor=cursor,
        base_last_seq=0,
        base_chain_sha256=None,
        sealed_last_seq=0,
        sealed_chain_sha256=None,
    )


def _prefix_events() -> list[HubEvent]:
    return [
        _hub_event("hub-a", 1, 10.0, EventKind.LEDGER_TASK, task_id="t1", status="open"),
        _hub_event("hub-b", 1, 20.0, EventKind.LEDGER_TASK, task_id="t1", status="done"),
        _hub_event("hub-a", 2, 25.0, EventKind.LEDGER_PROGRESS, task_id="t1", text="one"),
        _hub_event("hub-b", 2, 26.0, EventKind.LEDGER_PROGRESS, task_id="t1", text="two"),
        _hub_event("hub-a", 3, 30.0, EventKind.CLAIM, task_id="t1", owner="alice"),
        _hub_event("hub-b", 3, 40.0, EventKind.RELEASE, task_id="t1"),
        _hub_event("hub-a", 4, 50.0, EventKind.CHAT, payload="ignored"),
    ]


def _object_rows(document: Mapping[str, object], key: str) -> dict[str, dict[str, object]]:
    """Return a checked view of a serialized table with object-valued rows."""
    table = document[key]
    assert isinstance(table, dict)
    assert all(isinstance(name, str) and isinstance(row, dict) for name, row in table.items())
    return cast(dict[str, dict[str, object]], table)


def test_checkpoint_is_a_minimal_basis_with_exact_core_fold() -> None:
    events = _prefix_events()
    checkpoint = JournalCheckpoint.create(
        created_at=100.0,
        peers={"hub-a": _peer(4), "hub-b": _peer(3)},
        events=events,
    )

    assert checkpoint.observed_state == fold_observed_state(merge_event_logs(events)).to_dict()
    assert [(event.kind, event.seq) for event in checkpoint.anchors] == [
        (EventKind.LEDGER_TASK, 1),
        (EventKind.LEDGER_TASK, 1),
        (EventKind.LEDGER_PROGRESS, 2),
        (EventKind.LEDGER_PROGRESS, 2),
        (EventKind.RELEASE, 3),
    ]
    assert checkpoint.observed_state["observed_claims"] == {}
    progress = checkpoint.observed_state["progress"]
    assert isinstance(progress, list) and len(progress) == 2


def test_checkpoint_retains_causal_parent_closure_of_current_heads() -> None:
    first = _hub_event("hub-a", 1, 10.0, EventKind.LEDGER_TASK, task_id="t", status="open")
    prefix = [
        first,
        _hub_event("hub-a", 2, 20.0, EventKind.LEDGER_TASK, task_id="t", status="working"),
        _hub_event("hub-b", 1, 30.0, EventKind.LEDGER_TASK, task_id="t", status="blocked"),
    ]
    child = _hub_event(
        "hub-c",
        1,
        50.0,
        EventKind.LEDGER_TASK,
        task_id="t",
        status="done",
        **{
            TASK_CAUSAL_PARENT_FIELD: {
                "hub_id": first.hub_id,
                "seq": first.seq,
                "event_fingerprint": event_fingerprint(first),
            }
        },
    )

    checkpoint = JournalCheckpoint.create(
        created_at=60.0,
        peers={"hub-a": _peer(2), "hub-b": _peer(1), "hub-c": _peer(1)},
        events=(*prefix, child),
    )

    expected = fold_observed_state(merge_event_logs(prefix, [child])).to_dict()
    assert first in checkpoint.anchors
    assert checkpoint.observed_state == expected
    contenders = _object_rows(checkpoint.observed_state, "board_conflicts")["t"]["contenders"]
    assert isinstance(contenders, list) and isinstance(contenders[-1], dict)
    assert contenders[-1]["causal_parent_status"] == "verified"


def test_checkpoint_makes_a_later_reference_before_the_causal_horizon_unresolved() -> None:
    first = _hub_event("hub-a", 1, 10.0, EventKind.LEDGER_TASK, task_id="t", status="open")
    checkpoint = JournalCheckpoint.create(
        created_at=30.0,
        peers={"hub-a": _peer(2)},
        events=[
            first,
            _hub_event("hub-a", 2, 20.0, EventKind.LEDGER_TASK, task_id="t", status="working"),
        ],
    )
    child = _hub_event(
        "hub-b",
        1,
        40.0,
        EventKind.LEDGER_TASK,
        task_id="t",
        status="done",
        **{
            TASK_CAUSAL_PARENT_FIELD: {
                "hub_id": first.hub_id,
                "seq": first.seq,
                "event_fingerprint": event_fingerprint(first),
            }
        },
    )

    advanced = JournalCheckpoint.create(
        created_at=50.0,
        peers={"hub-a": _peer(2), "hub-b": _peer(1)},
        events=(*checkpoint.anchors, child),
    )

    assert first not in checkpoint.anchors
    contenders = _object_rows(advanced.observed_state, "board_conflicts")["t"]["contenders"]
    assert isinstance(contenders, list) and isinstance(contenders[-1], dict)
    assert contenders[-1]["causal_parent_status"] == "missing"


def test_checkpoint_uses_latest_local_sequence_when_timestamps_run_backwards() -> None:
    latest = _hub_event(
        "hub-a",
        2,
        10.0,
        EventKind.LEDGER_TASK,
        task_id="t",
        status="latest-sequence",
    )
    checkpoint = JournalCheckpoint.create(
        created_at=30.0,
        peers={"hub-a": _peer(2)},
        events=[
            _hub_event("hub-a", 1, 20.0, EventKind.LEDGER_TASK, task_id="t", status="old"),
            latest,
        ],
    )

    assert checkpoint.anchors == (latest,)
    assert _object_rows(checkpoint.observed_state, "board")["t"]["status"] == "latest-sequence"


def test_checkpoint_preserves_invalid_parent_status_without_following_it() -> None:
    head = _hub_event(
        "hub-a",
        1,
        10.0,
        EventKind.LEDGER_TASK,
        task_id="t",
        **{TASK_CAUSAL_PARENT_FIELD: {"invalid": True}},
    )
    checkpoint = JournalCheckpoint.create(
        created_at=20.0,
        peers={"hub-a": _peer(1)},
        events=[head],
    )

    assert checkpoint.anchors == (head,)
    provenance = _object_rows(checkpoint.observed_state, "board_provenance")
    assert provenance["t"]["causal_parent_status"] == "invalid"


def test_checkpoint_retains_forward_compatible_events_as_opaque_anchors() -> None:
    opaque = _hub_event(
        "hub-a",
        5,
        60.0,
        "mailbox_watermark_v_next",
        identity="agent-a",
        through_seq=4,
    )
    checkpoint = JournalCheckpoint.create(
        created_at=100.0,
        peers={"hub-a": _peer(5), "hub-b": _peer(3)},
        events=(*_prefix_events(), opaque),
    )

    assert opaque in checkpoint.anchors
    assert decode_checkpoint(checkpoint.to_bytes()) == checkpoint
    advanced = JournalCheckpoint.create(
        created_at=200.0,
        peers={"hub-a": _peer(6), "hub-b": _peer(3)},
        events=(
            *checkpoint.anchors,
            _hub_event("hub-a", 6, 70.0, EventKind.LEDGER_TASK, task_id="t2"),
        ),
    )
    assert opaque in advanced.anchors


def test_checkpoint_refuses_unbounded_opaque_anchor_growth() -> None:
    events = [
        _hub_event("hub-a", seq, float(seq), f"future_kind_{seq}")
        for seq in range(1, MAX_OPAQUE_ANCHORS + 2)
    ]

    with pytest.raises(JournalIntegrityError, match="upgrade Fleet's pinned Core"):
        JournalCheckpoint.create(
            created_at=100.0,
            peers={"hub-a": _peer(len(events))},
            events=events,
        )


def test_late_suffix_order_and_release_tombstone_match_full_replay() -> None:
    prefix = _prefix_events()
    first = JournalCheckpoint.create(
        created_at=100.0,
        peers={"hub-a": _peer(4), "hub-b": _peer(3)},
        events=prefix,
    )
    suffix = [
        _hub_event("hub-a", 5, 15.0, EventKind.LEDGER_TASK, task_id="t1", status="middle"),
        _hub_event("hub-a", 6, 35.0, EventKind.CLAIM, task_id="t1", owner="late-alice"),
    ]

    advanced = JournalCheckpoint.create(
        created_at=200.0,
        peers={"hub-a": _peer(6), "hub-b": _peer(3)},
        events=(*first.anchors, *suffix),
    )

    full_state = fold_observed_state(merge_event_logs(prefix, suffix)).to_dict()
    assert advanced.observed_state == full_state
    assert _object_rows(advanced.observed_state, "board")["t1"]["status"] == "done"
    assert advanced.observed_state["observed_claims"] == {}
    assert any(event.kind == EventKind.RELEASE for event in advanced.anchors)


def test_checkpoint_round_trips_through_owner_only_atomic_file(tmp_path: Path) -> None:
    checkpoint = JournalCheckpoint.create(
        created_at=100.0,
        peers={"hub-a": _peer(4), "hub-b": _peer(3)},
        events=_prefix_events(),
    )

    path = write_checkpoint(tmp_path, checkpoint)

    assert path == checkpoint_path(tmp_path)
    assert path.name == "observed.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert load_checkpoint(tmp_path) == checkpoint
    assert decode_checkpoint(checkpoint.to_bytes()) == checkpoint


def test_descriptor_relative_checkpoint_load_handles_missing_leaf_and_read_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = tmp_path / "state"
    checkpoint_dir = state / "checkpoint"
    checkpoint_dir.mkdir(parents=True, mode=0o700)
    state.chmod(0o700)
    root_descriptor = open_owner_directory_nofollow(
        state,
        label="Fleet state directory",
    )
    assert root_descriptor is not None
    try:
        assert load_checkpoint_at(root_descriptor) is None
        path = checkpoint_dir / "observed.json"
        path.write_bytes(b"{}")
        path.chmod(0o600)
        monkeypatch.setattr(
            journal_checkpoint,
            "read_owner_only_file_at",
            lambda *_args, **_kwargs: (_ for _ in ()).throw(
                UnsafeInputFileError("injected checkpoint refusal")
            ),
        )
        with pytest.raises(JournalIntegrityError, match="injected checkpoint refusal"):
            load_checkpoint_at(root_descriptor)
    finally:
        os.close(root_descriptor)


def test_checkpoint_reader_stays_bound_to_validated_directory_during_swap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = tmp_path / "state"
    replacement = tmp_path / "replacement"
    original = tmp_path / "original"
    validated = JournalCheckpoint.create(created_at=1.0, peers={}, events=[])
    replaced = JournalCheckpoint.create(created_at=2.0, peers={}, events=[])
    write_checkpoint(state, validated)
    write_checkpoint(replacement, replaced)

    def swap_then_read(
        directory_descriptor: int,
        name: str,
        *,
        label: str,
        max_bytes: int,
        expected_posix_mode: int,
        require_single_link: bool,
    ) -> bytes:
        state.rename(original)
        replacement.rename(state)
        return read_owner_only_file_at(
            directory_descriptor,
            name,
            label=label,
            max_bytes=max_bytes,
            expected_posix_mode=expected_posix_mode,
            require_single_link=require_single_link,
        )

    monkeypatch.setattr(journal_checkpoint, "read_owner_only_file_at", swap_then_read)

    assert load_checkpoint(state) == validated
    assert decode_checkpoint(checkpoint_path(state).read_bytes()) == replaced


def test_missing_checkpoint_is_none_and_wrong_mode_fails(tmp_path: Path) -> None:
    assert load_checkpoint(tmp_path) is None
    checkpoint_path(tmp_path).parent.mkdir(mode=0o700)
    assert load_checkpoint(tmp_path) is None
    checkpoint = JournalCheckpoint.create(
        created_at=1.0,
        peers={},
        events=[],
    )
    path = write_checkpoint(tmp_path, checkpoint)
    path.chmod(0o644)
    with pytest.raises(JournalIntegrityError, match="mode must be 0600"):
        load_checkpoint(tmp_path)


def test_checkpoint_loader_refuses_links_and_oversized_files(tmp_path: Path) -> None:
    checkpoint = JournalCheckpoint.create(created_at=1.0, peers={}, events=[])
    path = write_checkpoint(tmp_path, checkpoint)
    alias = path.with_name("checkpoint-alias.json")
    os.link(path, alias)
    with pytest.raises(JournalIntegrityError, match="exactly one link"):
        load_checkpoint(tmp_path)

    alias.unlink()
    path.write_bytes(b"x" * (MAX_CHECKPOINT_BYTES + 1))
    path.chmod(0o600)
    with pytest.raises(JournalIntegrityError, match="exceeds"):
        load_checkpoint(tmp_path)


def test_checkpoint_refuses_to_serialize_past_its_read_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    checkpoint = JournalCheckpoint.create(created_at=1.0, peers={}, events=[])
    encoded = checkpoint.to_bytes()
    monkeypatch.setattr(journal_checkpoint, "MAX_CHECKPOINT_BYTES", len(encoded) - 1)

    with pytest.raises(JournalIntegrityError, match="retain the full journal"):
        checkpoint.to_bytes()


def test_checkpoint_loader_refuses_symlinked_parent(tmp_path: Path) -> None:
    target = tmp_path / "target"
    checkpoint = JournalCheckpoint.create(created_at=1.0, peers={}, events=[])
    write_checkpoint(target, checkpoint)
    redirected = tmp_path / "redirected"
    redirected.symlink_to(target, target_is_directory=True)

    with pytest.raises(JournalIntegrityError, match="not a directory"):
        load_checkpoint(redirected)


@pytest.mark.parametrize(
    ("values", "match"),
    [
        ({"cursor": True}, "cursor"),
        ({"base_last_seq": 1}, "base sequence"),
        ({"base_chain_sha256": "a" * 64}, "base sequence"),
        ({"sealed_last_seq": 1}, "sealed sequence"),
        ({"sealed_chain_sha256": "b" * 64}, "sealed sequence"),
        (
            {
                "cursor": 2,
                "base_last_seq": 3,
                "base_chain_sha256": "a" * 64,
                "sealed_last_seq": 3,
                "sealed_chain_sha256": "a" * 64,
            },
            "out of order",
        ),
    ],
)
def test_peer_proof_rejects_invalid_pairs_and_bounds(values: dict[str, object], match: str) -> None:
    fields = _peer(3).to_dict()
    fields.update(values)
    with pytest.raises(JournalIntegrityError, match=match):
        cast(Callable[..., CheckpointPeer], CheckpointPeer)(**fields)


def test_checkpoint_rejects_reordered_excess_and_mismatched_anchors() -> None:
    events = _prefix_events()
    valid = JournalCheckpoint.create(
        created_at=100.0,
        peers={"hub-a": _peer(4), "hub-b": _peer(3)},
        events=events,
    )
    with pytest.raises(JournalIntegrityError, match="duplicated or reordered"):
        JournalCheckpoint(
            created_at=valid.created_at,
            peers=valid.peers,
            anchors=tuple(reversed(valid.anchors)),
            observed_state=valid.observed_state,
        )
    anchors_with_fold_ignored_chat = checkpoint_anchors(events) + (events[-1],)
    ordered = merge_event_logs(anchors_with_fold_ignored_chat)
    with pytest.raises(JournalIntegrityError, match="minimal fold basis"):
        JournalCheckpoint(
            created_at=valid.created_at,
            peers=valid.peers,
            anchors=ordered,
            observed_state=fold_observed_state(ordered).to_dict(),
        )
    excessive = HubEvent(
        hub_id="hub-a",
        seq=99,
        ts=99.0,
        kind=EventKind.LEDGER_PROGRESS,
        payload={"task_id": "t1"},
    )
    with pytest.raises(JournalIntegrityError, match="exceeds"):
        JournalCheckpoint.create(
            created_at=100.0,
            peers=valid.peers,
            events=(*valid.anchors, excessive),
        )
    with pytest.raises(JournalIntegrityError, match="does not match"):
        JournalCheckpoint(
            created_at=valid.created_at,
            peers=valid.peers,
            anchors=valid.anchors,
            observed_state={"board": {}, "progress": [], "observed_claims": {}},
        )


def test_checkpoint_rejects_invalid_peer_and_observed_state_shapes() -> None:
    with pytest.raises(JournalIntegrityError, match="created_at"):
        JournalCheckpoint(float("nan"), {}, (), {})
    with pytest.raises(JournalIntegrityError, match="created_at"):
        JournalCheckpoint(10**400, {}, (), {})
    with pytest.raises(JournalIntegrityError, match="peer ids"):
        JournalCheckpoint(1.0, {"": _peer(0)}, (), {})
    with pytest.raises(JournalIntegrityError, match="peer proofs"):
        JournalCheckpoint(1.0, {"hub-a": cast(CheckpointPeer, "bad")}, (), {})
    with pytest.raises(JournalIntegrityError, match="peers must be an object"):
        JournalCheckpoint(1.0, cast(Mapping[str, CheckpointPeer], []), (), {})
    with pytest.raises(JournalIntegrityError, match="observed_state fields"):
        JournalCheckpoint(1.0, {}, (), {})
    with pytest.raises(JournalIntegrityError, match="observed_state fields"):
        JournalCheckpoint(1.0, {}, (), cast(Mapping[str, object], []))
    with pytest.raises(JournalIntegrityError, match="not strict JSON"):
        JournalCheckpoint(
            1.0,
            {},
            (),
            {"board": {"bad": {1}}, "progress": [], "observed_claims": {}},
        )


def test_checkpoint_accepts_exact_additive_core_state_and_legacy_projection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class AdditiveObservedState:
        def to_dict(self) -> dict[str, object]:
            return {
                "board": {},
                "board_policy": {"mode": "display-only-lww"},
                "board_provenance": {},
                "progress": [],
                "observed_claims": {},
            }

    monkeypatch.setattr(
        "synapse_fleet.journal_checkpoint.fold_observed_state",
        lambda _events: AdditiveObservedState(),
    )
    current = AdditiveObservedState().to_dict()
    legacy = {
        "board": current["board"],
        "progress": current["progress"],
        "observed_claims": current["observed_claims"],
    }

    current_checkpoint = JournalCheckpoint(1.0, {}, (), current)
    legacy_checkpoint = JournalCheckpoint(1.0, {}, (), legacy)

    assert current_checkpoint.observed_state == current
    assert legacy_checkpoint.observed_state == legacy
    assert decode_checkpoint(legacy_checkpoint.to_bytes()) == legacy_checkpoint


def _tampered(checkpoint: JournalCheckpoint, mutate: Callable[[dict[str, Any]], object]) -> bytes:
    document = json.loads(checkpoint.to_bytes())
    mutate(document)
    return json.dumps(document).encode()


def _encode_checkpoint_body(body: object) -> bytes:
    body_bytes = json.dumps(
        body,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")
    envelope = {"checkpoint": body, "sha256": hashlib.sha256(body_bytes).hexdigest()}
    return json.dumps(
        envelope,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")


def test_decoder_rejects_checksum_peer_anchor_and_schema_tampering() -> None:
    checkpoint = JournalCheckpoint.create(
        created_at=100.0,
        peers={"hub-a": _peer(4), "hub-b": _peer(3)},
        events=_prefix_events(),
    )
    with pytest.raises(JournalIntegrityError, match="checksum"):
        decode_checkpoint(
            _tampered(checkpoint, lambda document: document["checkpoint"].update(created_at=101))
        )
    with pytest.raises(JournalIntegrityError, match="envelope fields"):
        decode_checkpoint(_tampered(checkpoint, lambda document: document.update(extra=1)))
    with pytest.raises(JournalIntegrityError, match="checkpoint fields"):
        decode_checkpoint(
            _tampered(checkpoint, lambda document: document["checkpoint"].update(extra=1))
        )


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda body: body.update(version=1), "unsupported"),
        (lambda body: body.update(peers=[]), "peers must be an object"),
        (lambda body: body.update(anchors={}), "anchors must be a list"),
        (lambda body: body.update(observed_state=[]), "observed_state must be an object"),
        (lambda body: body.update(peers={"hub-a": {}}), "peer fields"),
        (lambda body: body["anchors"][0].pop("seq"), "anchor fields"),
        (lambda body: body["anchors"][0].update(hub_id=""), "hub_id"),
        (lambda body: body["anchors"][0].update(kind=3), "kind must be a string"),
        (lambda body: body["anchors"][0].update(payload=[]), "payload must be an object"),
    ],
)
def test_decoder_rejects_checksummed_schema_and_anchor_drift(
    mutate: Callable[[dict[str, Any]], object], match: str
) -> None:
    checkpoint = JournalCheckpoint.create(
        created_at=100.0,
        peers={"hub-a": _peer(4), "hub-b": _peer(3)},
        events=_prefix_events(),
    )
    body = checkpoint.to_dict()
    mutate(body)

    with pytest.raises(JournalIntegrityError, match=match):
        decode_checkpoint(_encode_checkpoint_body(body))


def test_decoder_rejects_invalid_envelope_digest_and_peer_digest() -> None:
    checkpoint = JournalCheckpoint.create(
        created_at=100.0,
        peers={"hub-a": _peer(4), "hub-b": _peer(3)},
        events=_prefix_events(),
    )
    document = json.loads(checkpoint.to_bytes())
    document["sha256"] = "bad"
    with pytest.raises(JournalIntegrityError, match="SHA-256"):
        decode_checkpoint(json.dumps(document).encode())

    body = checkpoint.to_dict()
    peer = _object_rows(body, "peers")["hub-a"]
    peer["base_last_seq"] = 1
    peer["base_chain_sha256"] = "bad"
    with pytest.raises(JournalIntegrityError, match="base_chain_sha256"):
        decode_checkpoint(_encode_checkpoint_body(body))


def test_checkpoint_load_wraps_filesystem_read_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkpoint = JournalCheckpoint.create(created_at=1.0, peers={}, events=[])
    write_checkpoint(tmp_path, checkpoint)

    def fail_checkpoint_read(*_args: object, **_kwargs: object) -> NoReturn:
        raise UnsafeInputFileError("injected checkpoint read refusal")

    monkeypatch.setattr(
        "synapse_fleet.journal_checkpoint.read_owner_only_file_at",
        fail_checkpoint_read,
    )
    with pytest.raises(JournalIntegrityError, match="checkpoint is unreadable"):
        load_checkpoint(tmp_path)


def test_checkpoint_load_wraps_filesystem_metadata_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkpoint = JournalCheckpoint.create(created_at=1.0, peers={}, events=[])
    write_checkpoint(tmp_path, checkpoint)

    def fail_checkpoint_stat(*_args: object, **_kwargs: object) -> NoReturn:
        raise PermissionError("injected checkpoint metadata refusal")

    monkeypatch.setattr(os, "stat", fail_checkpoint_stat)
    with pytest.raises(JournalIntegrityError, match="checkpoint is unreadable"):
        load_checkpoint(tmp_path)


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        (b"{", "invalid JSON"),
        (b'{"checkpoint":{},"checkpoint":{},"sha256":"' + b"0" * 64 + b'"}', "repeats field"),
        (b'{"checkpoint":NaN,"sha256":"' + b"0" * 64 + b'"}', "invalid JSON"),
    ],
)
def test_decoder_rejects_malformed_duplicate_and_nonfinite_json(raw: bytes, match: str) -> None:
    with pytest.raises(JournalIntegrityError, match=match):
        decode_checkpoint(raw)


def _raw_checkpoint(anchors: Sequence[HubEvent]) -> JournalCheckpoint:
    """A checkpoint built without reduction, as an older pinned Core wrote it."""
    ordered = tuple(merge_event_logs(anchors))
    cursors: dict[str, int] = {}
    for event in ordered:
        cursors[event.hub_id] = max(cursors.get(event.hub_id, 0), event.seq)
    return JournalCheckpoint(
        created_at=100.0,
        peers={hub_id: _peer(cursor) for hub_id, cursor in cursors.items()},
        anchors=ordered,
        observed_state=fold_observed_state(ordered).to_dict(),
    )


def test_opaque_anchors_a_newer_core_knows_survive_the_pin_upgrade() -> None:
    """A checkpoint from a Core that did not know these kinds still verifies and compacts."""
    enrolment = _hub_event("hub-a", 5, 50.0, EventKind.IDENTITY_ENROLLMENT, outcome="applied")
    older = _hub_event("hub-a", 6, 60.0, EventKind.ENTITLEMENT_ADVERT, advert={"pool_alias": "a"})
    newer = _hub_event("hub-a", 7, 70.0, EventKind.ENTITLEMENT_ADVERT, advert={"pool_alias": "a"})
    old = _raw_checkpoint((*checkpoint_anchors(_prefix_events()), enrolment, older, newer))
    assert checkpoint_anchors(old.anchors) != old.anchors  # the strict equality refused this

    assert decode_checkpoint(old.to_bytes()) == old
    compacted = JournalCheckpoint.create(
        created_at=200.0, peers=dict(old.peers), events=old.anchors
    )
    kept = {event.identity for event in compacted.anchors}
    assert newer.identity in kept
    assert not {enrolment.identity, older.identity} & kept


def test_the_latest_advertisement_per_hub_and_alias_is_retained() -> None:
    adverts = [
        _hub_event("hub-a", 1, 1.0, EventKind.ENTITLEMENT_ADVERT, advert={"pool_alias": "a"}),
        _hub_event("hub-a", 2, 2.0, EventKind.ENTITLEMENT_ADVERT, advert={"pool_alias": "b"}),
        _hub_event("hub-a", 3, 3.0, EventKind.ENTITLEMENT_ADVERT, advert={"pool_alias": "a"}),
        _hub_event("hub-b", 1, 1.0, EventKind.ENTITLEMENT_ADVERT, advert={"pool_alias": "a"}),
        _hub_event("hub-b", 2, 2.0, EventKind.ENTITLEMENT_ADVERT, advert="malformed"),
    ]
    kept = [(event.hub_id, event.seq) for event in checkpoint_anchors(adverts)]
    assert sorted(kept) == [("hub-a", 2), ("hub-a", 3), ("hub-b", 1), ("hub-b", 2)]


def test_a_surplus_folded_or_unbounded_anchor_is_still_refused() -> None:
    stale_board = _hub_event("hub-a", 5, 5.0, EventKind.LEDGER_TASK, task_id="t1", status="old")
    fresh_board = _hub_event("hub-a", 6, 6.0, EventKind.LEDGER_TASK, task_id="t1", status="new")
    with pytest.raises(JournalIntegrityError, match="not a minimal fold basis"):
        _raw_checkpoint((stale_board, fresh_board))
    flood = [
        _hub_event("hub-a", seq, float(seq), EventKind.IDENTITY_ENROLLMENT, outcome="applied")
        for seq in range(1, MAX_OPAQUE_ANCHORS + 2)
    ]
    with pytest.raises(JournalIntegrityError, match="not a minimal fold basis"):
        _raw_checkpoint(flood)


def test_checkpoint_accepts_explicit_reviewed_max_bytes_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Explicit positive max_bytes works across serialization, file and descriptor APIs."""
    checkpoint = JournalCheckpoint.create(
        created_at=100.0,
        peers={"hub-a": _peer(4), "hub-b": _peer(3)},
        events=_prefix_events(),
    )
    encoded = checkpoint.to_bytes()
    smaller_default = len(encoded) - 1
    monkeypatch.setattr(journal_checkpoint, "MAX_CHECKPOINT_BYTES", smaller_default)

    with pytest.raises(JournalIntegrityError, match=f"exceeds {smaller_default} bytes"):
        checkpoint.to_bytes()

    reviewed_limit = len(encoded) + 64
    assert checkpoint.to_bytes(max_bytes=reviewed_limit) == encoded

    state = tmp_path / "state"
    write_checkpoint(state, checkpoint, max_bytes=reviewed_limit)
    with pytest.raises(JournalIntegrityError, match="exceeds"):
        load_checkpoint(state)
    assert load_checkpoint(state, max_bytes=reviewed_limit) == checkpoint

    root_descriptor = open_owner_directory_nofollow(state, label="Fleet state directory")
    assert root_descriptor is not None
    try:
        journal_checkpoint.write_checkpoint_at(
            root_descriptor, checkpoint, max_bytes=reviewed_limit
        )
        with pytest.raises(JournalIntegrityError, match="exceeds"):
            load_checkpoint_at(root_descriptor)
        assert load_checkpoint_at(root_descriptor, max_bytes=reviewed_limit) == checkpoint
    finally:
        os.close(root_descriptor)


@pytest.mark.parametrize("bad_limit", [0, -1, True, False, "1024"])
def test_checkpoint_rejects_invalid_max_bytes_override(tmp_path: Path, bad_limit: object) -> None:
    """Non-positive or boolean max_bytes limits are rejected before I/O."""
    checkpoint = JournalCheckpoint.create(created_at=1.0, peers={}, events=[])
    untyped = not isinstance(bad_limit, int)
    limit = cast(int, bad_limit)
    with raises_for_invalid_argument(ValueError, match="positive integer", untyped=untyped):
        checkpoint.to_bytes(max_bytes=limit)
    with raises_for_invalid_argument(ValueError, match="positive integer", untyped=untyped):
        write_checkpoint(tmp_path, checkpoint, max_bytes=limit)
    with raises_for_invalid_argument(ValueError, match="positive integer", untyped=untyped):
        load_checkpoint(tmp_path, max_bytes=limit)
    assert not checkpoint_path(tmp_path).exists()


INSTANCE = JournalInstance(instance="89abcdef" * 4, floor=12)


def _bound_peer(cursor: int, instance: JournalInstance = INSTANCE) -> CheckpointPeer:
    return CheckpointPeer(
        cursor=cursor,
        base_last_seq=0,
        base_chain_sha256=None,
        sealed_last_seq=0,
        sealed_chain_sha256=None,
        journal_instance=instance,
    )


def _checkpoint(**peers: CheckpointPeer) -> JournalCheckpoint:
    return JournalCheckpoint.create(
        created_at=100.0,
        peers=peers or {"hub-a": _peer(4), "hub-b": _peer(3)},
        events=_prefix_events(),
    )


def _legacy_bytes(checkpoint: JournalCheckpoint) -> bytes:
    """Return the version-two document an older Fleet wrote for ``checkpoint``."""
    body = checkpoint.to_dict()
    body["version"] = 2
    del body["min_reader_version"]
    for peer in _object_rows(body, "peers").values():
        del peer["journal_instance"]
    return _encode_checkpoint_body(body)


def _write_raw(state: Path, name: str, raw: bytes) -> Path:
    directory = state / "checkpoint"
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = directory / name
    path.write_bytes(raw)
    path.chmod(0o600)
    return path


def test_checkpoint_writes_version_three_with_its_reader_and_bound_peers() -> None:
    """A new checkpoint names its reader and carries each peer's binding."""
    checkpoint = _checkpoint(**{"hub-a": _bound_peer(4), "hub-b": _peer(3)})
    body = checkpoint.to_dict()
    assert CHECKPOINT_VERSION == 3
    assert body["version"] == 3
    assert body["min_reader_version"] == 3
    peers = _object_rows(body, "peers")
    assert peers["hub-a"]["journal_instance"] == {
        "instance": INSTANCE.instance,
        "floor": 12,
    }
    assert peers["hub-b"]["journal_instance"] is None
    assert decode_checkpoint(checkpoint.to_bytes()) == checkpoint


def test_legacy_checkpoint_is_read_only_from_its_own_file_and_version(tmp_path: Path) -> None:
    """An older Fleet's observed-v2.json still loads, with every peer unbound."""
    checkpoint = _checkpoint()
    _write_raw(tmp_path, LEGACY_CHECKPOINT_FILE_NAME, _legacy_bytes(checkpoint))

    loaded = load_checkpoint(tmp_path)

    assert loaded == checkpoint
    assert all(peer.journal_instance is None for peer in loaded.peers.values())
    assert decode_checkpoint(_legacy_bytes(checkpoint), legacy=True) == checkpoint


def test_legacy_reader_refuses_current_keys_and_other_versions() -> None:
    """The legacy path is exact: version two only, with no version-three keys."""
    checkpoint = _checkpoint()
    with pytest.raises(JournalIntegrityError, match="journal checkpoint fields are invalid"):
        decode_checkpoint(checkpoint.to_bytes(), legacy=True)

    body = json.loads(_legacy_bytes(checkpoint))["checkpoint"]
    body["peers"]["hub-a"]["journal_instance"] = None
    with pytest.raises(JournalIntegrityError, match="peer fields"):
        decode_checkpoint(_encode_checkpoint_body(body), legacy=True)

    body = json.loads(_legacy_bytes(checkpoint))["checkpoint"]
    body["version"] = 1
    with pytest.raises(JournalIntegrityError, match="unsupported journal checkpoint version 1"):
        decode_checkpoint(_encode_checkpoint_body(body), legacy=True)

    body = json.loads(_legacy_bytes(checkpoint))["checkpoint"]
    body["created_at"] = 5.0
    tampered = json.dumps({"checkpoint": body, "sha256": "0" * 64}).encode()
    with pytest.raises(JournalIntegrityError, match="checksum"):
        decode_checkpoint(tampered, legacy=True)


def test_current_file_refuses_a_version_two_body() -> None:
    """observed.json never holds version two; that version lives only in the legacy file."""
    with pytest.raises(JournalIntegrityError, match="unsupported journal checkpoint version 2"):
        decode_checkpoint(_legacy_bytes(_checkpoint()))


def test_current_peer_proof_requires_its_journal_instance() -> None:
    """A version-three peer proof without the instance key is refused."""
    body = _checkpoint().to_dict()
    del _object_rows(body, "peers")["hub-a"]["journal_instance"]
    with pytest.raises(JournalIntegrityError, match="peer fields"):
        decode_checkpoint(_encode_checkpoint_body(body))

    body = _checkpoint().to_dict()
    _object_rows(body, "peers")["hub-a"]["journal_instance"] = {"instance": "z" * 32, "floor": 1}
    with pytest.raises(JournalIntegrityError, match="32 lowercase hexadecimal"):
        decode_checkpoint(_encode_checkpoint_body(body))

    with pytest.raises(JournalIntegrityError, match="journal instance or null"):
        CheckpointPeer(
            cursor=1,
            base_last_seq=0,
            base_chain_sha256=None,
            sealed_last_seq=0,
            sealed_chain_sha256=None,
            journal_instance=cast(JournalInstance, "a" * 32),
        )


def test_writing_a_checkpoint_removes_the_legacy_file_after_the_current_one(tmp_path: Path) -> None:
    """Both writers remove observed-v2.json once observed.json is durable."""
    checkpoint = _checkpoint()
    legacy = _write_raw(
        tmp_path / "by-path", LEGACY_CHECKPOINT_FILE_NAME, _legacy_bytes(checkpoint)
    )
    write_checkpoint(tmp_path / "by-path", checkpoint)
    assert not legacy.exists()
    assert load_checkpoint(tmp_path / "by-path") == checkpoint

    state = tmp_path / "held"
    legacy = _write_raw(state, LEGACY_CHECKPOINT_FILE_NAME, _legacy_bytes(checkpoint))
    state.chmod(0o700)
    root_descriptor = open_owner_directory_nofollow(state, label="Fleet state directory")
    assert root_descriptor is not None
    try:
        journal_checkpoint.write_checkpoint_at(root_descriptor, checkpoint)
        assert not legacy.exists()
        assert load_checkpoint_at(root_descriptor) == checkpoint
    finally:
        os.close(root_descriptor)


def test_legacy_file_is_removed_only_after_the_current_write_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed current write leaves the legacy checkpoint in place and readable."""
    checkpoint = _checkpoint()
    legacy = _write_raw(tmp_path, LEGACY_CHECKPOINT_FILE_NAME, _legacy_bytes(checkpoint))

    def refuse(*_args: object, **_kwargs: object) -> NoReturn:
        raise JournalIntegrityError("cannot persist journal checkpoint")

    monkeypatch.setattr(journal_checkpoint, "atomic_replace_bytes", refuse)
    with pytest.raises(JournalIntegrityError, match="cannot persist"):
        write_checkpoint(tmp_path, checkpoint)
    assert legacy.exists()
    monkeypatch.undo()
    assert load_checkpoint(tmp_path) == checkpoint


def test_crash_window_with_both_files_reads_the_current_checkpoint(tmp_path: Path) -> None:
    """A crash after the current write and before the unlink still reads version three."""
    current = _checkpoint(**{"hub-a": _bound_peer(4), "hub-b": _peer(3)})
    stale = JournalCheckpoint.create(created_at=50.0, peers={}, events=[])
    _write_raw(tmp_path, LEGACY_CHECKPOINT_FILE_NAME, _legacy_bytes(stale))
    _write_raw(tmp_path, "observed.json", current.to_bytes())

    assert load_checkpoint(tmp_path) == current


def test_unreadable_current_checkpoint_never_falls_back_to_the_legacy_one(tmp_path: Path) -> None:
    """A corrupt or unsafe observed.json refuses even beside a valid legacy file."""
    checkpoint = _checkpoint()
    _write_raw(tmp_path, LEGACY_CHECKPOINT_FILE_NAME, _legacy_bytes(checkpoint))
    current = _write_raw(tmp_path, "observed.json", b"{")
    with pytest.raises(JournalIntegrityError, match="invalid JSON"):
        load_checkpoint(tmp_path)

    current.write_bytes(checkpoint.to_bytes())
    current.chmod(0o644)
    with pytest.raises(JournalIntegrityError, match="mode must be 0600"):
        load_checkpoint(tmp_path)


def test_newer_checkpoint_declaring_this_reader_is_read_as_version_three() -> None:
    """A newer writer that declares reader three is read, and rewritten, as version three."""
    checkpoint = _checkpoint(**{"hub-a": _bound_peer(4), "hub-b": _peer(3)})
    body = checkpoint.to_dict()
    body["version"] = 4
    body["min_reader_version"] = 3
    body["future_summary"] = [1, 2, 3]

    decoded = decode_checkpoint(_encode_checkpoint_body(body))

    assert decoded == checkpoint
    rewritten = json.loads(decoded.to_bytes())["checkpoint"]
    assert rewritten["version"] == 3
    assert "future_summary" not in rewritten


def test_newer_checkpoint_needing_a_newer_reader_names_both_versions() -> None:
    """A checkpoint only a newer Fleet can read refuses with the reader it needs."""
    body = _checkpoint().to_dict()
    body["version"] = 5
    body["min_reader_version"] = 4
    with pytest.raises(
        JournalIntegrityError,
        match=(
            "journal checkpoint version 5 needs a reader of version 4; this Fleet reads version 3$"
        ),
    ):
        decode_checkpoint(_encode_checkpoint_body(body))


def test_current_checkpoint_must_declare_its_own_reader() -> None:
    """Version three must declare min_reader_version three, exactly."""
    body = _checkpoint().to_dict()
    body["min_reader_version"] = 2
    with pytest.raises(JournalIntegrityError, match="must declare min_reader_version 3"):
        decode_checkpoint(_encode_checkpoint_body(body))

    body = _checkpoint().to_dict()
    del body["min_reader_version"]
    with pytest.raises(JournalIntegrityError, match="journal checkpoint fields are invalid"):
        decode_checkpoint(_encode_checkpoint_body(body))

    body = _checkpoint().to_dict()
    body["created_at"] = 7.0
    tampered = json.dumps({"checkpoint": body, "sha256": "0" * 64}).encode()
    with pytest.raises(JournalIntegrityError, match="checksum"):
        decode_checkpoint(tampered)


def test_checkpoint_body_that_is_not_an_object_refuses() -> None:
    """The envelope's checkpoint member must be a JSON object."""
    raw = json.dumps({"checkpoint": [], "sha256": "0" * 64}).encode()
    with pytest.raises(JournalIntegrityError, match="journal checkpoint fields are invalid"):
        decode_checkpoint(raw)
