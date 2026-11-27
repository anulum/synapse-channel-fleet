# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — verified journal/status gate for federated OTel
"""Exercise complete inputs and every fail-closed snapshot boundary."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest
from synapse_channel.core.merkle import build_root

from otel_test_support import HUB_A, HUB_B, NOW, federated_logs, write_federated_state
from synapse_fleet.journal_checkpoint import JournalCheckpoint
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_lock import JournalLockError
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_retention import prune_before_checkpoint
from synapse_fleet.otel_journal import MAX_STATUS_BYTES, load_federated_journal
from synapse_fleet.peer_journal import PeerJournal


def _status_path(state: Path) -> Path:
    return state / "status.json"


def _mutate_status(state: Path, mutate: object) -> None:
    path = _status_path(state)
    document = json.loads(path.read_text(encoding="utf-8"))
    assert callable(mutate)
    mutate(document)
    path.write_text(json.dumps(document), encoding="utf-8")


def test_complete_fresh_journals_bind_status_and_merkle_roots(tmp_path: Path) -> None:
    state = tmp_path / "state"
    write_federated_state(state)

    snapshot = load_federated_journal(state, clock=lambda: NOW)

    assert snapshot.local_id == "fleet-observer"
    assert snapshot.captured_at == NOW
    assert snapshot.graph_event_count == 7
    assert tuple(hub.hub_id for hub in snapshot.hubs) == (HUB_A, HUB_B)
    assert snapshot.logs() == federated_logs()
    for hub in snapshot.hubs:
        assert hub.cursor == hub.last_seq == hub.events[-1].seq
        assert hub.first_seq == 1
        assert hub.event_count == len(hub.events)
        assert hub.merkle_root == build_root(hub.events).root
        assert hub.last_success_at == NOW - 2


@pytest.mark.parametrize(
    ("keyword", "value", "match"),
    [
        ("max_nodes", -1, "maximum OTel graph nodes"),
        ("max_nodes", True, "maximum OTel graph nodes"),
        ("max_status_age", -1.0, "maximum status age"),
        ("max_status_age", float("inf"), "maximum status age"),
        ("max_clock_skew", -0.1, "maximum clock skew"),
        ("max_clock_skew", float("nan"), "maximum clock skew"),
    ],
)
def test_caller_bounds_are_validated_before_filesystem_access(
    tmp_path: Path, keyword: str, value: object, match: str
) -> None:
    with pytest.raises(ValueError, match=match):
        load_federated_journal(tmp_path / "absent", **{keyword: value})  # type: ignore[arg-type] # malformed bound is intentional


def test_state_directory_must_be_real_not_missing_or_symlink(tmp_path: Path) -> None:
    with pytest.raises(JournalIntegrityError, match="real directory"):
        load_federated_journal(tmp_path / "missing")

    target = tmp_path / "target"
    write_federated_state(target)
    alias = tmp_path / "alias"
    alias.symlink_to(target, target_is_directory=True)
    with pytest.raises(JournalIntegrityError, match="real directory"):
        load_federated_journal(alias)


@pytest.mark.parametrize(
    ("written_at", "clock", "match"),
    [
        (NOW - 400, NOW, "status snapshot is stale"),
        (NOW + 1, NOW, "timestamp is in the future"),
    ],
)
def test_status_freshness_is_required(
    tmp_path: Path, written_at: float, clock: float, match: str
) -> None:
    state = tmp_path / "state"
    write_federated_state(state, written_at=written_at, last_success_at=written_at)
    with pytest.raises(JournalIntegrityError, match=match):
        load_federated_journal(state, clock=lambda: clock)


def test_each_peer_success_must_be_fresh_and_precede_status(tmp_path: Path) -> None:
    stale = tmp_path / "stale"
    write_federated_state(stale, last_success_at=NOW - 500)
    with pytest.raises(JournalIntegrityError, match="success is stale"):
        load_federated_journal(stale, clock=lambda: NOW)

    future = tmp_path / "future"
    write_federated_state(future, written_at=NOW - 2, last_success_at=NOW - 1)
    with pytest.raises(JournalIntegrityError, match="follows status write"):
        load_federated_journal(future, clock=lambda: NOW)


@pytest.mark.parametrize(
    ("caught_up", "failures", "skews", "match"),
    [
        (False, 0, {HUB_A: 0.0, HUB_B: 0.0}, "caught-up drain"),
        (True, 1, {HUB_A: 0.0, HUB_B: 0.0}, "non-zero sync failure"),
        (True, 0, {HUB_A: None, HUB_B: 0.0}, "finite number"),
        (True, 0, {HUB_A: 6.0, HUB_B: 0.0}, "exceeds"),
    ],
)
def test_peer_drain_failure_and_clock_evidence_fail_closed(
    tmp_path: Path,
    caught_up: bool,
    failures: int,
    skews: dict[str, float | None],
    match: str,
) -> None:
    state = tmp_path / "state"
    write_federated_state(
        state,
        caught_up=caught_up,
        failures=failures,
        skews=skews,
    )
    with pytest.raises(JournalIntegrityError, match=match):
        load_federated_journal(state, clock=lambda: NOW)


def test_status_peer_set_and_cursor_must_match_journals(tmp_path: Path) -> None:
    missing = tmp_path / "missing-peer"
    write_federated_state(missing)
    _mutate_status(missing, lambda document: document["peers"].pop())
    with pytest.raises(JournalIntegrityError, match="exactly match"):
        load_federated_journal(missing, clock=lambda: NOW)

    wrong_cursor = tmp_path / "wrong-cursor"
    write_federated_state(wrong_cursor)
    _mutate_status(
        wrong_cursor,
        lambda document: document["peers"][0].__setitem__("cursor", 999),
    )
    with pytest.raises(JournalIntegrityError, match="disagree"):
        load_federated_journal(wrong_cursor, clock=lambda: NOW)


def test_status_strict_json_refuses_duplicate_peer_and_unsafe_file(tmp_path: Path) -> None:
    duplicate = tmp_path / "duplicate"
    write_federated_state(duplicate)
    _status_path(duplicate).write_text(
        '{"local_id":"fleet","written_at":1,"written_at":2,"peers":[]}',
        encoding="utf-8",
    )
    with pytest.raises(JournalIntegrityError, match="repeats field"):
        load_federated_journal(duplicate, clock=lambda: NOW)

    symlink = tmp_path / "symlink"
    write_federated_state(symlink)
    status = _status_path(symlink)
    backup = symlink / "status-real.json"
    status.rename(backup)
    status.symlink_to(backup)
    with pytest.raises(JournalIntegrityError, match="regular non-symlink"):
        load_federated_journal(symlink, clock=lambda: NOW)


def test_union_node_bound_and_journal_writer_lock_are_enforced(tmp_path: Path) -> None:
    bounded = tmp_path / "bounded"
    write_federated_state(bounded)
    with pytest.raises(JournalIntegrityError, match="exceeds the 6-event"):
        load_federated_journal(bounded, max_nodes=6, clock=lambda: NOW)
    assert load_federated_journal(bounded, max_nodes=0, clock=lambda: NOW).graph_event_count == 7
    assert load_federated_journal(bounded, max_nodes=None, clock=lambda: NOW).graph_event_count == 7

    locked = tmp_path / "locked"
    journal = write_federated_state(locked)
    with journal.writer_lock("test-owner"), pytest.raises(JournalLockError):
        load_federated_journal(locked, clock=lambda: NOW)


def test_retention_pruned_history_is_refused(tmp_path: Path) -> None:
    state = tmp_path / "state"
    journal = write_federated_state(
        state,
        policy=JournalPolicy(segment_max_events=1, segment_max_bytes=1_000_000),
    )
    with journal.writer_lock("test-prune"):
        journal.create_checkpoint(clock=lambda: NOW - 1)
        reports = prune_before_checkpoint(journal)
    assert reports and all(report.base_last_seq > 0 for report in reports)

    with pytest.raises(JournalIntegrityError, match="history was pruned"):
        load_federated_journal(state, clock=lambda: NOW)


def test_snapshot_requires_two_healthy_peer_journals(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Refuse a single peer or a peer whose retained journal is corrupt."""
    one_peer = tmp_path / "one-peer"
    logs = federated_logs()
    write_federated_state(one_peer, logs={HUB_A: logs[HUB_A]})
    with pytest.raises(JournalIntegrityError, match="at least two peer journals"):
        load_federated_journal(one_peer, clock=lambda: NOW)

    corrupt = tmp_path / "corrupt"
    write_federated_state(corrupt)
    (corrupt / "journal" / f"{HUB_A}.jsonl").write_text("{not-json}\n", encoding="utf-8")
    with pytest.raises(JournalIntegrityError, match="corrupt"):
        load_federated_journal(corrupt, clock=lambda: NOW)

    unhealthy = tmp_path / "unhealthy"
    journal = write_federated_state(unhealthy)
    with journal.writer_lock("checkpoint-before-cursor-race"):
        journal.create_checkpoint(clock=lambda: NOW - 1)
    journal_type = type(journal)
    verified_checkpoint = journal_type.verified_checkpoint

    def mutate_cursor_after_checkpoint(instance: PeerJournal) -> JournalCheckpoint | None:
        checkpoint = verified_checkpoint(instance)
        (unhealthy / "cursor" / f"{HUB_A}.cursor").write_text("999", encoding="ascii")
        return checkpoint

    monkeypatch.setattr(journal_type, "verified_checkpoint", mutate_cursor_after_checkpoint)
    with pytest.raises(JournalIntegrityError, match="not healthy"):
        load_federated_journal(unhealthy, clock=lambda: NOW)


@pytest.mark.parametrize("failure", ("missing", "oversized", "utf16", "array"))
def test_status_file_is_bounded_utf8_object_evidence(tmp_path: Path, failure: str) -> None:
    """Reject absent, oversized, non-UTF-8, and non-object status snapshots."""
    state = tmp_path / "state"
    write_federated_state(state)
    status = _status_path(state)
    match = ""
    if failure == "missing":
        status.unlink()
        match = "unavailable"
    elif failure == "oversized":
        status.write_bytes(b"x" * (MAX_STATUS_BYTES + 1))
        match = "size bound"
    elif failure == "utf16":
        status.write_bytes('{"local_id":"fleet"}'.encode("utf-16"))
        match = "strict JSON"
    else:
        status.write_text("[]", encoding="utf-8")
        match = "JSON object"
    with pytest.raises(JournalIntegrityError, match=match):
        load_federated_journal(state, clock=lambda: NOW)


@pytest.mark.parametrize(
    ("mutation", "match"),
    (
        (lambda document: document.__setitem__("local_id", ""), "local_id"),
        (lambda document: document.__setitem__("peers", {}), "peers must be a list"),
        (lambda document: document["peers"].__setitem__(0, "bad"), "peer row"),
        (lambda document: document["peers"][0].__setitem__("peer_id", ""), "peer id"),
        (
            lambda document: document["peers"].append(dict(document["peers"][0])),
            "repeats peer",
        ),
        (lambda document: document["peers"][0].__setitem__("cursor", True), "cursor"),
    ),
)
def test_status_envelope_and_peer_rows_are_exact(
    tmp_path: Path,
    mutation: object,
    match: str,
) -> None:
    """Reject ambiguous envelope and per-peer status types before export."""
    state = tmp_path / "state"
    write_federated_state(state)
    _mutate_status(state, mutation)
    with pytest.raises(JournalIntegrityError, match=match):
        load_federated_journal(state, clock=lambda: NOW)


def test_status_reader_refuses_same_size_metadata_change(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Detect a status mutation even when its byte count stays unchanged."""
    state = tmp_path / "state"
    write_federated_state(state)
    real_fstat = os.fstat
    calls = 0

    def changing_fstat(descriptor: int) -> os.stat_result | SimpleNamespace:
        nonlocal calls
        metadata = real_fstat(descriptor)
        if os.readlink(f"/proc/self/fd/{descriptor}") != str(_status_path(state)):
            return metadata
        calls += 1
        if calls != 2:
            return metadata
        return SimpleNamespace(
            st_mode=metadata.st_mode,
            st_dev=metadata.st_dev,
            st_ino=metadata.st_ino,
            st_size=metadata.st_size,
            st_mtime_ns=metadata.st_mtime_ns + 1,
            st_ctime_ns=metadata.st_ctime_ns,
        )

    monkeypatch.setattr(os, "fstat", changing_fstat)
    with pytest.raises(JournalIntegrityError, match="changed while it was read"):
        load_federated_journal(state, clock=lambda: NOW)


@pytest.mark.parametrize(
    ("failure", "match"),
    (
        ("nonregular", "regular non-symlink"),
        ("size", "size bound"),
    ),
)
def test_status_reader_rechecks_descriptor_metadata_after_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
    match: str,
) -> None:
    """Reject a status descriptor that changes type or size after preflight."""
    state = tmp_path / "state"
    write_federated_state(state)
    real_fstat = os.fstat

    def changed_descriptor(descriptor: int) -> os.stat_result | SimpleNamespace:
        metadata = real_fstat(descriptor)
        if os.readlink(f"/proc/self/fd/{descriptor}") != str(_status_path(state)):
            return metadata
        mode = metadata.st_mode
        size = metadata.st_size
        if failure == "nonregular":
            mode = stat.S_IFDIR | 0o700
        else:
            size = MAX_STATUS_BYTES + 1
        return SimpleNamespace(
            st_mode=mode,
            st_dev=metadata.st_dev,
            st_ino=metadata.st_ino,
            st_size=size,
            st_mtime_ns=metadata.st_mtime_ns,
            st_ctime_ns=metadata.st_ctime_ns,
        )

    monkeypatch.setattr(os, "fstat", changed_descriptor)
    with pytest.raises(JournalIntegrityError, match=match):
        load_federated_journal(state, clock=lambda: NOW)


def test_status_reader_translates_open_and_descriptor_setup_failures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fail closed on a replacement race and close a descriptor after setup failure."""
    state = tmp_path / "state"
    write_federated_state(state)
    status = _status_path(state)
    real_open = os.open

    def fail_status_open(
        path: str | os.PathLike[str], flags: int, *args: int, **kwargs: int
    ) -> int:
        if Path(path) == status or (Path(path).name == status.name and "dir_fd" in kwargs):
            raise FileNotFoundError("injected replacement race")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", fail_status_open)
    with pytest.raises(JournalIntegrityError, match="snapshot is unavailable"):
        load_federated_journal(state, clock=lambda: NOW)

    monkeypatch.setattr(os, "open", real_open)
    real_close = os.close
    closed: list[int] = []

    def fail_fdopen(*_args: object, **_kwargs: object) -> None:
        raise OSError("injected descriptor setup failure")

    def record_close(descriptor: int) -> None:
        closed.append(descriptor)
        real_close(descriptor)

    monkeypatch.setattr(os, "fdopen", fail_fdopen)
    monkeypatch.setattr(os, "close", record_close)
    with pytest.raises(JournalIntegrityError, match="snapshot is unreadable"):
        load_federated_journal(state, clock=lambda: NOW)
    assert closed


def test_status_reader_rejects_an_oversized_descriptor_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Enforce the byte limit again on data returned by the opened descriptor."""
    state = tmp_path / "state"
    write_federated_state(state)
    real_fdopen = os.fdopen

    class OversizedReader:
        """Wrap a real descriptor while injecting an over-limit read."""

        def __init__(self, descriptor: int) -> None:
            self._handle = real_fdopen(descriptor, "rb", closefd=True)

        def __enter__(self) -> OversizedReader:
            return self

        def __exit__(self, *_args: object) -> None:
            self._handle.close()

        def read(self, _size: int) -> bytes:
            return b"x" * (MAX_STATUS_BYTES + 1)

        def fileno(self) -> int:
            return self._handle.fileno()

    def oversized_fdopen(descriptor: int, *_args: object, **_kwargs: object) -> OversizedReader:
        return OversizedReader(descriptor)

    monkeypatch.setattr(os, "fdopen", oversized_fdopen)
    with pytest.raises(JournalIntegrityError, match="size bound"):
        load_federated_journal(state, clock=lambda: NOW)


def test_live_reader_succeeds_under_held_writer_lock_and_validates_boolean_flags(
    tmp_path: Path,
) -> None:
    """Live opt-in matches the locked snapshot while a daemon holds the writer lock."""
    from typing import cast

    state = tmp_path / "state"
    journal = write_federated_state(state)
    locked_snapshot = load_federated_journal(state, clock=lambda: NOW)
    assert locked_snapshot.pruned_window is False

    with journal.writer_lock("live-sync-daemon"):
        live_snapshot = load_federated_journal(
            state,
            clock=lambda: NOW,
            allow_live_reader=True,
        )
    assert live_snapshot == locked_snapshot

    with pytest.raises(ValueError, match="allow_live_reader"):
        load_federated_journal(state, allow_live_reader=cast("bool", 1))
    with pytest.raises(ValueError, match="allow_pruned_window"):
        load_federated_journal(state, allow_pruned_window=cast("bool", "yes"))


def test_live_reader_refuses_active_prune_corrupt_peer_and_bounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live snapshots fail closed on active prune, corrupt mirror, bad id, or node cap."""
    from synapse_fleet import otel_journal as otel_journal_module

    state = tmp_path / "state"
    write_federated_state(state)

    with pytest.raises(JournalIntegrityError, match="exceeds the 6-event"):
        load_federated_journal(state, max_nodes=6, clock=lambda: NOW, allow_live_reader=True)

    with monkeypatch.context() as ctx:
        ctx.setattr(otel_journal_module, "prune_pending_at", lambda _fd, peer: peer == HUB_A)
        with pytest.raises(JournalIntegrityError, match="active prune"):
            load_federated_journal(state, clock=lambda: NOW, allow_live_reader=True)

    with monkeypatch.context() as ctx:
        ctx.setattr(
            otel_journal_module,
            "retained_peers_at",
            lambda _fd: (_ for _ in ()).throw(ValueError("bad peer")),
        )
        with pytest.raises(JournalIntegrityError, match="invalid identifier"):
            load_federated_journal(state, clock=lambda: NOW, allow_live_reader=True)

    with monkeypatch.context() as ctx:
        ctx.setattr(otel_journal_module, "open_owner_directory_nofollow", lambda *_a, **_k: None)
        with pytest.raises(JournalIntegrityError, match="unavailable"):
            load_federated_journal(state, clock=lambda: NOW, allow_live_reader=True)

    corrupt = tmp_path / "corrupt"
    write_federated_state(corrupt)
    (corrupt / "journal" / f"{HUB_A}.jsonl").write_text("{broken\n", encoding="utf-8")
    with pytest.raises(JournalIntegrityError, match="not healthy"):
        load_federated_journal(corrupt, clock=lambda: NOW, allow_live_reader=True)

    wrong_cursor = tmp_path / "wrong-cursor"
    write_federated_state(wrong_cursor)
    _mutate_status(wrong_cursor, lambda doc: doc["peers"][0].__setitem__("cursor", 999))
    with pytest.raises(JournalIntegrityError, match="disagree"):
        load_federated_journal(wrong_cursor, clock=lambda: NOW, allow_live_reader=True)


def test_live_reader_retries_concurrent_status_updates_and_fails_closed_when_unstable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Retry a live read when status rotates mid-pass, and fail closed after bounded retries."""
    from synapse_fleet import otel_journal as otel_journal_module

    state = tmp_path / "state"
    write_federated_state(state)

    # Case 1: One status rotation after inspecting peers retries and succeeds.
    real_status_changed = otel_journal_module._status_changed_at
    checks = 0

    def flip_once(fd: int, expected: bytes) -> bool:
        nonlocal checks
        checks += 1
        if checks == 1:
            return True
        return real_status_changed(fd, expected)

    with monkeypatch.context() as ctx:
        ctx.setattr(otel_journal_module, "_status_changed_at", flip_once)
        snap = load_federated_journal(state, clock=lambda: NOW, allow_live_reader=True)
    assert snap.graph_event_count == 7
    assert checks == 2

    # Case 2: Transient unhealthy peer or cursor mismatch during a live write retries cleanly.
    real_inspect = otel_journal_module.inspect_peer_in_root
    inspect_calls = 0

    def transient_unhealthy(fd: int, peer_id: str, checkpoint: JournalCheckpoint | None):
        nonlocal inspect_calls
        inspect_calls += 1
        report, events = real_inspect(fd, peer_id, checkpoint)
        if inspect_calls == 1:
            from dataclasses import replace

            return replace(report, status="cursor_behind", detail="mid-write"), events
        if inspect_calls == 2:
            from dataclasses import replace

            return replace(report, cursor=999), events
        return report, events

    flip_calls = 0

    def changed_for_first_two(fd: int, expected: bytes) -> bool:
        nonlocal flip_calls
        flip_calls += 1
        if flip_calls <= 2:
            return True
        return real_status_changed(fd, expected)

    with monkeypatch.context() as ctx:
        ctx.setattr(otel_journal_module, "inspect_peer_in_root", transient_unhealthy)
        ctx.setattr(otel_journal_module, "_status_changed_at", changed_for_first_two)
        snap = load_federated_journal(state, clock=lambda: NOW, allow_live_reader=True)
    assert snap.graph_event_count == 7

    # Case 3: Persistent instability across all attempts fails closed.
    with monkeypatch.context() as ctx:
        ctx.setattr(otel_journal_module, "_status_changed_at", lambda _fd, _raw: True)
        with pytest.raises(JournalIntegrityError, match="changed concurrently"):
            load_federated_journal(state, clock=lambda: NOW, allow_live_reader=True)

    # Case 4: Unreadable status during stability check is treated as changed -> fails closed.
    real_load_raw = otel_journal_module._load_status_raw_at
    raw_calls = 0

    def fail_on_recheck(fd: int) -> bytes:
        nonlocal raw_calls
        raw_calls += 1
        if raw_calls % 2 == 0:
            raise JournalIntegrityError("vanished during replace")
        return real_load_raw(fd)

    with monkeypatch.context() as ctx:
        ctx.setattr(otel_journal_module, "_load_status_raw_at", fail_on_recheck)
        with pytest.raises(JournalIntegrityError, match="changed concurrently"):
            load_federated_journal(state, clock=lambda: NOW, allow_live_reader=True)


def test_pruned_window_opt_in_reads_retained_suffix_in_locked_and_live_modes(
    tmp_path: Path,
) -> None:
    """Explicit allow_pruned_window exports verified retained suffixes after pruning."""
    from synapse_channel.core.journal import EventKind

    from otel_test_support import stored

    state = tmp_path / "state"
    journal = write_federated_state(
        state,
        policy=JournalPolicy(segment_max_events=1, segment_max_bytes=1_000_000),
    )
    with journal.writer_lock("prune-and-append"):
        journal.create_checkpoint(clock=lambda: NOW - 5)
        reports = prune_before_checkpoint(journal)
        pruned_by_peer = {report.peer_id: report.base_last_seq for report in reports}
        assert all(seq > 0 for seq in pruned_by_peer.values())
        next_a = pruned_by_peer[HUB_A] + 1
        next_b = pruned_by_peer[HUB_B] + 1
        journal.append_events(
            HUB_A,
            [stored(next_a, NOW - 3, EventKind.CLAIM, task_id="post-prune", status="claimed")],
        )
        journal.append_events(
            HUB_B,
            [stored(next_b, NOW - 2, EventKind.CLAIM, task_id="post-prune-b", status="claimed")],
        )

    _mutate_status(
        state,
        lambda doc: [
            row.__setitem__("cursor", pruned_by_peer[row["peer_id"]] + 1) for row in doc["peers"]
        ],
    )

    with pytest.raises(JournalIntegrityError, match="history was pruned"):
        load_federated_journal(state, clock=lambda: NOW)

    locked = load_federated_journal(state, clock=lambda: NOW, allow_pruned_window=True)
    assert locked.pruned_window is True
    for hub in locked.hubs:
        assert hub.pruned_through_seq == pruned_by_peer[hub.hub_id]
        assert hub.first_seq == hub.pruned_through_seq + 1
        assert hub.last_seq == hub.cursor == hub.pruned_through_seq + 1
        assert hub.event_count == 1

    with journal.writer_lock("live-daemon"):
        live = load_federated_journal(
            state,
            clock=lambda: NOW,
            allow_live_reader=True,
            allow_pruned_window=True,
        )
    assert live == locked

    # Also check suffix start mismatch check in _build_hub_snapshot fail-closed path
    from synapse_fleet.otel_journal import _build_hub_snapshot

    with pytest.raises(JournalIntegrityError, match="pruned horizon"):
        _build_hub_snapshot(
            peer_id=HUB_A,
            events=(stored(10, NOW - 2, EventKind.CLAIM, task_id="gap"),),
            journal_cursor=10,
            pruned_through=4,
            peer_status={
                "peer_id": HUB_A,
                "cursor": 10,
                "consecutive_failures": 0,
                "caught_up": True,
                "clock_skew_seconds": 0.0,
                "last_success_at": NOW - 2,
            },
            written_at=NOW - 1,
            captured_at=NOW,
            age_limit=300.0,
            skew_limit=5.0,
        )
