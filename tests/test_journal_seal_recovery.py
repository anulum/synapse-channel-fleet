# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — write-ahead segment seal recovery and atomic temp-file tests
"""Verify SIGKILL crash recovery across all seal boundaries and temp-file safety."""

from __future__ import annotations

import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import NoReturn, cast

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import StoredEvent

from hang_guard import HANG_GUARD_SECONDS
from journal_test_support import journal_path, segment_dir, segment_paths
from synapse_fleet import journal_seal_recovery
from synapse_fleet.journal_atomic import open_owner_directory_nofollow
from synapse_fleet.journal_codec import JournalIntegrityError, encode_event_batch
from synapse_fleet.journal_filesystem import stat_at
from synapse_fleet.journal_manifest import SegmentManifest, SegmentRecord
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_seal_plan import (
    MAX_SEAL_PLAN_BYTES,
    SEAL_PLAN_FILE_NAME,
    SealPlan,
    decode_seal_plan,
    is_atomic_temp_name,
    load_seal_plan,
    seal_plan_path,
    write_seal_plan,
    write_seal_plan_at,
)
from synapse_fleet.journal_seal_recovery import (
    recover_seal,
    recover_seal_at,
    seal_pending_at,
)
from synapse_fleet.journal_segments import write_manifest
from synapse_fleet.journal_snapshot import (
    SEAL_PENDING_STATUS,
    read_mirror_plan,
    read_mirror_reports,
)
from synapse_fleet.peer_journal import PeerJournal
from synapse_fleet.safe_input_files import UnsafeInputFileError


def _event(seq: int) -> StoredEvent:
    return StoredEvent(
        seq,
        1000.0 + seq,
        EventKind.LEDGER_TASK,
        {"task_id": "t", "status": f"s{seq}"},
    )


def _sample_record(seq: int = 1) -> tuple[bytes, SegmentRecord]:
    raw, _ = encode_event_batch("hub-b", [_event(seq)], after_seq=seq - 1)
    record = SegmentRecord.create(
        ordinal=seq,
        first_seq=seq,
        last_seq=seq,
        event_count=1,
        data=raw,
        previous_chain_sha256=None,
    )
    return raw, record


def _encode_plan_body(body: dict[str, object]) -> bytes:
    canonical = json.dumps(
        body,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")
    envelope = {"plan": body, "sha256": hashlib.sha256(canonical).hexdigest()}
    return (
        json.dumps(
            envelope,
            allow_nan=False,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
        + b"\n"
    )


@pytest.mark.parametrize(
    ("leased", "crash_point"),
    [
        (True, "after-plan"),
        (True, "after-rename"),
        (True, "after-chmod"),
        (True, "after-manifest"),
        (False, "after-rename"),
        (False, "after-manifest"),
    ],
)
def test_sigkill_during_segment_seal_recovers_cleanly(
    tmp_path: Path, leased: bool, crash_point: str
) -> None:
    """Real SIGKILL at every seal boundary recovers on restart without data loss."""
    state = tmp_path / "state"
    PeerJournal(state)

    child = """
import os
import signal
import sys
from synapse_channel.federation_api.models import EventKind, StoredEvent
from synapse_fleet import journal_segments
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.peer_journal import PeerJournal

state_dir = sys.argv[1]
mode = sys.argv[2]
crash_point = sys.argv[3]

if crash_point == "after-plan":
    orig_plan = journal_segments.write_seal_plan
    orig_plan_at = journal_segments.write_seal_plan_at

    def kill_after_plan(*args, **kwargs):
        res = orig_plan(*args, **kwargs)
        os.kill(os.getpid(), signal.SIGKILL)
        return res

    def kill_after_plan_at(*args, **kwargs):
        res = orig_plan_at(*args, **kwargs)
        os.kill(os.getpid(), signal.SIGKILL)
        return res

    journal_segments.write_seal_plan = kill_after_plan
    journal_segments.write_seal_plan_at = kill_after_plan_at
elif crash_point == "after-rename":
    orig_rename = journal_segments.durable_rename
    orig_rename_at = journal_segments.durable_rename_at

    def kill_after_rename(*args, **kwargs):
        res = orig_rename(*args, **kwargs)
        os.kill(os.getpid(), signal.SIGKILL)
        return res

    def kill_after_rename_at(*args, **kwargs):
        res = orig_rename_at(*args, **kwargs)
        os.kill(os.getpid(), signal.SIGKILL)
        return res

    journal_segments.durable_rename = kill_after_rename
    journal_segments.durable_rename_at = kill_after_rename_at
elif crash_point == "after-chmod":
    orig_chmod = journal_segments.seal_read_only
    orig_chmod_at = journal_segments.seal_read_only_at

    def kill_after_chmod(*args, **kwargs):
        res = orig_chmod(*args, **kwargs)
        os.kill(os.getpid(), signal.SIGKILL)
        return res

    def kill_after_chmod_at(*args, **kwargs):
        res = orig_chmod_at(*args, **kwargs)
        os.kill(os.getpid(), signal.SIGKILL)
        return res

    journal_segments.seal_read_only = kill_after_chmod
    journal_segments.seal_read_only_at = kill_after_chmod_at
else:
    orig_write = journal_segments.write_manifest
    orig_replace = journal_segments.atomic_replace_bytes_at

    def kill_after_manifest(*args, **kwargs):
        res = orig_write(*args, **kwargs)
        os.kill(os.getpid(), signal.SIGKILL)
        return res

    def kill_after_manifest_at(*args, **kwargs):
        res = orig_replace(*args, **kwargs)
        os.kill(os.getpid(), signal.SIGKILL)
        return res

    journal_segments.write_manifest = kill_after_manifest
    journal_segments.atomic_replace_bytes_at = kill_after_manifest_at

event = StoredEvent(1, 1001.0, EventKind.LEDGER_TASK, {"task_id": "t", "status": "s1"})
if mode == "leased":
    journal = PeerJournal(
        state_dir,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=1),
    )
    with journal.writer_lock("crashing-seal"):
        journal.append_events("hub-b", [event])
else:
    journal = PeerJournal(state_dir)
    journal.append_events("hub-b", [event])
    journal.seal_active("hub-b", force=True)
"""
    proc = subprocess.run(
        [sys.executable, "-c", child, str(state), "leased" if leased else "unleased", crash_point],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert proc.returncode in (-signal.SIGKILL, 128 + signal.SIGKILL), proc.stderr
    plan_file = seal_plan_path(segment_dir(state))
    assert plan_file.is_file()

    # Read-only snapshot reports seal_pending and mutates nothing on disk.
    snapshot = read_mirror_reports(state, ["hub-b"])
    assert snapshot.reports is not None
    assert snapshot.reports["hub-b"].status == SEAL_PENDING_STATUS
    assert "interrupted seal awaits recovery" in snapshot.reports["hub-b"].detail
    with pytest.raises(JournalIntegrityError, match="interrupted seal awaits recovery"):
        read_mirror_plan(state)
    assert plan_file.is_file()

    # Recovery (leased or standalone) reconciles the interrupted seal and allows further appends.
    restarted = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=1),
    )
    if leased:
        with restarted.writer_lock("recovery"):
            assert [ev.seq for ev in restarted.read_events("hub-b")] == [1]
            assert restarted.append_events("hub-b", [_event(2)]) == 2
            assert [ev.seq for ev in restarted.read_events("hub-b")] == [1, 2]
            ckpt = restarted.create_checkpoint(clock=lambda: 2000.0)
            assert restarted.verified_checkpoint() == ckpt
    else:
        assert [ev.seq for ev in restarted.read_events("hub-b")] == [1]
        assert restarted.append_events("hub-b", [_event(2)]) == 2
        assert [ev.seq for ev in restarted.read_events("hub-b")] == [1, 2]
    assert not plan_file.exists()
    for path in segment_paths(state):
        assert stat.S_IMODE(path.stat().st_mode) == 0o400


@pytest.mark.parametrize(
    "temp_name",
    [
        f".manifest.json.{'a' * 32}.tmp",
        f".prune-plan-v1.json.{'b' * 32}.tmp",
        f".seal-plan-v1.json.{'c' * 32}.tmp",
    ],
)
def test_stale_atomic_temp_files_report_pending_and_sweep_on_recovery(
    tmp_path: Path, temp_name: str
) -> None:
    """Verified owner-only stale atomic temp files are swept; arbitrary files stay refused."""
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=1),
    )
    journal.append_events("hub-b", [_event(1)])
    peer_dir = segment_dir(state)
    temp_path = peer_dir / temp_name
    temp_path.write_bytes(b"interrupted atomic write")
    temp_path.chmod(0o600)

    # Read-only inspection flags seal_pending without mutating disk.
    snapshot = read_mirror_reports(state, ["hub-b"])
    assert snapshot.reports is not None
    assert snapshot.reports["hub-b"].status == SEAL_PENDING_STATUS
    assert temp_path.is_file()
    with pytest.raises(JournalIntegrityError, match="unlisted entries"):
        journal.read_events("hub-b", recover=False)

    # Recovery sweeps the verified atomic temp file cleanly.
    with journal.writer_lock("sweep"):
        assert [ev.seq for ev in journal.read_events("hub-b")] == [1]
        assert journal.verified_checkpoint() is None
    assert not temp_path.exists()

    # Non-matching temp names (wrong prefix, length, or case) are NEVER swept and fail closed.
    for rejected in (
        f".other.json.{'d' * 32}.tmp",
        f".manifest.json.{'a' * 31}.tmp",
        f".manifest.json.{'a' * 33}.tmp",
        f".manifest.json.{'A' * 32}.tmp",
        ".manifest.json.abcd.tmp",
    ):
        assert is_atomic_temp_name(rejected) is False
    bogus = peer_dir / f".other.json.{'d' * 32}.tmp"
    bogus.write_bytes(b"stranger")
    bogus.chmod(0o600)
    with pytest.raises(JournalIntegrityError, match="unlisted entries"):
        journal.read_events("hub-b")
    assert bogus.is_file()


@pytest.mark.parametrize("fault", ["symlink", "directory", "hardlink", "mode"])
def test_unsafe_atomic_temp_files_fail_closed_without_deletion(tmp_path: Path, fault: str) -> None:
    """Symlinked, directory, hardlinked, or wrong-mode temp files are refused untouched."""
    state = tmp_path / "state"
    journal = PeerJournal(
        state,
        policy=JournalPolicy(segment_max_bytes=1, segment_max_events=1),
    )
    journal.append_events("hub-b", [_event(1)])
    peer_dir = segment_dir(state)
    temp_path = peer_dir / f".manifest.json.{'f' * 32}.tmp"
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"keep-me")
    victim.chmod(0o600)

    if fault == "symlink":
        temp_path.symlink_to(victim)
        match = "not a regular file"
    elif fault == "directory":
        temp_path.mkdir(mode=0o700)
        match = "not a regular file"
    elif fault == "hardlink":
        os.link(victim, temp_path)
        match = "exactly one link"
    else:
        temp_path.write_bytes(b"loose-mode")
        temp_path.chmod(0o644)
        match = "mode must be 0600"

    # Read-only reports mark the peer unhealthy (not seal_pending) without mutating disk.
    snapshot = read_mirror_reports(state, ["hub-b"])
    assert snapshot.reports is not None
    assert snapshot.reports["hub-b"].healthy is False
    assert snapshot.reports["hub-b"].status != SEAL_PENDING_STATUS

    with pytest.raises(JournalIntegrityError, match=match):
        journal.read_events("hub-b")
    assert os.path.lexists(temp_path)
    assert victim.read_bytes() == b"keep-me"


def test_seal_plan_validation_and_codec_refusals(tmp_path: Path) -> None:
    """SealPlan constructor, decoder, and file loaders refuse malformed inputs fail-closed."""
    _raw, record = _sample_record(1)
    source_bytes = b""
    target_bytes = SegmentManifest(peer_id="hub-b").append(record).to_bytes()
    plan = SealPlan.create(
        peer_id="hub-b",
        source_manifest=source_bytes,
        target_manifest=target_bytes,
        record=record,
    )
    assert decode_seal_plan(plan.to_bytes()) == plan

    with pytest.raises(JournalIntegrityError, match="peer_id"):
        replace(plan, peer_id="../bad")
    with pytest.raises(JournalIntegrityError, match="lowercase SHA-256"):
        replace(plan, source_manifest_sha256="not-a-digest")
    with pytest.raises(JournalIntegrityError, match="must differ"):
        replace(plan, target_manifest_sha256=plan.source_manifest_sha256)
    with pytest.raises(JournalIntegrityError, match="record is invalid"):
        SealPlan(
            peer_id="hub-b",
            source_manifest_sha256=plan.source_manifest_sha256,
            target_manifest_sha256=plan.target_manifest_sha256,
            record=cast("SegmentRecord", "bad"),
        )

    assert load_seal_plan(tmp_path / "missing") is None
    peer_dir = tmp_path / "peer"
    peer_dir.mkdir(mode=0o700)
    assert load_seal_plan(peer_dir) is None
    write_seal_plan(peer_dir, plan)
    assert load_seal_plan(peer_dir) == plan
    with pytest.raises(JournalIntegrityError, match="unfinished journal seal plan"):
        write_seal_plan(peer_dir, plan)

    fd = open_owner_directory_nofollow(peer_dir, label="peer dir")
    assert fd is not None
    try:
        with pytest.raises(JournalIntegrityError, match="unfinished journal seal plan"):
            write_seal_plan_at(fd, plan)
    finally:
        os.close(fd)

    # Mode and oversize refusal
    plan_file = seal_plan_path(peer_dir)
    plan_file.chmod(0o644)
    with pytest.raises(JournalIntegrityError, match="unreadable"):
        load_seal_plan(peer_dir)
    plan_file.chmod(0o600)
    plan_file.write_bytes(b"x" * (MAX_SEAL_PLAN_BYTES + 1))
    with pytest.raises(JournalIntegrityError, match="unreadable"):
        load_seal_plan(peer_dir)

    # Decoder refusals
    with pytest.raises(JournalIntegrityError, match="invalid JSON"):
        decode_seal_plan(b"{")
    with pytest.raises(JournalIntegrityError, match="repeats field"):
        decode_seal_plan(b'{"plan":{},"plan":{},"sha256":"' + b"0" * 64 + b'"}')
    with pytest.raises(JournalIntegrityError, match="invalid JSON"):
        decode_seal_plan(b'{"plan":NaN,"sha256":"' + b"0" * 64 + b'"}')
    with pytest.raises(JournalIntegrityError, match="envelope fields"):
        decode_seal_plan(b'{"plan":{}}')
    with pytest.raises(JournalIntegrityError, match="plan fields"):
        decode_seal_plan(b'{"plan":{},"sha256":"' + b"0" * 64 + b'"}')
    tampered = json.loads(plan.to_bytes())
    tampered["sha256"] = "0" * 64
    with pytest.raises(JournalIntegrityError, match="checksum"):
        decode_seal_plan(json.dumps(tampered).encode("ascii"))
    bad_ver = plan.to_dict()
    bad_ver["version"] = 2
    with pytest.raises(JournalIntegrityError, match="unsupported"):
        decode_seal_plan(_encode_plan_body(bad_ver))
    bool_ver = plan.to_dict()
    bool_ver["version"] = True
    with pytest.raises(JournalIntegrityError, match="unsupported"):
        decode_seal_plan(_encode_plan_body(bool_ver))


@pytest.mark.parametrize(
    ("corruption", "match"),
    [
        ("wrong-peer", "peer does not match"),
        ("both", "both locations"),
        ("neither", "neither location"),
        ("byte-count", "byte count changed"),
        ("checksum", "checksum changed"),
        ("metadata", "metadata disagrees"),
        ("target-mismatch", "disagrees with plan"),
        ("committed-retains-active", "still retains active journal"),
        ("committed-missing-segment", "missing segment"),
        ("third-manifest", "neither transaction state"),
        ("non-regular-segment", "not a regular file"),
    ],
)
def test_corrupt_seal_transactions_fail_closed_preserving_plan(
    tmp_path: Path, corruption: str, match: str
) -> None:
    """Every inconsistent seal recovery state fails closed without deleting the seal plan."""
    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-b", [_event(1)])
    raw = journal_path(state).read_bytes()
    record = SegmentRecord.create(
        ordinal=1,
        first_seq=1,
        last_seq=1,
        event_count=1,
        data=raw,
        previous_chain_sha256=None,
    )
    target = SegmentManifest(peer_id="hub-b").append(record)
    plan = SealPlan.create(
        peer_id="hub-b",
        source_manifest=b"",
        target_manifest=target.to_bytes(),
        record=record,
    )
    peer_dir = segment_dir(state)
    peer_dir.mkdir(parents=True, mode=0o700)

    if corruption == "wrong-peer":
        write_seal_plan(peer_dir, replace(plan, peer_id="hub-c"))
    elif corruption == "both":
        write_seal_plan(peer_dir, plan)
        (peer_dir / record.filename).write_bytes(raw)
        (peer_dir / record.filename).chmod(0o400)
    elif corruption == "neither":
        write_seal_plan(peer_dir, plan)
        journal_path(state).unlink()
    elif corruption == "byte-count":
        write_seal_plan(peer_dir, plan)
        journal_path(state).unlink()
        seg = peer_dir / record.filename
        seg.write_bytes(raw + b" ")
        seg.chmod(0o400)
    elif corruption == "checksum":
        write_seal_plan(peer_dir, plan)
        journal_path(state).unlink()
        seg = peer_dir / record.filename
        seg.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        seg.chmod(0o400)
    elif corruption == "metadata":
        bad_record = SegmentRecord.create(
            ordinal=1,
            first_seq=1,
            last_seq=1,
            event_count=2,
            data=raw,
            previous_chain_sha256=None,
        )
        bad_target = SegmentManifest(peer_id="hub-b").append(bad_record)
        write_seal_plan(
            peer_dir,
            SealPlan.create(
                peer_id="hub-b",
                source_manifest=b"",
                target_manifest=bad_target.to_bytes(),
                record=bad_record,
            ),
        )
        journal_path(state).rename(peer_dir / bad_record.filename)
    elif corruption == "target-mismatch":
        write_seal_plan(peer_dir, replace(plan, target_manifest_sha256="e" * 64))
        journal_path(state).rename(peer_dir / record.filename)
    elif corruption == "committed-retains-active":
        write_seal_plan(peer_dir, plan)
        (peer_dir / record.filename).write_bytes(raw)
        (peer_dir / record.filename).chmod(0o400)
        write_manifest(peer_dir, target)
    elif corruption == "committed-missing-segment":
        write_seal_plan(peer_dir, plan)
        journal_path(state).unlink()
        write_manifest(peer_dir, target)
    elif corruption == "third-manifest":
        write_seal_plan(peer_dir, plan)
        third = SegmentManifest(peer_id="hub-b", next_ordinal=9)
        write_manifest(peer_dir, third)
    else:
        write_seal_plan(peer_dir, plan)
        journal_path(state).unlink()
        (peer_dir / record.filename).mkdir(mode=0o700)

    with pytest.raises(JournalIntegrityError, match=match):
        recover_seal(journal_path(state), peer_dir, "hub-b")
    assert seal_plan_path(peer_dir).is_file()


def test_seal_pending_and_recovery_missing_levels_and_error_wrapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing layout levels return False; OS and unsafe-read failures stay bounded."""
    state = tmp_path / "state"
    state.mkdir(mode=0o700)

    def check_pending() -> bool:
        root = open_owner_directory_nofollow(state, label="Fleet state directory")
        assert root is not None
        try:
            return seal_pending_at(root, "hub-b")
        finally:
            os.close(root)

    def run_recover_at() -> bool:
        root = open_owner_directory_nofollow(state, label="Fleet state directory")
        assert root is not None
        try:
            return recover_seal_at(root, "hub-b")
        finally:
            os.close(root)

    assert check_pending() is False
    assert run_recover_at() is False
    (state / "journal").mkdir(mode=0o700)
    assert check_pending() is False
    assert run_recover_at() is False
    (state / "journal" / "segments").mkdir(mode=0o700)
    assert check_pending() is False
    assert run_recover_at() is False
    assert recover_seal(journal_path(state), segment_dir(state), "hub-b") is False

    peer_dir = segment_dir(state)
    peer_dir.mkdir(mode=0o700)
    assert check_pending() is False
    assert run_recover_at() is False

    # Unreadable segment directory in both sweep and pending checks
    def fail_names(_fd: int) -> NoReturn:
        raise OSError("injected names refusal")

    with monkeypatch.context() as patch:
        patch.setattr(journal_seal_recovery, "names_at", fail_names)
        with pytest.raises(JournalIntegrityError, match="is unreadable"):
            check_pending()
        with pytest.raises(JournalIntegrityError, match="is unreadable"):
            run_recover_at()

    # Unreadable metadata on temp file and regular-file checks, plus foreign uid
    temp_name = f".manifest.json.{'1' * 32}.tmp"
    (peer_dir / temp_name).write_bytes(b"tmp")
    (peer_dir / temp_name).chmod(0o600)

    orig_stat_at = stat_at

    def fail_temp_stat(fd: int, name: str) -> os.stat_result:
        if name == temp_name:
            raise OSError("injected temp stat refusal")
        return orig_stat_at(fd, name)

    with monkeypatch.context() as patch:
        patch.setattr(journal_seal_recovery, "stat_at", fail_temp_stat)
        with pytest.raises(JournalIntegrityError, match="metadata is unreadable"):
            run_recover_at()

    def foreign_uid_stat(fd: int, name: str) -> os.stat_result:
        res = orig_stat_at(fd, name)
        if name == temp_name:
            return os.stat_result(
                (
                    res.st_mode,
                    res.st_ino,
                    res.st_dev,
                    res.st_nlink,
                    os.geteuid() + 1,
                    res.st_gid,
                    res.st_size,
                    res.st_atime,
                    res.st_mtime,
                    res.st_ctime,
                )
            )
        return res

    with monkeypatch.context() as patch:
        patch.setattr(journal_seal_recovery, "stat_at", foreign_uid_stat)
        with pytest.raises(JournalIntegrityError, match="effective user"):
            run_recover_at()

    # Non-POSIX branch skips uid/mode checks while still enforcing regular single-link file
    nt_dir_fd = open_owner_directory_nofollow(peer_dir, label="peer dir")
    assert nt_dir_fd is not None
    try:
        captured_meta = orig_stat_at(nt_dir_fd, temp_name)
        with monkeypatch.context() as patch:
            patch.setattr(journal_seal_recovery, "stat_at", lambda _fd, _name: captured_meta)
            patch.setattr(os, "name", "nt")
            journal_seal_recovery._validate_atomic_temp_at(nt_dir_fd, temp_name)
    finally:
        os.close(nt_dir_fd)

    # Path-based recover_seal refuses missing active parent without leaking descriptors
    with pytest.raises(JournalIntegrityError):
        recover_seal(tmp_path / "missing_journal" / "hub-b.jsonl", peer_dir, "hub-b")

    # Clean up the valid temp file
    assert run_recover_at() is True

    journal = PeerJournal(state)
    journal.append_events("hub-b", [_event(1)])

    # Roll-forward UnsafeInputFileError + regular_file_exists_at OSError + load_seal_plan OSError
    raw_active = journal_path(state).read_bytes()
    rec = SegmentRecord.create(
        ordinal=1,
        first_seq=1,
        last_seq=1,
        event_count=1,
        data=raw_active,
        previous_chain_sha256=None,
    )
    target = SegmentManifest(peer_id="hub-b").append(rec)
    plan = SealPlan.create(
        peer_id="hub-b",
        source_manifest=b"",
        target_manifest=target.to_bytes(),
        record=rec,
    )
    write_seal_plan(peer_dir, plan)
    journal_path(state).rename(peer_dir / rec.filename)

    def fail_seg_read(*_args: object, **_kwargs: object) -> NoReturn:
        raise UnsafeInputFileError("injected roll-forward refusal")

    with monkeypatch.context() as patch:
        patch.setattr(journal_seal_recovery, "read_owner_only_file_at", fail_seg_read)
        with pytest.raises(JournalIntegrityError, match="injected roll-forward refusal"):
            run_recover_at()

    def fail_active_stat(fd: int, name: str) -> os.stat_result:
        if name == "hub-b.jsonl":
            raise OSError("injected active stat refusal")
        return orig_stat_at(fd, name)

    with monkeypatch.context() as patch:
        patch.setattr(journal_seal_recovery, "stat_at", fail_active_stat)
        with pytest.raises(JournalIntegrityError, match="metadata is unreadable"):
            run_recover_at()

    # OSError in load_seal_plan_at
    from synapse_fleet import journal_seal_plan

    def fail_plan_stat(fd: int, name: str) -> os.stat_result:
        if name == SEAL_PLAN_FILE_NAME:
            raise OSError("injected plan stat refusal")
        return orig_stat_at(fd, name)

    with monkeypatch.context() as patch:
        patch.setattr(journal_seal_plan, "stat_at", fail_plan_stat)
        with pytest.raises(JournalIntegrityError, match="seal plan is unreadable"):
            load_seal_plan(peer_dir)

    # Finally recover cleanly!
    assert run_recover_at() is True
    assert [ev.seq for ev in journal.read_events("hub-b")] == [1]


def _traced_seal(state: Path, trace: Path, api: str, delay: str = "") -> list[str]:
    """Prepare a real seal with directory metadata calls recorded for synchronization."""
    script = """
import os, sys
from pathlib import Path
from synapse_fleet.journal_atomic import open_owner_directory_nofollow
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_policy import JournalPolicy
from synapse_fleet.journal_segments import seal_active_segment, seal_active_segment_at

state = Path(sys.argv[1])
try:
    if sys.argv[2] == "path":
        seal_active_segment(state / "journal/hub-b.jsonl", state / "journal/segments/hub-b",
                            "hub-b", JournalPolicy(), force=True)
    else:
        root = open_owner_directory_nofollow(state, label="journal state")
        try:
            seal_active_segment_at(root, "hub-b", JournalPolicy(), force=True)
        finally:
            os.close(root)
except JournalIntegrityError as exc:
    print(exc)
"""
    options = ["-e", delay] if delay else []
    return [
        "strace",
        "-qq",
        "-P",
        str(segment_dir(state)),
        "-o",
        str(trace),
        "-e",
        "trace=%stat,%fstat,newfstatat,statx",
        *options,
        sys.executable,
        "-c",
        script,
        str(state),
        api,
    ]


@pytest.mark.parametrize(
    "api,change,expected",
    [
        ("path", "manifest", "journal seal source changed"),
        ("descriptor", "manifest", "journal seal source changed"),
        ("descriptor", "collision", "segment destination already exists"),
        ("descriptor", "permission", "cannot inspect segment destination"),
    ],
)
def test_seal_refuses_an_independent_change_before_commit(
    tmp_path: Path, api: str, change: str, expected: str
) -> None:
    """Change real metadata after inventory and preserve the uncommitted active file."""
    census, state = tmp_path / "census", tmp_path / "state"
    for root in (census, state):
        PeerJournal(root).append_events("hub-b", [_event(1)])
        segment_dir(root).mkdir(mode=0o700)
    active = journal_path(state).read_bytes()
    assert active == journal_path(census).read_bytes()
    baseline = tmp_path / "baseline.trace"
    result = subprocess.run(
        _traced_seal(census, baseline, api),
        text=True,
        capture_output=True,
        check=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert not result.stdout
    destination = segment_dir(state) / segment_paths(census)[0].name
    calls = baseline.read_text().splitlines()
    leaf = "manifest.json" if change == "manifest" else destination.name
    indexes = [i for i, line in enumerate(calls) if f'"{leaf}"' in line]
    boundary = indexes[1 if change == "manifest" else 0]
    syscall = calls[boundary].split("(", 1)[0]
    count = sum(line.startswith(syscall + "(") for line in calls[: boundary + 1])
    delay = f"inject={syscall}:delay_enter=3s:when={count}"
    trace = tmp_path / "change.trace"
    directory = segment_dir(state)
    replacement = SegmentManifest(peer_id="hub-b", next_ordinal=2)
    # Keep durable writes out of the delay window on shared disks.
    prepared = tmp_path / "prepared"
    if change == "manifest":
        write_manifest(prepared, replacement)
    elif change == "collision":
        prepared.write_bytes(b"existing")
    process = subprocess.Popen(
        _traced_seal(state, trace, api, delay),
        text=True,
        start_new_session=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + HANG_GUARD_SECONDS
        while not trace.exists() or len(trace.read_text().splitlines()) < boundary:
            assert process.poll() is None and time.monotonic() < deadline
            time.sleep(0.005)
        if change == "permission":
            directory.chmod(0o600)
        elif change == "collision":
            prepared.rename(destination)
        else:
            (prepared / "manifest.json").replace(directory / "manifest.json")
        stdout, stderr = process.communicate(timeout=HANG_GUARD_SECONDS)
        assert process.returncode == 0, stderr
        assert expected in stdout, stdout
        assert "DELAYED" in trace.read_text().splitlines()[boundary]
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate(timeout=HANG_GUARD_SECONDS)
        directory.chmod(0o700)
    assert journal_path(state).read_bytes() == active
    assert not seal_plan_path(directory).exists()
    if change == "collision":
        assert destination.read_bytes() == b"existing"
    else:
        assert not destination.exists()
    if change == "manifest":
        assert (directory / "manifest.json").read_bytes() == replacement.to_bytes()
