# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for atomic journal metadata storage
"""Real file modes, replacements, renames, removals, and injected failures."""

import os
import stat
from types import SimpleNamespace

import pytest

from synapse_fleet import journal_atomic
from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    durable_rename,
    durable_rmdir,
    durable_unlink,
    ensure_owner_directory,
    open_owner_subdirectory_nofollow,
    seal_read_only,
)
from synapse_fleet.journal_codec import JournalIntegrityError


def test_atomic_replace_is_owner_only_and_leaves_no_temporary(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_bytes(b"old")

    atomic_replace_bytes(path, b"new\n", label="manifest")

    assert path.read_bytes() == b"new\n"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert list(tmp_path.glob(".manifest.json.*.tmp")) == []


def test_directory_preparation_creates_owner_only_layout(tmp_path):
    path = tmp_path / "segments" / "hub-b"

    ensure_owner_directory(path, label="segment directory")
    ensure_owner_directory(path, label="segment directory")

    assert stat.S_IMODE(path.stat().st_mode) == 0o700


def test_directory_preparation_refuses_redirected_components(tmp_path):
    target = tmp_path / "redirect-target"
    target.mkdir(mode=0o755)
    redirected = tmp_path / "state"
    redirected.symlink_to(target, target_is_directory=True)

    with pytest.raises(JournalIntegrityError, match="cannot prepare"):
        ensure_owner_directory(redirected, label="Fleet state directory")

    assert stat.S_IMODE(target.stat().st_mode) == 0o755
    assert list(target.iterdir()) == []


def test_directory_preparation_refuses_redirected_parent(tmp_path):
    target = tmp_path / "redirect-target"
    target.mkdir(mode=0o755)
    redirected = tmp_path / "state"
    redirected.symlink_to(target, target_is_directory=True)

    with pytest.raises(JournalIntegrityError, match="cannot prepare"):
        ensure_owner_directory(redirected / "journal", label="peer-journal directory")

    assert not (target / "journal").exists()


def test_directory_preparation_refuses_anchor_and_missing_secure_primitives(tmp_path, monkeypatch):
    with pytest.raises(JournalIntegrityError, match="filesystem anchor"):
        ensure_owner_directory(tmp_path.anchor, label="Fleet state directory")

    monkeypatch.setattr(journal_atomic, "_DIRECTORY_NOFOLLOW", 0)
    with pytest.raises(JournalIntegrityError, match="secure directory traversal"):
        ensure_owner_directory(tmp_path / "state", label="Fleet state directory")


def test_owner_directory_open_distinguishes_anchor_missing_and_non_directory(tmp_path, monkeypatch):
    with pytest.raises(JournalIntegrityError, match="filesystem anchor"):
        journal_atomic.open_owner_directory_nofollow(
            tmp_path.anchor,
            label="Fleet state directory",
        )

    with pytest.raises(JournalIntegrityError, match="path is missing"):
        journal_atomic.open_owner_directory_nofollow(
            tmp_path / "missing",
            label="Fleet state directory",
        )

    target = tmp_path / "state"
    target.mkdir(mode=0o700)
    metadata = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid())
    monkeypatch.setattr(journal_atomic.os, "fstat", lambda _descriptor: metadata)
    with pytest.raises(JournalIntegrityError, match="path component is not a directory"):
        journal_atomic.open_owner_directory_nofollow(
            target,
            label="Fleet state directory",
        )


def test_owner_subdirectory_open_validates_relative_child(tmp_path, monkeypatch):
    child = tmp_path / "child"
    child.mkdir(mode=0o700)
    parent_descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        child_descriptor = open_owner_subdirectory_nofollow(
            parent_descriptor,
            child.name,
            label="child directory",
        )
        assert child_descriptor is not None
        os.close(child_descriptor)

        assert (
            open_owner_subdirectory_nofollow(
                parent_descriptor,
                "missing",
                label="child directory",
                missing_ok=True,
            )
            is None
        )
        with pytest.raises(JournalIntegrityError, match="path is missing"):
            open_owner_subdirectory_nofollow(
                parent_descriptor,
                "missing",
                label="child directory",
            )
        with pytest.raises(JournalIntegrityError, match="relative leaf"):
            open_owner_subdirectory_nofollow(
                parent_descriptor,
                "nested/child",
                label="child directory",
            )

        child.chmod(0o755)
        with pytest.raises(JournalIntegrityError, match="mode 0700"):
            open_owner_subdirectory_nofollow(
                parent_descriptor,
                child.name,
                label="child directory",
            )

        child.chmod(0o700)
        metadata = SimpleNamespace(st_mode=stat.S_IFREG | 0o700, st_uid=os.geteuid())
        monkeypatch.setattr(journal_atomic.os, "fstat", lambda _descriptor: metadata)
        with pytest.raises(JournalIntegrityError, match="not a directory"):
            open_owner_subdirectory_nofollow(
                parent_descriptor,
                child.name,
                label="child directory",
            )
    finally:
        os.close(parent_descriptor)


def test_owner_subdirectory_open_fails_closed_without_secure_capability(tmp_path, monkeypatch):
    parent_descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    monkeypatch.setattr(journal_atomic, "_DIRECTORY_NOFOLLOW", 0)
    try:
        with pytest.raises(JournalIntegrityError, match="secure directory traversal"):
            open_owner_subdirectory_nofollow(
                parent_descriptor,
                "child",
                label="child directory",
            )
    finally:
        os.close(parent_descriptor)


@pytest.mark.parametrize(
    ("metadata", "match"),
    [
        (SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid()), "not a directory"),
        (SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=os.geteuid() + 1), "effective user"),
    ],
)
def test_directory_preparation_validates_final_descriptor(tmp_path, monkeypatch, metadata, match):
    target = tmp_path / "state"
    target.mkdir()
    monkeypatch.setattr(journal_atomic.os, "stat", lambda _descriptor: metadata)

    with pytest.raises(JournalIntegrityError, match=match):
        ensure_owner_directory(target, label="Fleet state directory")


def test_atomic_replace_failure_preserves_original_and_cleans_temporary(tmp_path, monkeypatch):
    path = tmp_path / "checkpoint.json"
    path.write_bytes(b"old")

    def fail_write(_descriptor, _data):
        raise OSError("injected write refusal")

    monkeypatch.setattr(journal_atomic, "_write_all", fail_write)
    with pytest.raises(JournalIntegrityError, match="cannot persist checkpoint"):
        atomic_replace_bytes(path, b"new", label="checkpoint")

    assert path.read_bytes() == b"old"
    assert list(tmp_path.glob(".checkpoint.json.*.tmp")) == []


def test_atomic_replace_stays_bound_to_held_directory_during_path_swap(
    tmp_path,
    monkeypatch,
):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    original = tmp_path / "original"
    redirect = tmp_path / "redirect"
    redirect.mkdir(mode=0o700)
    path = state / "manifest.json"
    real_write_all = journal_atomic._write_all

    def swap_then_write(descriptor, data):
        state.rename(original)
        state.symlink_to(redirect, target_is_directory=True)
        real_write_all(descriptor, data)

    monkeypatch.setattr(journal_atomic, "_write_all", swap_then_write)

    atomic_replace_bytes(path, b"new\n", label="manifest")

    assert (original / "manifest.json").read_bytes() == b"new\n"
    assert list(original.glob(".manifest.json.*.tmp")) == []
    assert list(redirect.iterdir()) == []


def test_seal_rename_and_unlink_use_real_filesystem_boundaries(tmp_path):
    source_dir = tmp_path / "active"
    destination_dir = tmp_path / "segments"
    source_dir.mkdir()
    destination_dir.mkdir()
    source = source_dir / "hub-b.jsonl"
    destination = destination_dir / "segment.jsonl"
    source.write_bytes(b"event\n")

    durable_rename(source, destination, label="segment")
    seal_read_only(destination, label="segment")

    assert not source.exists()
    assert destination.read_bytes() == b"event\n"
    assert stat.S_IMODE(destination.stat().st_mode) == 0o400
    durable_unlink(destination, label="segment")
    assert not destination.exists()
    durable_unlink(destination, label="segment", missing_ok=True)
    durable_rmdir(destination_dir, label="segment directory")
    assert not destination_dir.exists()
    durable_rmdir(destination_dir, label="segment directory", missing_ok=True)


def test_same_directory_rename_and_missing_directory_refusal(tmp_path):
    source = tmp_path / "source"
    destination = tmp_path / "destination"
    source.write_bytes(b"event")

    durable_rename(source, destination, label="segment")

    assert destination.read_bytes() == b"event"
    with pytest.raises(JournalIntegrityError, match="path is missing"):
        durable_rmdir(tmp_path / "missing", label="segment directory")


def test_directory_removal_reports_parent_fsync_failure(tmp_path, monkeypatch):
    directory = tmp_path / "empty"
    directory.mkdir()

    def fail_sync(_path):
        raise OSError("injected parent fsync refusal")

    monkeypatch.setattr(journal_atomic, "_sync_directory", fail_sync)
    with pytest.raises(JournalIntegrityError, match="cannot persist removal"):
        durable_rmdir(directory, label="segment directory")

    assert not directory.exists()


@pytest.mark.parametrize(
    ("operation", "target", "match"),
    [
        ("directory", "mkdir", "cannot prepare segment directory"),
        ("rename", "replace", "cannot rename segment"),
        ("seal", "chmod", "cannot seal segment"),
        ("unlink", "unlink", "cannot remove segment"),
        ("rmdir", "rmdir", "cannot remove segment directory"),
    ],
)
def test_metadata_operations_wrap_os_failures(tmp_path, monkeypatch, operation, target, match):
    source = tmp_path / "source"
    destination = tmp_path / "destination"
    source.write_bytes(b"event")

    def fail(*_args, **_kwargs):
        raise OSError("injected refusal")

    if target == "mkdir":
        monkeypatch.setattr(journal_atomic.os, "mkdir", fail)
    elif target in {"unlink", "rmdir"}:
        monkeypatch.setattr(journal_atomic.Path, target, fail)
    else:
        monkeypatch.setattr(journal_atomic.os, target, fail)

    with pytest.raises(JournalIntegrityError, match=match):
        if operation == "directory":
            ensure_owner_directory(tmp_path / "directory", label="segment directory")
        elif operation == "rename":
            durable_rename(source, destination, label="segment")
        elif operation == "seal":
            seal_read_only(source, label="segment")
        elif operation == "unlink":
            durable_unlink(source, label="segment")
        else:
            durable_rmdir(tmp_path / "directory", label="segment directory")


def test_seal_closes_descriptor_when_file_fsync_fails(tmp_path, monkeypatch):
    path = tmp_path / "segment"
    path.write_bytes(b"event")
    closed = []
    original_close = os.close

    def fail_sync(_descriptor):
        raise OSError("injected fsync refusal")

    def record_close(descriptor):
        closed.append(descriptor)
        original_close(descriptor)

    monkeypatch.setattr(journal_atomic, "_sync_file", fail_sync)
    monkeypatch.setattr(journal_atomic.os, "close", record_close)

    with pytest.raises(JournalIntegrityError, match="cannot seal segment"):
        seal_read_only(path, label="segment")

    assert len(closed) == 1
