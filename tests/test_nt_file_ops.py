# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — literal native leaves and actual relative mutation outcomes
"""Exercise real held-directory mutations and refusal of escaping NT names."""

from __future__ import annotations

import ctypes
import errno
import os
import subprocess
from pathlib import Path
from typing import Literal

import pytest

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    atomic_replace_bytes_at,
    durable_rename,
    durable_rename_at,
    durable_rmdir,
    durable_rmdir_at,
    durable_unlink,
    durable_unlink_at,
    ensure_owner_directory,
    ensure_owner_subdirectory,
    open_owner_directory_nofollow,
    seal_read_only,
    seal_read_only_at,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_filesystem import names_at
from synapse_fleet.nt_file_api import native_file_api
from synapse_fleet.nt_file_ops import directory_view, open_leaf_at, validate_leaf
from synapse_fleet.safe_input_files import read_owner_only_file_at


@pytest.mark.parametrize(
    "name", ["", ".", "..", "../escape", "dir\\escape", "stream:data", "nul\0x"]
)
def test_native_leaf_validation_refuses_namespace_escape(name: str) -> None:
    """The platform-independent NT name boundary rejects traversal and streams."""
    with pytest.raises(OSError) as caught:
        validate_leaf(name)
    assert caught.value.errno == errno.EINVAL


def test_native_leaf_validation_refuses_unrepresentable_names() -> None:
    """Counted UTF-16 bounds and invalid Unicode are rejected before a syscall."""
    with pytest.raises(OSError) as invalid:
        validate_leaf("\ud800")
    assert invalid.value.errno == errno.EINVAL
    with pytest.raises(OSError) as oversized:
        validate_leaf("x" * 32_767)
    assert oversized.value.errno == errno.ENAMETOOLONG


@pytest.mark.parametrize("kind", ["directory", "any"])
def test_native_leaf_open_refuses_a_byte_range_lock_on_nonfile_objects(
    kind: Literal["directory", "any"],
) -> None:
    """Invalid lock requests fail before using their deliberately absent parent."""
    with pytest.raises(OSError) as caught:
        open_leaf_at(-1, "unopened", kind=kind, access="lock")
    assert caught.value.errno == errno.EINVAL


def test_relative_unicode_mutation_and_removal_preserve_occupied_children(
    tmp_path: Path,
) -> None:
    """Real rename, sealing, unlink and rmdir use the held parents and exact names."""
    root = tmp_path / "relative-journal"
    ensure_owner_directory(root, label="relative operation root")
    parent = open_owner_directory_nofollow(root, label="relative operation root")
    assert parent is not None
    left = -1
    right = -1
    try:
        left = ensure_owner_subdirectory(parent, "left", label="left journal directory")
        right = ensure_owner_subdirectory(parent, "right", label="right journal directory")
        name = "history-λ-🧠.jsonl"
        payload = b"exact durable event\n"
        atomic_replace_bytes_at(left, name, payload, label="unicode journal")
        assert sorted(names_at(left)) == [name]
        assert read_owner_only_file_at(left, name, label="unicode journal") == payload
        durable_rename_at(left, name, right, name, label="unicode journal")
        assert list(names_at(left)) == []
        assert sorted(names_at(right)) == [name]
        seal_read_only_at(right, name, label="sealed unicode journal")
        assert read_owner_only_file_at(right, name, label="sealed unicode journal") == payload
        with pytest.raises(JournalIntegrityError):
            durable_unlink_at(parent, "right", label="directory used as file")
        with pytest.raises(JournalIntegrityError):
            durable_rmdir_at(parent, "right", label="occupied journal directory")
        assert read_owner_only_file_at(right, name, label="unchanged sealed journal") == payload
        durable_unlink_at(right, name, label="sealed unicode journal")
        assert list(names_at(right)) == []
        durable_unlink_at(right, name, label="absent journal", missing_ok=True)
        with pytest.raises(JournalIntegrityError, match="path is missing"):
            durable_unlink_at(right, name, label="absent journal")
    finally:
        for descriptor in (right, left):
            if descriptor >= 0:
                os.close(descriptor)
        os.close(parent)
    parent = open_owner_directory_nofollow(root, label="completed relative operation root")
    assert parent is not None
    try:
        durable_rmdir_at(parent, "right", label="empty journal directory")
        durable_rmdir_at(parent, "left", label="empty journal directory")
        durable_rmdir_at(parent, "right", label="absent directory", missing_ok=True)
        with pytest.raises(JournalIntegrityError, match="path is missing"):
            durable_rmdir_at(parent, "right", label="absent directory")
        assert list(names_at(parent)) == []
    finally:
        os.close(parent)


def test_public_path_mutations_preserve_contents_across_both_parent_profiles(
    tmp_path: Path,
) -> None:
    """Absolute public operations retain custody for same-parent and cross-parent moves."""
    root = tmp_path / "path-journal"
    left = root / "left"
    right = root / "right"
    ensure_owner_directory(root, label="path journal root")
    ensure_owner_directory(left, label="left path journal")
    ensure_owner_directory(right, label="right path journal")
    source = left / "segment-λ.jsonl"
    renamed = left / "renamed-λ.jsonl"
    moved = right / renamed.name
    payload = b"durable source bytes\n"
    atomic_replace_bytes(source, payload, label="path segment")
    durable_rename(source, renamed, label="same-parent segment")
    assert not source.exists()
    assert renamed.read_bytes() == payload
    durable_rename(renamed, moved, label="cross-parent segment")
    assert not renamed.exists()
    assert moved.read_bytes() == payload
    seal_read_only(moved, label="sealed path segment")
    with pytest.raises(JournalIntegrityError):
        durable_rmdir(right, label="occupied path journal")
    assert moved.read_bytes() == payload
    durable_unlink(moved, label="sealed path segment")
    durable_unlink(moved, label="absent path segment", missing_ok=True)
    with pytest.raises(JournalIntegrityError):
        durable_unlink(moved, label="required path segment")
    durable_rmdir(left, label="empty left path journal")
    durable_rmdir(right, label="empty right path journal")
    durable_rmdir(right, label="absent right path journal", missing_ok=True)
    with pytest.raises(JournalIntegrityError):
        durable_rmdir(right, label="required right path journal")
    assert list(root.iterdir()) == []


def test_public_directory_reader_and_writer_refuse_a_real_redirect_without_target_changes(
    tmp_path: Path,
) -> None:
    """A real NT junction or POSIX symlink cannot redirect an owned journal operation."""
    root = tmp_path / "redirect-parent"
    target = tmp_path / "redirect-target"
    ensure_owner_directory(root, label="redirect fixture parent")
    ensure_owner_directory(target, label="redirect fixture target")
    sentinel = target / "sentinel.json"
    payload = b"protected target bytes"
    atomic_replace_bytes(sentinel, payload, label="redirect target sentinel")
    alias = root / "redirect"
    if os.name == "nt":
        subprocess.run(
            ["cmd.exe", "/d", "/c", "mklink", "/J", str(alias), str(target)],
            check=True,
            capture_output=True,
            timeout=HANG_GUARD_SECONDS,
        )
    else:
        alias.symlink_to(target, target_is_directory=True)
    try:
        if os.name == "nt":
            api = native_file_api()
            handle = api.function("kernel", "CreateFileW")(
                str(alias), 0x80000000, 3, None, 3, 0x02200000, None
            )
            api.check_boolean(handle is not None and handle != ctypes.c_void_p(-1).value)
            held = api.take_handle(int(handle), writable=False)
            try:
                with pytest.raises(OSError) as reopened:
                    directory_view(held)
                assert reopened.value.errno == errno.ELOOP
            finally:
                os.close(held)
        with pytest.raises(JournalIntegrityError):
            open_owner_directory_nofollow(alias, label="redirected journal reader")
        with pytest.raises(JournalIntegrityError):
            atomic_replace_bytes(
                alias / "redirected.json", b"unadmitted write", label="redirected journal writer"
            )
        assert sentinel.read_bytes() == payload
        assert sorted(path.name for path in target.iterdir()) == [sentinel.name]
        assert sorted(path.name for path in root.iterdir()) == [alias.name]
    finally:
        if os.name == "nt":
            alias.rmdir()
        else:
            alias.unlink()
    assert sentinel.read_bytes() == payload
    assert list(root.iterdir()) == []


def test_public_atomic_replacement_preserves_a_held_reader_and_cleans_refused_temporaries(
    tmp_path: Path,
) -> None:
    """Kernel delete sharing either refuses safely or retains the original POSIX inode."""
    root = tmp_path / "held-atomic-reader"
    ensure_owner_directory(root, label="held atomic reader root")
    metadata = root / "manifest.json"
    original = b"original complete metadata"
    replacement = b"replacement complete metadata"
    atomic_replace_bytes(metadata, original, label="initial held manifest")
    parent = open_owner_directory_nofollow(root, label="held atomic manifest parent")
    assert parent is not None
    reader = -1
    try:
        reader = (
            open_leaf_at(parent, metadata.name)
            if os.name == "nt"
            else os.open(metadata.name, os.O_RDONLY, dir_fd=parent)
        )
        if os.name == "nt":
            with pytest.raises(JournalIntegrityError):
                atomic_replace_bytes(metadata, replacement, label="sharing-refused manifest")
            assert metadata.read_bytes() == original
        else:
            atomic_replace_bytes(metadata, replacement, label="replaced POSIX manifest")
            assert metadata.read_bytes() == replacement
        assert os.read(reader, len(original) + 1) == original
        assert sorted(names_at(parent)) == [metadata.name]
    finally:
        if reader >= 0:
            os.close(reader)
        os.close(parent)
    atomic_replace_bytes(metadata, replacement, label="recovered held manifest")
    assert metadata.read_bytes() == replacement
    assert sorted(path.name for path in root.iterdir()) == [metadata.name]
