# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual atomic metadata namespace refusal and recovery
"""Preserve real protected objects when public mutation paths cannot prove custody."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path
from typing import Literal

import pytest

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet import journal_atomic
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
    open_owner_subdirectory_nofollow,
    seal_read_only,
    seal_read_only_at,
)
from synapse_fleet.journal_codec import JournalIntegrityError


@pytest.mark.parametrize("operation", ["replace", "rename", "unlink", "rmdir", "seal"])
def test_read_only_parent_view_distinguishes_visible_mutation_from_durability(
    tmp_path: Path,
    operation: Literal["replace", "rename", "unlink", "rmdir", "seal"],
) -> None:
    """Check actual platform flush semantics after a mutation through a held read-only view."""
    root = tmp_path / "journal"
    ensure_owner_directory(root, label="journal directory")
    source = root / "source"
    destination = root / "destination"
    empty = root / "empty"
    atomic_replace_bytes(source, b"original", label="fixture")
    ensure_owner_directory(empty, label="fixture directory")
    parent = open_owner_directory_nofollow(root, label="journal directory")
    assert parent is not None
    view = -1

    def mutate() -> None:
        """Exercise the public mutation without replacing its actual flush operation."""
        if operation == "replace":
            atomic_replace_bytes_at(view, source.name, b"published", label="metadata")
        elif operation == "rename":
            durable_rename_at(view, source.name, view, destination.name, label="metadata")
        elif operation == "unlink":
            durable_unlink_at(view, source.name, label="metadata")
        elif operation == "rmdir":
            durable_rmdir_at(view, empty.name, label="directory")
        else:
            seal_read_only_at(view, source.name, label="metadata")

    try:
        if os.name == "nt":
            from synapse_fleet.nt_file_ops import directory_view

            view = directory_view(parent, writable=False)
            refusal = {
                "replace": "cannot persist metadata",
                "rename": "cannot rename metadata",
                "unlink": "cannot remove metadata",
                "rmdir": "cannot remove directory",
                "seal": "cannot seal metadata",
            }[operation]
            with pytest.raises(JournalIntegrityError, match=f"^{refusal}$"):
                mutate()
        else:
            view = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            mutate()
        assert list(root.glob(".*.tmp")) == []
        if operation == "replace":
            assert source.read_bytes() == b"published"
        elif operation == "rename":
            assert not source.exists() and destination.read_bytes() == b"original"
        elif operation == "unlink":
            assert not source.exists()
        elif operation == "rmdir":
            assert not empty.exists() and source.read_bytes() == b"original"
        else:
            assert source.read_bytes() == b"original"
            if os.name == "nt":
                attributes = getattr(source.stat(), "st_file_attributes", None)
                assert isinstance(attributes, int)
                assert attributes & stat.FILE_ATTRIBUTE_READONLY
            else:
                assert stat.S_IMODE(source.stat().st_mode) == 0o400
    finally:
        if view >= 0:
            os.close(view)
        os.close(parent)
        if operation == "seal" and source.exists():
            source.chmod(stat.S_IREAD | stat.S_IWRITE if os.name == "nt" else 0o600)

    if operation == "replace":
        atomic_replace_bytes(source, b"recovered", label="metadata")
        assert source.read_bytes() == b"recovered"
    elif operation == "rename":
        durable_rename(destination, source, label="metadata")
        assert source.read_bytes() == b"original"
    elif operation == "unlink":
        durable_unlink(source, label="metadata", missing_ok=True)
        atomic_replace_bytes(source, b"recovered", label="metadata")
        durable_unlink(source, label="metadata")
        assert not source.exists()
    elif operation == "rmdir":
        durable_rmdir(empty, label="directory", missing_ok=True)
        ensure_owner_directory(empty, label="directory")
        durable_rmdir(empty, label="directory")
        assert not empty.exists()
    else:
        seal_read_only(source, label="metadata")
        assert source.read_bytes() == b"original"
        source.chmod(stat.S_IREAD | stat.S_IWRITE if os.name == "nt" else 0o600)


@pytest.mark.parametrize("operation", ["rename-source", "rename-target", "unlink", "rmdir", "seal"])
def test_public_mutation_refuses_a_redirected_parent_and_preserves_both_generations(
    tmp_path: Path,
    operation: Literal["rename-source", "rename-target", "unlink", "rmdir", "seal"],
) -> None:
    """Every public path mutation refuses a real parent link before touching either tree."""
    root = tmp_path / "owned-journal"
    protected = tmp_path / "protected-target"
    ensure_owner_directory(root, label="journal directory")
    ensure_owner_directory(protected, label="protected directory")
    source = root / "source.jsonl"
    target = protected / "target.jsonl"
    atomic_replace_bytes(source, b"original journal\n", label="source")
    atomic_replace_bytes(target, b"protected bytes\n", label="target")
    empty = protected / "empty"
    ensure_owner_directory(empty, label="empty protected directory")
    redirected = tmp_path / "PRIVATE_PARENT_MARKER"
    redirected.symlink_to(protected, target_is_directory=True)
    target_mode = stat.S_IMODE(target.stat().st_mode)

    with pytest.raises(JournalIntegrityError) as refused:
        if operation == "rename-source":
            durable_rename(redirected / target.name, root / "moved.jsonl", label="segment")
        elif operation == "rename-target":
            durable_rename(source, redirected / target.name, label="segment")
        elif operation == "unlink":
            durable_unlink(redirected / target.name, label="segment")
        elif operation == "rmdir":
            durable_rmdir(redirected / empty.name, label="quarantine")
        else:
            seal_read_only(redirected / target.name, label="segment")

    assert "PRIVATE_PARENT_MARKER" not in str(refused.value)
    assert source.read_bytes() == b"original journal\n"
    assert target.read_bytes() == b"protected bytes\n"
    assert stat.S_IMODE(target.stat().st_mode) == target_mode
    assert empty.is_dir() and list(empty.iterdir()) == []
    assert sorted(path.name for path in root.iterdir()) == [source.name]
    assert sorted(path.name for path in protected.iterdir()) == [empty.name, target.name]
    assert redirected.is_symlink()
    durable_rename(source, root / "recovered.jsonl", label="segment")
    assert (root / "recovered.jsonl").read_bytes() == b"original journal\n"


def test_public_seal_refuses_a_linked_leaf_without_changing_the_target_mode(
    tmp_path: Path,
) -> None:
    """Read-only sealing must bind the requested regular leaf rather than a symlink target."""
    root = tmp_path / "sealed-journal"
    ensure_owner_directory(root, label="journal directory")
    target = root / "target.jsonl"
    atomic_replace_bytes(target, b"original bytes\n", label="segment")
    original = stat.S_IMODE(target.stat().st_mode)
    linked = root / "PRIVATE_LEAF_MARKER"
    linked.symlink_to(target)
    with pytest.raises(JournalIntegrityError) as refused:
        seal_read_only(linked, label="segment")
    assert str(refused.value) == "cannot seal segment"
    assert linked.is_symlink()
    assert target.read_bytes() == b"original bytes\n"
    assert stat.S_IMODE(target.stat().st_mode) == original
    linked.unlink()
    seal_read_only(target, label="segment")
    assert target.read_bytes() == b"original bytes\n"
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o400


def test_public_removal_preserves_an_absent_parent_under_explicit_idempotence(
    tmp_path: Path,
) -> None:
    """Explicit missing-ok removals never create an absent ancestor to complete a no-op."""
    absent = tmp_path / "absent-parent"
    durable_unlink(absent / "segment.jsonl", label="segment", missing_ok=True)
    durable_rmdir(absent / "quarantine", label="quarantine", missing_ok=True)
    assert not absent.exists()
    with pytest.raises(JournalIntegrityError, match="path is missing"):
        durable_unlink(absent / "segment.jsonl", label="segment")
    with pytest.raises(JournalIntegrityError, match="path is missing"):
        durable_rmdir(absent / "quarantine", label="quarantine")
    assert not absent.exists()


@pytest.mark.parametrize("kind", ["directory", "hardlink"])
def test_public_seal_refuses_actual_unsafe_leaf_type_and_link_count(
    tmp_path: Path, kind: Literal["directory", "hardlink"]
) -> None:
    """A real nonfile or multiply linked leaf refuses before its mode or bytes change."""
    root = tmp_path / "bounded-seal"
    ensure_owner_directory(root, label="journal directory")
    target = root / "segment"
    alias = root / "alias"
    if kind == "directory":
        ensure_owner_directory(target, label="occupied directory")
        atomic_replace_bytes(target / "sentinel", b"protected bytes\n", label="sentinel")
    else:
        atomic_replace_bytes(target, b"protected bytes\n", label="segment")
        os.link(target, alias)
    mode = stat.S_IMODE(target.stat().st_mode)
    with pytest.raises(JournalIntegrityError, match="^cannot seal segment$"):
        seal_read_only(target, label="segment")
    assert stat.S_IMODE(target.stat().st_mode) == mode
    if kind == "directory":
        assert (target / "sentinel").read_bytes() == b"protected bytes\n"
    else:
        assert target.read_bytes() == alias.read_bytes() == b"protected bytes\n"
        assert target.stat().st_nlink == 2


@pytest.mark.parametrize(
    "operation",
    ["open", "prepare", "replace", "rename-source", "rename-target", "unlink", "rmdir", "seal"],
)
@pytest.mark.parametrize("name", ["", ".", "..", "nested/leaf"])
def test_public_relative_operations_refuse_escape_before_mutating_owned_bytes(
    tmp_path: Path,
    operation: Literal[
        "open", "prepare", "replace", "rename-source", "rename-target", "unlink", "rmdir", "seal"
    ],
    name: str,
) -> None:
    """Reject actual invalid public leaf requests while preserving both owned generations."""
    root = tmp_path / "relative-custody"
    ensure_owner_directory(root, label="journal root")
    atomic_replace_bytes(root / "source", b"source bytes\n", label="segment")
    atomic_replace_bytes(root / "target", b"target bytes\n", label="segment")
    parent = open_owner_directory_nofollow(root, label="journal root")
    assert parent is not None
    try:
        with pytest.raises(JournalIntegrityError) as refused:
            if operation == "open":
                open_owner_subdirectory_nofollow(parent, name, label="child")
            elif operation == "prepare":
                ensure_owner_subdirectory(parent, name, label="child")
            elif operation == "replace":
                atomic_replace_bytes_at(parent, name, b"replacement", label="metadata")
            elif operation == "rename-source":
                durable_rename_at(parent, name, parent, "target", label="segment")
            elif operation == "rename-target":
                durable_rename_at(parent, "source", parent, name, label="segment")
            elif operation == "unlink":
                durable_unlink_at(parent, name, label="segment")
            elif operation == "rmdir":
                durable_rmdir_at(parent, name, label="directory")
            else:
                seal_read_only_at(parent, name, label="segment")
        messages = {
            "open": {"cannot open child"},
            "prepare": {"cannot open child", "cannot prepare child"},
            "replace": {"cannot persist metadata"},
            "rename-source": {"cannot rename segment"},
            "rename-target": {"cannot rename segment"},
            "unlink": {"cannot remove segment"},
            "rmdir": {"cannot remove directory"},
            "seal": {"cannot seal segment"},
        }
        assert str(refused.value) in messages[operation]
        assert sorted(path.name for path in root.iterdir()) == ["source", "target"]
        assert (root / "source").read_bytes() == b"source bytes\n"
        assert (root / "target").read_bytes() == b"target bytes\n"
        durable_rename_at(parent, "source", parent, "recovered", label="segment")
        assert (root / "recovered").read_bytes() == b"source bytes\n"
        assert (root / "target").read_bytes() == b"target bytes\n"
    finally:
        os.close(parent)


def test_public_atomic_replace_refuses_an_actual_unavailable_parent_and_recovers(
    tmp_path: Path,
) -> None:
    """A held directory removed by its owner cannot publish bytes through its old descriptor."""
    root = tmp_path / "deleted-parent"
    ensure_owner_directory(root, label="journal root")
    parent = open_owner_directory_nofollow(root, label="journal root")
    assert parent is not None
    try:
        if os.name == "nt":
            with pytest.raises(OSError):
                root.rmdir()
            atomic_replace_bytes_at(parent, "manifest", b"protected bytes\n", label="manifest")
            assert (root / "manifest").read_bytes() == b"protected bytes\n"
        else:
            root.rmdir()
            with pytest.raises(JournalIntegrityError, match="^cannot persist manifest$"):
                atomic_replace_bytes_at(
                    parent, "manifest", b"unpublished bytes\n", label="manifest"
                )
            assert not root.exists()
            with pytest.raises(
                JournalIntegrityError, match="^cannot open manifest directory: path is missing$"
            ):
                atomic_replace_bytes(root / "manifest", b"unpublished", label="manifest")
            assert not root.exists()
            ensure_owner_directory(root, label="recreated journal root")
            atomic_replace_bytes(root / "manifest", b"new generation\n", label="manifest")
            assert (root / "manifest").read_bytes() == b"new generation\n"
            assert sorted(path.name for path in root.iterdir()) == ["manifest"]
    finally:
        os.close(parent)


def test_public_directory_custody_refuses_the_actual_filesystem_anchor(
    tmp_path: Path,
) -> None:
    """An actual filesystem anchor refuses before its mode can be prepared as journal state."""
    anchor = Path(tmp_path.anchor)
    before = stat.S_IMODE(anchor.stat().st_mode)
    with pytest.raises(JournalIntegrityError, match="^cannot prepare journal root$"):
        ensure_owner_directory(anchor, label="journal root")
    for missing_ok in (False, True):
        with pytest.raises(JournalIntegrityError, match="^cannot open journal root$"):
            open_owner_directory_nofollow(anchor, label="journal root", missing_ok=missing_ok)
    assert stat.S_IMODE(anchor.stat().st_mode) == before


@pytest.mark.parametrize("kind", ["file", "symlink"])
@pytest.mark.parametrize("operation", ["open", "prepare"])
def test_public_child_directory_custody_preserves_an_actual_non_directory(
    tmp_path: Path,
    kind: Literal["file", "symlink"],
    operation: Literal["open", "prepare"],
) -> None:
    """A real occupied child or redirected directory refuses without altering either tree."""
    root = tmp_path / "child-custody"
    protected = tmp_path / "protected-child"
    ensure_owner_directory(root, label="journal root")
    ensure_owner_directory(protected, label="protected directory")
    atomic_replace_bytes(protected / "sentinel", b"protected bytes\n", label="sentinel")
    child = root / "child"
    if kind == "file":
        atomic_replace_bytes(child, b"occupied bytes\n", label="occupied child")
    else:
        child.symlink_to(protected, target_is_directory=True)
    parent = open_owner_directory_nofollow(root, label="journal root")
    assert parent is not None
    try:
        with pytest.raises(JournalIntegrityError) as refused:
            if operation == "open":
                open_owner_subdirectory_nofollow(parent, child.name, label="child")
            else:
                ensure_owner_subdirectory(parent, child.name, label="child")
        assert str(refused.value) in {
            "cannot open child",
            "cannot open child: path component is not a directory",
            "cannot prepare child",
        }
        assert sorted(path.name for path in root.iterdir()) == [child.name]
        assert sorted(path.name for path in protected.iterdir()) == ["sentinel"]
        assert (protected / "sentinel").read_bytes() == b"protected bytes\n"
        if kind == "file":
            assert child.read_bytes() == b"occupied bytes\n"
        else:
            assert child.is_symlink()
    finally:
        os.close(parent)


@pytest.mark.parametrize("operation", ["open", "prepare"])
def test_public_child_directory_custody_refuses_actual_broad_access_and_recovers(
    tmp_path: Path, operation: Literal["open", "prepare"]
) -> None:
    """Actual broad mode or Everyone read access refuses before private child consumption."""
    root = tmp_path / "private-child-custody"
    ensure_owner_directory(root, label="journal root")
    parent = open_owner_directory_nofollow(root, label="journal root")
    assert parent is not None
    child = root / "child"
    try:
        descriptor = ensure_owner_subdirectory(parent, child.name, label="private child")
        os.close(descriptor)
        atomic_replace_bytes(child / "sentinel", b"protected bytes\n", label="sentinel")
        if os.name == "nt":
            subprocess.run(
                ["icacls.exe", str(child), "/grant", "*S-1-1-0:R"],
                check=True,
                capture_output=True,
                timeout=HANG_GUARD_SECONDS,
            )
        else:
            child.chmod(0o755)
        try:
            with pytest.raises(JournalIntegrityError) as refused:
                if operation == "open":
                    open_owner_subdirectory_nofollow(parent, child.name, label="private child")
                else:
                    ensure_owner_subdirectory(parent, child.name, label="private child")
            assert str(refused.value) in {
                "cannot open private child",
                "cannot open private child: directory must be effective-user-owned mode 0700",
                "cannot prepare private child",
            }
            assert (child / "sentinel").read_bytes() == b"protected bytes\n"
            assert sorted(path.name for path in child.iterdir()) == ["sentinel"]
        finally:
            if os.name == "nt":
                subprocess.run(
                    ["icacls.exe", str(child), "/remove:g", "*S-1-1-0"],
                    check=True,
                    capture_output=True,
                    timeout=HANG_GUARD_SECONDS,
                )
            else:
                child.chmod(0o700)
        recovered = open_owner_subdirectory_nofollow(parent, child.name, label="private child")
        assert recovered is not None
        os.close(recovered)
        assert (child / "sentinel").read_bytes() == b"protected bytes\n"
    finally:
        os.close(parent)


def test_atomic_operations_fail_closed_without_nofollow_capability(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Subdirectory open, directory creation and sealing refuse when O_NOFOLLOW is absent."""
    if os.name != "posix":
        return
    root = tmp_path / "atomic-capability"
    ensure_owner_directory(root, label="journal root")
    child = root / "child"
    ensure_owner_directory(child, label="child")
    segment = root / "segment"
    atomic_replace_bytes(segment, b"original\n", label="segment")
    uncreated = tmp_path / "uncreated"
    parent = open_owner_directory_nofollow(root, label="journal root")
    assert parent is not None
    try:
        monkeypatch.setattr(journal_atomic, "_DIRECTORY_NOFOLLOW", 0)
        with pytest.raises(JournalIntegrityError, match="^cannot open child$"):
            open_owner_subdirectory_nofollow(parent, "child", label="child")
        with pytest.raises(JournalIntegrityError, match="^cannot prepare journal root$"):
            ensure_owner_directory(uncreated, label="journal root")
        with pytest.raises(JournalIntegrityError, match="^cannot seal segment$"):
            seal_read_only_at(parent, "segment", label="segment")
        assert not uncreated.exists()
        assert stat.S_IMODE(segment.stat().st_mode) == 0o600
        assert segment.read_bytes() == b"original\n"
        monkeypatch.undo()
        reopened = open_owner_subdirectory_nofollow(parent, "child", label="child")
        assert reopened is not None
        os.close(reopened)
        seal_read_only_at(parent, "segment", label="segment")
        assert stat.S_IMODE(segment.stat().st_mode) == 0o400
    finally:
        os.close(parent)
