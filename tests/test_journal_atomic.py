# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for atomic journal metadata storage
"""Atomic metadata behavior and owning filesystem custody contracts."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from journal_kernel_support import kernel_refusal
from journal_owner_support import foreign_owner_refusal
from journal_process_support import run_delayed_operation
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


@pytest.mark.parametrize("kind", ["nul", "nested"])
@pytest.mark.parametrize(
    "operation", ["replace", "rename_source", "rename_target", "unlink", "rmdir", "seal"]
)
def test_public_atomic_mutations_refuse_invalid_leaves_and_preserve_recovery(
    tmp_path: Path, kind: str, operation: str
) -> None:
    """Keep held-directory mutations bounded before publishing or removing data.

    Parameters
    ----------
    tmp_path : Path
        Fresh disposable directory containing independently retained leaves.
    kind : str
        Actual NUL-bearing name or existing nested path.
    operation : str
        Public atomic persistence, rename, removal, or sealing operation.
    """
    root = tmp_path / "atomic-name-boundary"
    ensure_owner_directory(root, label="journal directory")
    nested = root / "child"
    ensure_owner_directory(nested, label="nested directory")
    source = root / "source.dat"
    target = root / "target.dat"
    child = nested / "source.dat"
    atomic_replace_bytes(source, b"source", label="source")
    atomic_replace_bytes(target, b"target", label="target")
    atomic_replace_bytes(child, b"nested", label="child")
    name = "PRIVATE_NUL\x00.dat" if kind == "nul" else "child/source.dat"
    parent = open_owner_directory_nofollow(root, label="journal directory")
    assert parent is not None
    before = source.stat()
    action = {
        "replace": "persist",
        "rename_source": "rename",
        "rename_target": "rename",
        "unlink": "remove",
        "rmdir": "remove",
        "seal": "seal",
    }[operation]
    try:
        with pytest.raises(JournalIntegrityError, match=f"^cannot {action} metadata$"):
            if operation == "replace":
                atomic_replace_bytes_at(parent, name, b"must-not-publish", label="metadata")
            elif operation == "rename_source":
                durable_rename_at(parent, name, parent, target.name, label="metadata")
            elif operation == "rename_target":
                durable_rename_at(parent, source.name, parent, name, label="metadata")
            elif operation == "unlink":
                durable_unlink_at(parent, name, label="metadata")
            elif operation == "rmdir":
                durable_rmdir_at(parent, name, label="metadata")
            else:
                seal_read_only_at(parent, name, label="metadata")
        after = source.stat()
        assert (after.st_dev, after.st_ino, after.st_mode, after.st_size) == (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_size,
        )
        assert source.read_bytes() == b"source"
        assert target.read_bytes() == b"target"
        assert child.read_bytes() == b"nested"
        assert sorted(path.name for path in root.iterdir()) == ["child", source.name, target.name]
        atomic_replace_bytes_at(parent, target.name, b"recovered", label="metadata")
        assert target.read_bytes() == b"recovered"
    finally:
        os.close(parent)


def test_atomic_replace_is_owner_only_and_leaves_no_temporary(tmp_path: Path) -> None:
    """Publish exact owner-only bytes and remove every completed temporary."""
    path = tmp_path / "manifest.json"
    path.write_bytes(b"old")

    atomic_replace_bytes(path, b"new\n", label="manifest")

    assert path.read_bytes() == b"new\n"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert list(tmp_path.glob(".manifest.json.*.tmp")) == []


def test_directory_preparation_creates_owner_only_layout(tmp_path: Path) -> None:
    """Repeated preparation preserves a private final directory."""
    path = tmp_path / "segments" / "hub-b"

    ensure_owner_directory(path, label="segment directory")
    ensure_owner_directory(path, label="segment directory")

    assert stat.S_IMODE(path.stat().st_mode) == 0o700


def test_directory_preparation_refuses_redirected_components(tmp_path: Path) -> None:
    """Reject a linked final directory without changing the target mode or contents."""
    target = tmp_path / "redirect-target"
    target.mkdir(mode=0o755)
    target.chmod(0o755)
    redirected = tmp_path / "state"
    redirected.symlink_to(target, target_is_directory=True)

    with pytest.raises(JournalIntegrityError, match="cannot prepare"):
        ensure_owner_directory(redirected, label="Fleet state directory")

    assert stat.S_IMODE(target.stat().st_mode) == 0o755
    assert list(target.iterdir()) == []


def test_directory_preparation_refuses_redirected_parent(tmp_path: Path) -> None:
    """Reject a linked ancestor without creating a child in its target."""
    target = tmp_path / "redirect-target"
    target.mkdir(mode=0o755)
    redirected = tmp_path / "state"
    redirected.symlink_to(target, target_is_directory=True)

    with pytest.raises(JournalIntegrityError, match="cannot prepare"):
        ensure_owner_directory(redirected / "journal", label="peer-journal directory")

    assert not (target / "journal").exists()


def test_directory_preparation_refuses_anchor_and_missing_secure_primitives(tmp_path: Path) -> None:
    """Refuse an actual anchor and a kernel profile denying secure directory traversal."""
    anchor = Path(tmp_path.anchor)
    before = anchor.stat().st_mode
    with pytest.raises(JournalIntegrityError, match="^cannot prepare Fleet state directory$"):
        ensure_owner_directory(anchor, label="Fleet state directory")
    assert anchor.stat().st_mode == before
    outcome = kernel_refusal(tmp_path / "state", "secure-ensure")
    assert outcome["refusal"] == "cannot prepare peer-journal directory"
    assert not (tmp_path / "state").exists()
    ensure_owner_directory(tmp_path / "state", label="peer-journal directory")
    assert stat.S_IMODE((tmp_path / "state").stat().st_mode) == 0o700


def test_owner_directory_open_distinguishes_anchor_missing_and_non_directory(
    tmp_path: Path,
) -> None:
    """Reject an actual regular object without consuming or modifying its bytes."""
    with pytest.raises(JournalIntegrityError, match="^cannot open Fleet state directory$"):
        journal_atomic.open_owner_directory_nofollow(
            Path(tmp_path.anchor),
            label="Fleet state directory",
        )

    with pytest.raises(JournalIntegrityError, match="path is missing"):
        journal_atomic.open_owner_directory_nofollow(
            tmp_path / "missing",
            label="Fleet state directory",
        )

    target = tmp_path / "state"
    target.write_bytes(b"protected object")
    with pytest.raises(
        JournalIntegrityError,
        match="^cannot open Fleet state directory: path component is not a directory$",
    ):
        journal_atomic.open_owner_directory_nofollow(target, label="Fleet state directory")
    assert target.read_bytes() == b"protected object"


def test_owner_subdirectory_open_validates_relative_child(tmp_path: Path) -> None:
    """Validate relative names, absence, actual modes and a real non-directory child."""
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
        with pytest.raises(JournalIntegrityError, match="^cannot open child directory$"):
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
        child.rmdir()
        child.write_bytes(b"protected child")
        with pytest.raises(
            JournalIntegrityError,
            match="^cannot open child directory: path component is not a directory$",
        ):
            open_owner_subdirectory_nofollow(parent_descriptor, child.name, label="child directory")
        assert child.read_bytes() == b"protected child"

    finally:
        os.close(parent_descriptor)


def test_owner_subdirectory_open_fails_closed_without_secure_capability(tmp_path: Path) -> None:
    """Reject an actual kernel-disabled no-follow directory open and recover without a fallback."""
    child = tmp_path / "child"
    ensure_owner_directory(child, label="child directory")
    atomic_replace_bytes(child / "sentinel", b"protected", label="sentinel")
    outcome = kernel_refusal(child, "secure-subdirectory")
    assert outcome["refusal"] == "cannot open child directory"
    assert (child / "sentinel").read_bytes() == b"protected"
    assert sorted(p.name for p in child.iterdir()) == ["sentinel"]
    parent = journal_atomic.open_owner_directory_nofollow(tmp_path, label="parent directory")
    assert parent is not None
    try:
        reopened = open_owner_subdirectory_nofollow(parent, child.name, label="child directory")
        assert reopened is not None
        os.close(reopened)
    finally:
        os.close(parent)


@pytest.mark.parametrize("publication", ["directory", "symlink", "file"])
def test_owner_subdirectory_creation_handles_existing_race_and_maps_failure(
    tmp_path: Path, publication: str
) -> None:
    """Verify a real held-parent EEXIST race and a kernel-denied subsequent mkdir."""
    parent = tmp_path / "state"
    target = tmp_path / "protected"
    ensure_owner_directory(parent, label="journal directory")
    ensure_owner_directory(target, label="protected directory")
    atomic_replace_bytes(target / "sentinel", b"protected", label="sentinel")
    child = parent / "child"
    worker = """
import json, os, sys
from pathlib import Path
from synapse_fleet.journal_atomic import open_owner_directory_nofollow, ensure_owner_subdirectory
from synapse_fleet.journal_codec import JournalIntegrityError
print(json.dumps({'pid': os.getpid(), 'parent_pid': os.getppid()}), flush=True)
parent = open_owner_directory_nofollow(Path(sys.argv[1]), label='journal directory')
assert parent is not None
try:
    try:
        opened = ensure_owner_subdirectory(parent, 'child', label='child directory')
    except JournalIntegrityError as exc:
        assert sys.argv[2] != 'directory'
        assert str(exc) == 'cannot open child directory: path component is not a directory'
        print('refused', flush=True)
    else:
        os.close(opened)
        assert sys.argv[2] == 'directory'
        print('prepared', flush=True)
finally:
    os.close(parent)
"""

    def publish() -> None:
        """Publish an actual competing filesystem generation at the held-parent boundary."""
        if publication == "directory":
            ensure_owner_directory(child, label="competing directory")
        elif publication == "symlink":
            child.symlink_to(target, target_is_directory=True)
        else:
            child.write_bytes(b"competing file")

    output, trace = run_delayed_operation(
        tmp_path,
        worker=worker,
        arguments=[str(parent), publication],
        delay="mkdirat:delay_enter=3s:when=1",
        observe=lambda calls: any(
            '"child"' in line and "ENOENT" in line for line in calls.splitlines()
        ),
        compete=publish,
        receipt_name="held-child-" + publication,
    )
    assert output.strip() == ("prepared" if publication == "directory" else "refused")
    assert any(
        line.startswith("mkdirat(") and '"child"' in line and "EEXIST" in line and "DELAYED" in line
        for line in trace.splitlines()
    )
    assert (target / "sentinel").read_bytes() == b"protected"
    assert sorted(p.name for p in target.iterdir()) == ["sentinel"]
    assert stat.S_IMODE(target.stat().st_mode) == 0o700
    if publication == "directory":
        opened = journal_atomic.open_owner_directory_nofollow(child, label="child directory")
        assert opened is not None
        os.close(opened)
        assert stat.S_IMODE(child.stat().st_mode) == 0o700
    elif publication == "file":
        assert child.read_bytes() == b"competing file"
    else:
        assert child.is_symlink()
    outcome = kernel_refusal(parent / "another", "subdirectory")
    assert outcome["refusal"] == "cannot prepare child directory"
    assert not (parent / "another").exists()
    held = journal_atomic.open_owner_directory_nofollow(parent, label="journal directory")
    assert held is not None
    try:
        with pytest.raises(JournalIntegrityError, match="^cannot open child directory$"):
            ensure_owner_subdirectory(held, "nested/child", label="child directory")
        recovered = ensure_owner_subdirectory(held, "another", label="child directory")
        os.close(recovered)
        assert (parent / "another").is_dir()
    finally:
        os.close(held)


def test_descriptor_relative_atomic_replace_and_rename_stay_bounded(tmp_path: Path) -> None:
    """Keep the published source and occupied destination when the actual kernel rejects rename."""
    ensure_owner_directory(tmp_path, label="journal directory")
    directory_descriptor = journal_atomic.open_owner_directory_nofollow(
        tmp_path, label="journal directory"
    )
    assert directory_descriptor is not None
    try:
        atomic_replace_bytes_at(directory_descriptor, "manifest.json", b"new\n", label="manifest")
        durable_rename_at(
            directory_descriptor,
            "manifest.json",
            directory_descriptor,
            "renamed.json",
            label="manifest",
        )
        assert (tmp_path / "renamed.json").read_bytes() == b"new\n"
        child = ensure_owner_subdirectory(directory_descriptor, "occupied", label="directory")
        try:
            atomic_replace_bytes_at(child, "sentinel", b"protected", label="sentinel")
        finally:
            os.close(child)
        with pytest.raises(JournalIntegrityError, match="^cannot rename manifest$"):
            durable_rename_at(
                directory_descriptor,
                "renamed.json",
                directory_descriptor,
                "occupied",
                label="manifest",
            )
        assert (tmp_path / "renamed.json").read_bytes() == b"new\n"
        assert (tmp_path / "occupied/sentinel").read_bytes() == b"protected"
        durable_rename_at(
            directory_descriptor,
            "renamed.json",
            directory_descriptor,
            "recovered.json",
            label="manifest",
        )
        assert (tmp_path / "recovered.json").read_bytes() == b"new\n"
    finally:
        os.close(directory_descriptor)


def test_descriptor_relative_seal_validates_capability_type_link_and_owner(tmp_path: Path) -> None:
    """Refuse actual kernel-disabled opens, wrong types, hard links and a genuine foreign UID."""
    tmp_path.chmod(0o700)
    path = tmp_path / "segment.jsonl"
    path.write_bytes(b"event\n")
    directory_descriptor = journal_atomic.open_owner_directory_nofollow(tmp_path, label="directory")
    assert directory_descriptor is not None
    try:
        outcome = kernel_refusal(path, "secure-seal")
        assert outcome["refusal"] == "cannot seal segment"
        assert path.read_bytes() == b"event\n"
        path.unlink()
        path.mkdir(mode=0o700)
        with pytest.raises(JournalIntegrityError, match="^cannot seal segment$"):
            seal_read_only_at(directory_descriptor, path.name, label="segment")
        path.rmdir()
        path.write_bytes(b"event\n")
        link = tmp_path / "linked.jsonl"
        os.link(path, link)
        with pytest.raises(JournalIntegrityError, match="^cannot seal segment$"):
            seal_read_only_at(directory_descriptor, path.name, label="segment")
        assert path.read_bytes() == link.read_bytes() == b"event\n"
        link.unlink()
        ownership = foreign_owner_refusal("seal")
        assert ownership["refusal"] == "cannot seal foreign segment"
        assert ownership["original_metadata_preserved"] and ownership["public_recovery"]
        flush = kernel_refusal(path, "seal")
        assert flush["refusal"] == "cannot seal segment"
        assert path.read_bytes() == b"event\n"
        seal_read_only_at(directory_descriptor, path.name, label="segment")
        assert stat.S_IMODE(path.stat().st_mode) == 0o400
    finally:
        os.close(directory_descriptor)


@pytest.mark.parametrize("object_kind", ["regular", "foreign-owner"])
def test_directory_preparation_validates_final_descriptor(tmp_path: Path, object_kind: str) -> None:
    """Preserve actual regular bytes and a real foreign directory's UID and mode."""
    if object_kind == "regular":
        target = tmp_path / "state"
        target.write_bytes(b"protected")
        with pytest.raises(JournalIntegrityError, match="^cannot prepare Fleet state directory$"):
            ensure_owner_directory(target, label="Fleet state directory")
        assert target.read_bytes() == b"protected"
    else:
        ownership = foreign_owner_refusal("prepare")
        assert ownership["refusal"] == "cannot prepare foreign directory"
        assert ownership["original_metadata_preserved"] and ownership["public_recovery"]


def test_atomic_replace_failure_preserves_original_and_cleans_temporary(tmp_path: Path) -> None:
    """Keep the prior generation and clean its temporary after a kernel-denied write."""
    path = tmp_path / "checkpoint.json"
    path.write_bytes(b"old")

    outcome = kernel_refusal(path, "write")

    assert outcome["refusal"] == "cannot persist checkpoint"
    assert path.read_bytes() == b"old"
    assert list(tmp_path.glob(".checkpoint.json.*.tmp")) == []
    atomic_replace_bytes(path, b"recovered", label="checkpoint")
    assert path.read_bytes() == b"recovered"
    assert list(tmp_path.glob(".checkpoint.json.*.tmp")) == []


def test_atomic_replace_stays_bound_to_held_directory_during_path_swap(tmp_path: Path) -> None:
    """Swap the actual lexical parent while the real temporary-file write is delayed."""
    state = tmp_path / "state"
    original = tmp_path / "original"
    redirect = tmp_path / "redirect"
    ensure_owner_directory(state, label="journal directory")
    ensure_owner_directory(redirect, label="protected directory")
    worker = """
import json, os, sys
from pathlib import Path
from synapse_fleet.journal_atomic import atomic_replace_bytes
print(json.dumps({'pid': os.getpid(), 'parent_pid': os.getppid()}), flush=True)
atomic_replace_bytes(Path(sys.argv[1]) / 'manifest.json', b'new\\n', label='manifest')
print('published', flush=True)
"""

    def swap() -> None:
        """Move the actual parent and replace its lexical path with a real symlink."""
        assert list(state.glob(".manifest.json.*.tmp"))
        state.rename(original)
        state.symlink_to(redirect, target_is_directory=True)

    output, trace = run_delayed_operation(
        tmp_path,
        worker=worker,
        arguments=[str(state)],
        delay="write:delay_enter=3s:when=2",
        observe=lambda calls: any(
            ".manifest.json." in line and "O_EXCL" in line for line in calls.splitlines()
        ),
        compete=swap,
        receipt_name="held-parent-write",
    )
    assert output.strip() == "published"
    assert any(
        line.startswith("write(") and '"new\\n", 4)' in line and "DELAYED" in line
        for line in trace.splitlines()
    )
    assert (original / "manifest.json").read_bytes() == b"new\n"
    assert list(original.glob(".manifest.json.*.tmp")) == []
    assert state.is_symlink()
    assert list(redirect.iterdir()) == []


def test_seal_rename_and_unlink_use_real_filesystem_boundaries(tmp_path: Path) -> None:
    """Rename, seal and remove actual file generations with idempotent cleanup."""
    source_dir = tmp_path / "active"
    destination_dir = tmp_path / "segments"
    source_dir.mkdir(mode=0o700)
    destination_dir.mkdir(mode=0o700)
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


def test_same_directory_rename_and_missing_directory_refusal(tmp_path: Path) -> None:
    """Replace within one parent and report actual missing-directory removal."""
    source = tmp_path / "source"
    destination = tmp_path / "destination"
    source.write_bytes(b"event")

    durable_rename(source, destination, label="segment")

    assert destination.read_bytes() == b"event"
    with pytest.raises(JournalIntegrityError, match="path is missing"):
        durable_rmdir(tmp_path / "missing", label="segment directory")


def test_descriptor_relative_removals_report_real_filesystem_outcomes(tmp_path: Path) -> None:
    """Remove actual leaves and refuse missing or occupied objects through a held parent."""
    tmp_path.chmod(0o700)
    file_path = tmp_path / "segment.jsonl"
    file_path.write_bytes(b"event\n")
    empty = tmp_path / "empty"
    empty.mkdir(mode=0o700)
    occupied = tmp_path / "occupied"
    occupied.mkdir(mode=0o700)
    (occupied / "child").write_bytes(b"event\n")
    descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        journal_atomic.durable_unlink_at(descriptor, file_path.name, label="segment")
        assert not file_path.exists()
        journal_atomic.durable_unlink_at(
            descriptor, file_path.name, label="segment", missing_ok=True
        )
        with pytest.raises(JournalIntegrityError, match="path is missing"):
            journal_atomic.durable_unlink_at(descriptor, file_path.name, label="segment")
        with pytest.raises(JournalIntegrityError, match="cannot remove segment"):
            journal_atomic.durable_unlink_at(descriptor, occupied.name, label="segment")

        journal_atomic.durable_rmdir_at(descriptor, empty.name, label="directory")
        assert not empty.exists()
        journal_atomic.durable_rmdir_at(descriptor, empty.name, label="directory", missing_ok=True)
        with pytest.raises(JournalIntegrityError, match="path is missing"):
            journal_atomic.durable_rmdir_at(descriptor, empty.name, label="directory")
        with pytest.raises(JournalIntegrityError, match="cannot remove directory"):
            journal_atomic.durable_rmdir_at(descriptor, occupied.name, label="directory")
        assert (occupied / "child").read_bytes() == b"event\n"
    finally:
        os.close(descriptor)


def test_owner_directory_open_rejects_real_non_owner_mode(tmp_path: Path) -> None:
    """Reject a real nonprivate directory before returning custody."""
    state = tmp_path / "state"
    state.mkdir(mode=0o755)
    state.chmod(0o755)

    with pytest.raises(JournalIntegrityError, match="mode 0700"):
        journal_atomic.open_owner_directory_nofollow(state, label="Fleet state directory")


def test_directory_removal_reports_parent_fsync_failure(tmp_path: Path) -> None:
    """Refuse durability confirmation after actual deletion and a kernel-denied flush."""
    directory = tmp_path / "empty"
    directory.mkdir()

    outcome = kernel_refusal(directory, "rmdir")

    assert outcome["refusal"] == "cannot remove segment directory"
    assert not directory.exists()
    durable_rmdir(directory, label="segment directory", missing_ok=True)
    ensure_owner_directory(directory, label="segment directory")
    durable_rmdir(directory, label="segment directory")
    assert not directory.exists()


@pytest.mark.parametrize(
    ("operation", "match"),
    [
        ("directory", "cannot prepare segment directory"),
        ("rename", "cannot rename segment"),
        ("chmod", "cannot seal segment"),
        ("unlink", "cannot remove segment"),
        ("remove-directory", "cannot remove segment directory"),
    ],
)
def test_metadata_operations_wrap_os_failures(tmp_path: Path, operation: str, match: str) -> None:
    """Map actual kernel-denied mutations to fixed refusals and preserve fixture custody."""
    source = tmp_path / "source"
    if operation == "remove-directory":
        source.mkdir(mode=0o700)
    elif operation != "directory":
        source.write_bytes(b"event")
        source.chmod(0o600)
    before = sorted(entry.name for entry in tmp_path.iterdir())

    outcome = kernel_refusal(source, operation)

    assert outcome["refusal"] == match
    assert sorted(entry.name for entry in tmp_path.iterdir()) == before
    if operation == "directory":
        ensure_owner_directory(source, label="segment directory")
        assert source.is_dir()
    elif operation == "remove-directory":
        durable_rmdir(source, label="segment directory")
        assert not source.exists()
    else:
        assert source.read_bytes() == b"event"
        assert stat.S_IMODE(source.stat().st_mode) == 0o600
        if operation == "rename":
            durable_rename(source, tmp_path / "destination", label="segment")
            assert (tmp_path / "destination").read_bytes() == b"event"
        elif operation == "chmod":
            seal_read_only(source, label="segment")
            assert stat.S_IMODE(source.stat().st_mode) == 0o400
        else:
            durable_unlink(source, label="segment")
            assert not source.exists()


def test_seal_closes_descriptor_when_file_fsync_fails(tmp_path: Path) -> None:
    """Close every acquired descriptor after the kernel refuses the actual file flush."""
    path = tmp_path / "segment"
    path.write_bytes(b"event")

    outcome = kernel_refusal(path, "seal")

    assert outcome["refusal"] == "cannot seal segment"
    assert path.read_bytes() == b"event"
    assert stat.S_IMODE(path.stat().st_mode) == 0o400
    seal_read_only(path, label="segment")
    assert path.read_bytes() == b"event"


@pytest.mark.parametrize("operation", ["close-rename", "close-unlink", "close-rmdir"])
def test_parent_close_refusal_preserves_completed_mutation_and_recovery(
    tmp_path: Path, operation: str
) -> None:
    """Report the failed close without treating a visible mutation as rolled back.

    Parameters
    ----------
    tmp_path : Path
        Private parent whose single-use child releases its held descriptor on exit.
    operation : str
        Public journal mutation that must complete before the close refusal.
    """
    source = tmp_path / "source"
    destination = tmp_path / "destination"
    if operation == "close-rmdir":
        ensure_owner_directory(source, label="segment")
    else:
        atomic_replace_bytes(source, b"original", label="segment")

    outcome = kernel_refusal(source, operation)

    assert outcome["refusal"] == "cannot close segment directory"
    assert not source.exists()
    if operation == "close-rename":
        assert destination.read_bytes() == b"original"
        durable_rename(destination, source, label="segment")
        assert source.read_bytes() == b"original"
    elif operation == "close-unlink":
        durable_unlink(source, label="segment", missing_ok=True)
        atomic_replace_bytes(source, b"recovered", label="segment")
        assert source.read_bytes() == b"recovered"
    else:
        durable_rmdir(source, label="segment", missing_ok=True)
        ensure_owner_directory(source, label="segment")
        assert source.is_dir()
    assert list(tmp_path.iterdir()) == [source]


@pytest.mark.parametrize("operation", ["open", "ensure", "read", "lock"])
def test_failed_parent_close_releases_new_directory(tmp_path: Path, operation: str) -> None:
    """Close the newly opened child when retiring its parent fails."""
    root = tmp_path / "journal"
    ensure_owner_directory(root, label="journal")
    outcome = kernel_refusal(root, "handoff-" + operation)
    assert (
        outcome["refusal"]
        == {
            "open": "cannot open journal",
            "ensure": "cannot prepare journal",
            "read": "journal for 'peer' is unreadable",
            "lock": "cannot acquire state-directory writer lock",
        }[operation]
    )
    assert list(root.iterdir()) == []
    atomic_replace_bytes(root / "events", b"recovered", label="journal")
    assert (root / "events").read_bytes() == b"recovered"


@pytest.mark.parametrize("operation", ["append", "cursor", "replace", "seal"])
def test_journal_file_close_is_not_retried(tmp_path: Path, operation: str) -> None:
    """Keep a failed close from consuming another descriptor or stranding a temporary."""
    target = tmp_path / "journal"
    atomic_replace_bytes(target, b"7", label="journal")
    outcome = kernel_refusal(target, "handoff-" + operation)
    assert (
        outcome["refusal"]
        == {
            "append": "cannot persist journal for 'peer'",
            "cursor": "cannot persist cursor for 'peer'",
            "replace": "cannot persist journal",
            "seal": "cannot seal journal",
        }[operation]
    )
    assert target.read_bytes() == (b"7new" if operation == "append" else b"7")
    assert list(tmp_path.iterdir()) == [target]
    atomic_replace_bytes(target, b"recovered", label="journal")
    assert target.read_bytes() == b"recovered"
