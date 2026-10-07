# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — hardened OTel receipt filesystem tests
"""Exercise new-only publication, strict reads, modes, bounds, and cleanup."""

from __future__ import annotations

import builtins
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from otel_test_support import sample_receipt
from synapse_fleet.otel_receipt import ReceiptIntegrityError
from synapse_fleet.otel_receipt_io import (
    MAX_RECEIPT_BYTES,
    preflight_export_receipt,
    read_export_receipt,
    write_export_receipt,
)


def _published(tmp_path: Path) -> Path:
    receipt = sample_receipt(tmp_path / "state")
    path = tmp_path / "evidence" / "receipt.json"
    path.parent.mkdir()
    return write_export_receipt(path, receipt)


def test_new_only_writer_round_trips_exact_owner_only_receipt(tmp_path: Path) -> None:
    """Publish a new receipt with exact POSIX owner permissions and verify its content."""
    receipt = sample_receipt(tmp_path / "state")
    path = tmp_path / "evidence" / "receipt.json"
    path.parent.mkdir()

    written = write_export_receipt(path, receipt)

    assert written == path
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert read_export_receipt(path) == receipt
    assert json.loads(path.read_text(encoding="utf-8")) == receipt.to_dict()


def test_writer_remains_new_only_without_platform_nofollow_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise the portable O_EXCL path when O_NOFOLLOW is unavailable."""
    receipt = sample_receipt(tmp_path / "state")
    path = tmp_path / "receipt.json"
    real_hasattr = builtins.hasattr

    def without_nofollow(value: object, name: str) -> bool:
        if value is os and name == "O_NOFOLLOW":
            return False
        return real_hasattr(value, name)

    with monkeypatch.context() as writer_environment:
        writer_environment.setattr(builtins, "hasattr", without_nofollow)
        assert write_export_receipt(path, receipt) == path
    assert read_export_receipt(path) == receipt


def test_preflight_and_writer_refuse_existing_or_symlink_targets(tmp_path: Path) -> None:
    """Refuse occupied and symlink targets without overwriting retained evidence."""
    receipt = sample_receipt(tmp_path / "state")
    parent = tmp_path / "evidence"
    parent.mkdir()
    existing = parent / "receipt.json"
    existing.write_text("keep", encoding="utf-8")

    with pytest.raises(FileExistsError, match="already exists"):
        preflight_export_receipt(existing)
    with pytest.raises(FileExistsError):
        write_export_receipt(existing, receipt)
    assert existing.read_text(encoding="utf-8") == "keep"

    link = parent / "link.json"
    link.symlink_to(parent / "missing")
    with pytest.raises(FileExistsError):
        preflight_export_receipt(link)


def test_receipt_parent_must_exist_and_not_be_a_symlink(tmp_path: Path) -> None:
    """Require an existing real parent before attempting new publication."""
    receipt = sample_receipt(tmp_path / "state")
    with pytest.raises(OSError, match="directory is unavailable"):
        write_export_receipt(tmp_path / "missing" / "receipt.json", receipt)

    real = tmp_path / "real"
    real.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    with pytest.raises(OSError, match="real directory"):
        write_export_receipt(alias / "receipt.json", receipt)


def test_writer_removes_partial_target_when_file_fsync_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Remove this writer's partial target after a file flush failure."""
    receipt = sample_receipt(tmp_path / "state")
    target = tmp_path / "receipt.json"

    def fail_fsync(_descriptor: int) -> None:
        raise OSError("injected fsync failure")

    monkeypatch.setattr(os, "fsync", fail_fsync)
    with pytest.raises(OSError, match="injected"):
        write_export_receipt(target, receipt)
    assert not target.exists()


def test_reader_refuses_missing_directory_symlink_and_wrong_mode(tmp_path: Path) -> None:
    """Refuse missing, nonregular, linked and improperly protected receipt inputs."""
    with pytest.raises(ReceiptIntegrityError, match="unavailable"):
        read_export_receipt(tmp_path / "missing.json")

    directory = tmp_path / "directory"
    directory.mkdir()
    with pytest.raises(ReceiptIntegrityError, match="regular file"):
        read_export_receipt(directory)

    published = _published(tmp_path / "published")
    alias = tmp_path / "receipt-link.json"
    alias.symlink_to(published)
    with pytest.raises(ReceiptIntegrityError, match="unavailable"):
        read_export_receipt(alias)

    published.chmod(0o644)
    with pytest.raises(ReceiptIntegrityError, match="mode must be 0600"):
        read_export_receipt(published)


def test_reader_refuses_oversize_invalid_utf8_and_non_object_json(tmp_path: Path) -> None:
    """Enforce byte, encoding and JSON-object bounds before schema verification."""
    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b"x" * (MAX_RECEIPT_BYTES + 1))
    oversized.chmod(0o600)
    with pytest.raises(ReceiptIntegrityError, match="exceeds"):
        read_export_receipt(oversized)

    invalid_utf8 = tmp_path / "invalid-utf8.json"
    invalid_utf8.write_bytes(b"\xff")
    invalid_utf8.chmod(0o600)
    with pytest.raises(ReceiptIntegrityError, match="strict JSON"):
        read_export_receipt(invalid_utf8)

    utf16 = tmp_path / "utf16.json"
    utf16.write_bytes('{"schema_version": 1}'.encode("utf-16"))
    utf16.chmod(0o600)
    with pytest.raises(ReceiptIntegrityError, match="strict JSON"):
        read_export_receipt(utf16)

    array = tmp_path / "array.json"
    array.write_text("[]", encoding="utf-8")
    array.chmod(0o600)
    with pytest.raises(ReceiptIntegrityError, match="JSON object"):
        read_export_receipt(array)


def test_reader_detects_duplicate_fields_before_self_digest(tmp_path: Path) -> None:
    """Reject repeated receipt keys before attempting self-digest validation."""
    published = _published(tmp_path / "published")
    text = published.read_text(encoding="utf-8")
    duplicated = text.replace(
        '  "collector_base":',
        '  "collector_base": "http://attacker.invalid",\n  "collector_base":',
        1,
    )
    published.write_text(duplicated, encoding="utf-8")
    published.chmod(0o600)

    with pytest.raises(ReceiptIntegrityError, match="repeats field 'collector_base'"):
        read_export_receipt(published)


def test_reader_detects_semantic_or_digest_tampering(tmp_path: Path) -> None:
    """Reject changed graph counts and a changed committed service identity."""
    published = _published(tmp_path / "published")
    document = json.loads(published.read_text(encoding="utf-8"))
    document["span_count"] += 1
    published.write_text(json.dumps(document), encoding="utf-8")
    published.chmod(0o600)

    with pytest.raises(ReceiptIntegrityError, match="event spans plus task roots"):
        read_export_receipt(published)

    digest_tampered = _published(tmp_path / "digest-tampered")
    document = json.loads(digest_tampered.read_text(encoding="utf-8"))
    document["service_name"] = "changed-service"
    digest_tampered.write_text(json.dumps(document), encoding="utf-8")
    digest_tampered.chmod(0o600)
    with pytest.raises(ReceiptIntegrityError, match="SHA-256 does not match"):
        read_export_receipt(digest_tampered)


def test_reader_refuses_same_size_metadata_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Detect a receipt mutation even when its byte count stays unchanged."""
    published = _published(tmp_path / "published")
    real_fstat = os.fstat
    calls = 0

    def changing_fstat(descriptor: int) -> os.stat_result | SimpleNamespace:
        """Change the second metadata observation without changing the file size."""
        nonlocal calls
        metadata = real_fstat(descriptor)
        calls += 1
        if calls != 2:
            return metadata
        return SimpleNamespace(
            st_mode=metadata.st_mode,
            st_dev=metadata.st_dev,
            st_ino=metadata.st_ino,
            st_uid=metadata.st_uid,
            st_nlink=metadata.st_nlink,
            st_size=metadata.st_size,
            st_mtime_ns=metadata.st_mtime_ns,
            st_ctime_ns=metadata.st_ctime_ns + 1,
        )

    monkeypatch.setattr(os, "fstat", changing_fstat)
    with pytest.raises(ReceiptIntegrityError, match="changed while it was being read"):
        read_export_receipt(published)


@pytest.mark.parametrize("failure", ("wrong-mode", "fdopen"))
def test_writer_removes_target_after_post_create_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    """Remove an unpublished receipt after mode or descriptor setup failure."""
    receipt = sample_receipt(tmp_path / "state")
    target = tmp_path / "receipt.json"
    if failure == "wrong-mode":
        real_stat = Path.stat

        def wrong_mode(path: Path, *, follow_symlinks: bool = True) -> SimpleNamespace:
            metadata = real_stat(path, follow_symlinks=follow_symlinks)
            return SimpleNamespace(st_mode=(metadata.st_mode & ~0o777) | 0o644)

        monkeypatch.setattr(Path, "stat", wrong_mode)
        match = "mode must be 0600"
    else:

        def fail_fdopen(*_args: object, **_kwargs: object) -> None:
            raise OSError("injected fdopen failure")

        monkeypatch.setattr(os, "fdopen", fail_fdopen)
        match = "injected fdopen"

    with pytest.raises(OSError, match=match):
        write_export_receipt(target, receipt)
    assert not target.exists()


def test_preflight_translates_target_inspection_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Return a bounded diagnostic when the target cannot be inspected."""
    target = tmp_path / "receipt.json"
    real_lstat = Path.lstat

    def denied(path: Path) -> os.stat_result:
        if path == target:
            raise PermissionError("injected target denial")
        return real_lstat(path)

    monkeypatch.setattr(Path, "lstat", denied)
    with pytest.raises(OSError, match="target cannot be inspected"):
        preflight_export_receipt(target)


def test_reader_translates_open_race_and_read_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fail closed when a checked receipt disappears or errors during reading."""
    published = _published(tmp_path / "published")
    real_open = os.open

    def fail_target_open(
        path: str | os.PathLike[str], flags: int, *args: int, **kwargs: int
    ) -> int:
        """Raise the injected open race only for the selected receipt target."""
        if Path(path).name == published.name:
            raise FileNotFoundError("injected replacement race")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", fail_target_open)
    with pytest.raises(ReceiptIntegrityError, match="receipt is unavailable"):
        read_export_receipt(published)

    monkeypatch.setattr(os, "open", real_open)
    real_fstat = os.fstat
    calls = 0

    def fail_second_fstat(descriptor: int) -> os.stat_result:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("injected read metadata failure")
        return real_fstat(descriptor)

    monkeypatch.setattr(os, "fstat", fail_second_fstat)
    with pytest.raises(ReceiptIntegrityError, match="receipt could not be read"):
        read_export_receipt(published)


@pytest.mark.parametrize(
    ("failure", "match"),
    (
        ("nonregular", "regular file"),
        ("mode", "mode must be 0600"),
        ("size", "exceeds"),
    ),
)
def test_reader_rechecks_descriptor_metadata_after_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
    match: str,
) -> None:
    """Reject a file whose opened descriptor no longer matches preflight."""
    published = _published(tmp_path / "published")
    real_fstat = os.fstat

    def changed_descriptor(descriptor: int) -> SimpleNamespace:
        """Present the selected unsafe descriptor metadata to the receipt reader."""
        metadata = real_fstat(descriptor)
        mode = metadata.st_mode
        size = metadata.st_size
        if failure == "nonregular":
            mode = stat.S_IFDIR | 0o700
        elif failure == "mode":
            mode = (mode & ~0o777) | 0o644
        else:
            size = MAX_RECEIPT_BYTES + 1
        return SimpleNamespace(
            st_mode=mode,
            st_dev=metadata.st_dev,
            st_ino=metadata.st_ino,
            st_uid=metadata.st_uid,
            st_nlink=metadata.st_nlink,
            st_size=size,
            st_mtime_ns=metadata.st_mtime_ns,
            st_ctime_ns=metadata.st_ctime_ns,
        )

    monkeypatch.setattr(os, "fstat", changed_descriptor)
    with pytest.raises(ReceiptIntegrityError, match=match):
        read_export_receipt(published)


def test_reader_rejects_an_oversized_descriptor_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Enforce the receipt byte bound on data returned after descriptor open."""
    published = _published(tmp_path / "published")

    def oversized_read(_descriptor: int, _size: int) -> bytes:
        """Violate the syscall byte bound to verify the retained defensive check."""
        return b"x" * (MAX_RECEIPT_BYTES + 1)

    monkeypatch.setattr(os, "read", oversized_read)
    with pytest.raises(ReceiptIntegrityError, match="exceeds"):
        read_export_receipt(published)
