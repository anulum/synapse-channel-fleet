# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — fail-closed regular-file input tests
"""Prove config/trust inputs refuse symlinks and non-regular files."""

from __future__ import annotations

import errno
import os
import stat
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from journal_kernel_support import kernel_refusal
from runtime_type_support import change_file_mtime_after_fstat
from synapse_fleet import safe_input_files
from synapse_fleet.journal_atomic import ensure_owner_directory
from synapse_fleet.safe_input_files import (
    DEFAULT_MAX_INPUT_FILE_BYTES,
    UnsafeInputFileError,
    read_owner_only_file_at,
    read_owner_only_file_nofollow,
    read_regular_file_nofollow,
)


def test_leaf_descriptor_open_refuses_unsupported_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(safe_input_files, "os", SimpleNamespace(name="unsupported"))

    with pytest.raises(OSError) as failure:
        safe_input_files._open_nofollow_leaf_descriptor(0, "metadata.json")

    assert failure.value.errno == errno.ENOTSUP


def test_ordinary_regular_file_loads(tmp_path: Path) -> None:
    path = tmp_path / "input.bin"
    path.write_bytes(b"payload-bytes")
    path.chmod(0o644)

    assert read_regular_file_nofollow(path, label="input") == b"payload-bytes"


@pytest.mark.parametrize("mode", [0o400, 0o600])
def test_owner_only_reader_accepts_exact_private_modes(tmp_path: Path, mode: int) -> None:
    path = tmp_path / "credential.pem"
    path.write_bytes(b"private-material")
    path.chmod(mode)

    assert read_owner_only_file_nofollow(path, label="client key") == b"private-material"


def test_owner_only_leaf_reader_stays_bound_to_held_directory(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    path = state / "metadata.json"
    path.write_bytes(b"validated-original")
    path.chmod(0o600)
    descriptor = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
    original = tmp_path / "original"
    replacement = tmp_path / "replacement"
    replacement.mkdir(mode=0o700)
    replacement_path = replacement / path.name
    replacement_path.write_bytes(b"replacement-other")
    replacement_path.chmod(0o600)

    try:
        state.rename(original)
        replacement.rename(state)
        raw = read_owner_only_file_at(
            descriptor,
            path.name,
            label="metadata",
            expected_posix_mode=0o600,
            require_single_link=True,
        )
    finally:
        os.close(descriptor)

    assert raw == b"validated-original"
    assert (state / path.name).read_bytes() == b"replacement-other"


@pytest.mark.parametrize("name", ["", ".", "..", "nested/metadata.json", "/metadata.json"])
def test_owner_only_leaf_reader_refuses_non_leaf_names(tmp_path: Path, name: str) -> None:
    descriptor = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(UnsafeInputFileError, match="unavailable"):
            read_owner_only_file_at(descriptor, name, label="metadata")
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("mode", [0o440, 0o640, 0o644, 0o660, 0o666])
def test_owner_only_reader_refuses_every_other_mode(tmp_path: Path, mode: int) -> None:
    path = tmp_path / "credential.pem"
    path.write_bytes(b"must-not-appear-in-the-error")
    path.chmod(mode)

    with pytest.raises(UnsafeInputFileError, match="0400 or 0600") as failure:
        read_owner_only_file_nofollow(path, label="client key")

    assert "must-not-appear" not in str(failure.value)


def test_owner_only_reader_refuses_unreadable_mode(tmp_path: Path) -> None:
    path = tmp_path / "credential.pem"
    path.write_bytes(b"private-material")
    path.chmod(0o000)

    with pytest.raises(UnsafeInputFileError, match="unavailable|0400 or 0600"):
        read_owner_only_file_nofollow(path, label="client key")


def test_owner_only_reader_refuses_empty_and_symlink_credentials(tmp_path: Path) -> None:
    empty = tmp_path / "empty.pem"
    empty.touch(mode=0o600)
    with pytest.raises(UnsafeInputFileError, match="empty"):
        read_owner_only_file_nofollow(empty, label="client key")

    target = tmp_path / "target.pem"
    target.write_bytes(b"private")
    target.chmod(0o600)
    link = tmp_path / "link.pem"
    link.symlink_to(target)
    with pytest.raises(UnsafeInputFileError, match="symlink|unavailable"):
        read_owner_only_file_nofollow(link, label="client key")


def test_symlink_final_path_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "real.bin"
    target.write_bytes(b"secret")
    target.chmod(0o600)
    link = tmp_path / "link.bin"
    link.symlink_to(target)

    with pytest.raises(UnsafeInputFileError, match="symlink|unavailable"):
        read_regular_file_nofollow(link, label="input")


def test_symlinked_parent_component_is_refused(tmp_path: Path) -> None:
    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    target = real_parent / "input.bin"
    target.write_bytes(b"payload")
    alias = tmp_path / "alias-parent"
    alias.symlink_to(real_parent, target_is_directory=True)

    with pytest.raises(UnsafeInputFileError, match="unavailable"):
        read_regular_file_nofollow(alias / "input.bin", label="input")


def test_directory_is_refused_as_non_regular(tmp_path: Path) -> None:
    directory = tmp_path / "dir"
    directory.mkdir(mode=0o700)

    with pytest.raises(UnsafeInputFileError, match="regular file"):
        read_regular_file_nofollow(directory, label="input")


def test_fifo_is_refused_as_non_regular(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo, 0o600)

    with pytest.raises(UnsafeInputFileError, match="regular file|unavailable"):
        read_regular_file_nofollow(fifo, label="input")


def test_missing_path_is_unavailable(tmp_path: Path) -> None:
    with pytest.raises(UnsafeInputFileError, match="unavailable"):
        read_regular_file_nofollow(tmp_path / "missing.bin", label="input")


def test_oversized_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "big.bin"
    path.write_bytes(b"x" * 32)
    path.chmod(0o600)

    with pytest.raises(UnsafeInputFileError, match="exceeds"):
        read_regular_file_nofollow(path, label="input", max_bytes=16)


def test_default_max_bytes_is_one_mib() -> None:
    assert DEFAULT_MAX_INPUT_FILE_BYTES == 1_048_576


def test_invalid_max_bytes_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "ok.bin"
    path.write_bytes(b"x")
    with pytest.raises(UnsafeInputFileError, match="max_bytes"):
        read_regular_file_nofollow(path, label="input", max_bytes=0)


def test_open_failure_is_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An ``os.open`` OSError (e.g. O_NOFOLLOW race, permission) fails closed."""
    path = tmp_path / "ok.bin"
    path.write_bytes(b"payload")
    path.chmod(0o600)

    def _refuse_open(*_args: object, **_kwargs: object) -> int:
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(os, "open", _refuse_open)
    with pytest.raises(UnsafeInputFileError, match="unavailable"):
        read_regular_file_nofollow(path, label="input")


def test_descriptor_non_regular_after_open_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path that passes lstat but whose fd is non-regular (TOCTOU) is refused."""
    path = tmp_path / "ok.bin"
    path.write_bytes(b"payload")
    path.chmod(0o600)

    class _FifoStat:
        st_mode = stat.S_IFIFO | 0o600
        st_size = 7

    monkeypatch.setattr(os, "fstat", lambda _fd: _FifoStat())
    with pytest.raises(UnsafeInputFileError, match="regular file"):
        read_regular_file_nofollow(path, label="input")


def test_owner_only_reader_refuses_foreign_effective_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "credential.pem"
    path.write_bytes(b"private-material")
    path.chmod(0o600)
    foreign_uid = path.stat().st_uid + 1
    monkeypatch.setattr(os, "geteuid", lambda: foreign_uid)

    with pytest.raises(UnsafeInputFileError, match="effective service user"):
        read_owner_only_file_nofollow(path, label="client key")


def test_descriptor_metadata_change_during_read_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "input.bin"
    path.write_bytes(b"payload")
    change_file_mtime_after_fstat(path, monkeypatch)

    with pytest.raises(UnsafeInputFileError, match="changed while"):
        read_regular_file_nofollow(path, label="input")


def test_read_error_surfaces_as_unreadable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An ``os.read`` OSError after a valid open surfaces as could-not-read."""
    path = tmp_path / "ok.bin"
    path.write_bytes(b"payload")
    path.chmod(0o600)

    def _refuse_read(*_args: object, **_kwargs: object) -> bytes:
        raise OSError(errno.EIO, "I/O error")

    monkeypatch.setattr(os, "read", _refuse_read)
    with pytest.raises(UnsafeInputFileError, match="could not be read"):
        read_regular_file_nofollow(path, label="input")


def test_growth_past_bound_after_fstat_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file that grows after fstat is refused by the bounded read."""
    path = tmp_path / "ok.bin"
    path.write_bytes(b"")
    path.chmod(0o600)
    initial = path.stat()
    real_fstat = os.fstat
    grew = False

    def grow_after_fstat(descriptor: int) -> os.stat_result:
        nonlocal grew
        metadata = real_fstat(descriptor)
        if not grew and os.path.samestat(metadata, initial):
            path.write_bytes(b"x" * 64)
            grew = True
        return metadata

    monkeypatch.setattr(os, "fstat", grow_after_fstat)
    with pytest.raises(UnsafeInputFileError, match="exceeds"):
        read_regular_file_nofollow(path, label="input", max_bytes=8)
    assert grew


@pytest.mark.parametrize("operation", ["input-regular", "input-owner"])
def test_failed_parent_close_releases_opened_input_without_retrying_close(
    tmp_path: Path, operation: str
) -> None:
    """Close the newly opened input descriptor when retiring its parent directory fails."""
    if os.name != "posix":
        return
    root = tmp_path / "inputs"
    ensure_owner_directory(root, label="inputs")
    target = root / "credential.pem"
    target.write_bytes(b"private-material\n")
    target.chmod(0o600)

    outcome = kernel_refusal(target, "handoff-" + operation)

    expected = (
        "input is unavailable" if operation == "input-regular" else "client key is unavailable"
    )
    assert outcome["refusal"] == expected
    assert read_owner_only_file_nofollow(target, label="client key") == b"private-material\n"


@pytest.mark.parametrize(
    ("spelling", "normal"),
    [
        ("\\\\?\\UNC\\server\\share\\keys\\peer.token", "\\\\server\\share\\keys\\peer.token"),
        ("\\\\?\\C:\\fleet\\run\\..\\peer.token", "C:\\fleet\\peer.token"),
        ("C:/fleet/peer.token", "C:\\fleet\\peer.token"),
    ],
    ids=["extended-unc", "extended-dos", "slashes"],
)
def test_windows_paths_normalise_to_one_case_preserving_spelling(
    spelling: str, normal: str
) -> None:
    """Extended UNC and DOS prefixes and forward slashes reduce to the held-handle form."""
    assert safe_input_files._normalise_windows_path(spelling) == normal


def test_windows_owner_check_fails_closed_when_core_lacks_the_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Core without the SID/DACL proof refuses the file instead of skipping the check."""
    # The real module exports the proof lazily; a stand-in without it is an older Core.
    name = "synapse_channel.federation_api.security"
    monkeypatch.setitem(sys.modules, name, ModuleType(name))
    with pytest.raises(UnsafeInputFileError, match="owner validation is unavailable"):
        safe_input_files._assert_windows_owner_only_file_path(
            tmp_path / "peer.token", label="token"
        )
