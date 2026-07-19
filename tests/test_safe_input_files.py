# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — fail-closed regular-file input tests (FLEET-H-NEW-09)
"""Prove config/trust inputs refuse symlinks and non-regular files."""

from __future__ import annotations

import os

import pytest

from synapse_fleet.safe_input_files import (
    DEFAULT_MAX_INPUT_FILE_BYTES,
    UnsafeInputFileError,
    read_regular_file_nofollow,
)


def test_ordinary_regular_file_loads(tmp_path) -> None:
    path = tmp_path / "input.bin"
    path.write_bytes(b"payload-bytes")
    path.chmod(0o644)

    assert read_regular_file_nofollow(path, label="input") == b"payload-bytes"


def test_symlink_final_path_is_refused(tmp_path) -> None:
    target = tmp_path / "real.bin"
    target.write_bytes(b"secret")
    target.chmod(0o600)
    link = tmp_path / "link.bin"
    link.symlink_to(target)

    with pytest.raises(UnsafeInputFileError, match="symlink|unavailable"):
        read_regular_file_nofollow(link, label="input")


def test_directory_is_refused_as_non_regular(tmp_path) -> None:
    directory = tmp_path / "dir"
    directory.mkdir(mode=0o700)

    with pytest.raises(UnsafeInputFileError, match="regular file"):
        read_regular_file_nofollow(directory, label="input")


def test_fifo_is_refused_as_non_regular(tmp_path) -> None:
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo, 0o600)

    with pytest.raises(UnsafeInputFileError, match="regular file|unavailable"):
        read_regular_file_nofollow(fifo, label="input")


def test_missing_path_is_unavailable(tmp_path) -> None:
    with pytest.raises(UnsafeInputFileError, match="unavailable"):
        read_regular_file_nofollow(tmp_path / "missing.bin", label="input")


def test_oversized_file_is_refused(tmp_path) -> None:
    path = tmp_path / "big.bin"
    path.write_bytes(b"x" * 32)
    path.chmod(0o600)

    with pytest.raises(UnsafeInputFileError, match="exceeds"):
        read_regular_file_nofollow(path, label="input", max_bytes=16)


def test_default_max_bytes_is_one_mib() -> None:
    assert DEFAULT_MAX_INPUT_FILE_BYTES == 1_048_576


def test_invalid_max_bytes_is_rejected(tmp_path) -> None:
    path = tmp_path / "ok.bin"
    path.write_bytes(b"x")
    with pytest.raises(UnsafeInputFileError, match="max_bytes"):
        read_regular_file_nofollow(path, label="input", max_bytes=0)
