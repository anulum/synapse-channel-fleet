# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — portable trust-input custody boundary tests
"""Prove unsupported and Windows custody branches remain fail closed."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from synapse_channel.core.secure_path import SecurePathError

import synapse_fleet.safe_input_files as safe_input_files
from synapse_fleet.safe_input_files import (
    UnsafeInputFileError,
    read_owner_only_file_nofollow,
    read_regular_file_nofollow,
)


def test_unsupported_platform_refuses_owner_and_nofollow_proofs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unknown platform cannot silently bypass either custody proof."""
    path = tmp_path / "input.bin"
    path.write_bytes(b"payload")
    monkeypatch.setattr(os, "name", "unsupported")

    with pytest.raises(UnsafeInputFileError, match="owner validation is unavailable"):
        safe_input_files._validate_permissions(path.stat(), label="client key", owner_only=True)
    with pytest.raises(OSError, match="full-component no-follow open is unavailable"):
        safe_input_files._open_nofollow_descriptor(path)


def test_windows_path_branch_refuses_symlink_leaf(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The portable Windows branch refuses a reparse-like symlink leaf."""
    target = tmp_path / "target.bin"
    target.write_bytes(b"payload")
    link = tmp_path / "link.bin"
    link.symlink_to(target)
    monkeypatch.setattr(os, "name", "nt")

    with pytest.raises(UnsafeInputFileError, match="final path is a symlink"):
        read_regular_file_nofollow(link, label="input")


def test_windows_owner_proof_failure_is_refused_before_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed Windows SID/DACL proof prevents credential consumption."""
    path = tmp_path / "credential.pem"
    path.write_bytes(b"private-material")
    monkeypatch.setattr(os, "name", "nt")

    def _refuse_owner(
        _path: str | Path,
        *,
        purpose: str,
        require_single_link: bool = False,
    ) -> None:
        del purpose, require_single_link
        raise SecurePathError("client key: Windows owner/DACL proof failed")

    monkeypatch.setattr(safe_input_files, "assert_owner_only_file_path", _refuse_owner)
    with pytest.raises(UnsafeInputFileError, match="owner/DACL proof failed"):
        read_owner_only_file_nofollow(path, label="client key")


def test_windows_owner_proof_is_rechecked_after_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A path replacement between Windows custody proofs fails closed."""
    path = tmp_path / "credential.pem"
    path.write_bytes(b"private-material")
    monkeypatch.setattr(os, "name", "nt")
    calls = 0

    def _replace_after_first_proof(
        _path: str | Path,
        *,
        purpose: str,
        require_single_link: bool = False,
    ) -> None:
        nonlocal calls
        del purpose, require_single_link
        calls += 1
        if calls == 2:
            raise SecurePathError("replacement path")

    monkeypatch.setattr(
        safe_input_files,
        "assert_owner_only_file_path",
        _replace_after_first_proof,
    )
    with pytest.raises(UnsafeInputFileError, match="changed while"):
        read_owner_only_file_nofollow(path, label="client key")
    assert calls == 2
