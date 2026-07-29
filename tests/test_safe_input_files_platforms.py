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
from types import SimpleNamespace

import pytest

import synapse_fleet.safe_input_files as safe_input_files
from synapse_fleet.safe_input_files import (
    UnsafeInputFileError,
    read_owner_only_file_nofollow,
    read_regular_file_nofollow,
)


def test_windows_owner_validator_resolves_product_core_capability(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "credential.pem"
    calls: list[tuple[Path, str]] = []

    def _validate(candidate: Path, *, purpose: str) -> None:
        calls.append((candidate, purpose))

    monkeypatch.setattr(
        safe_input_files,
        "import_module",
        lambda _name: SimpleNamespace(assert_owner_only_file_path=_validate),
    )

    safe_input_files._assert_windows_owner_only_file_path(path, label="client key")

    assert calls == [(path, "client key")]


def test_windows_owner_validator_fails_closed_when_capability_is_absent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _missing(_name: str) -> object:
        raise ModuleNotFoundError("secure_path")

    monkeypatch.setattr(safe_input_files, "import_module", _missing)

    with pytest.raises(UnsafeInputFileError, match="unavailable in the installed Core"):
        safe_input_files._assert_windows_owner_only_file_path(
            tmp_path / "credential.pem",
            label="client key",
        )


def test_windows_owner_validator_maps_core_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _refuse(_path: Path, *, purpose: str) -> None:
        raise ValueError(f"{purpose}: restrictive DACL required")

    monkeypatch.setattr(
        safe_input_files,
        "import_module",
        lambda _name: SimpleNamespace(assert_owner_only_file_path=_refuse),
    )

    with pytest.raises(UnsafeInputFileError, match="restrictive DACL required"):
        safe_input_files._assert_windows_owner_only_file_path(
            tmp_path / "credential.pem",
            label="client key",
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

    def _refuse(candidate: Path) -> int:
        raise OSError(None, "reparse-point input refused", str(candidate))

    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(safe_input_files, "_open_windows_nofollow_descriptor", _refuse)

    with pytest.raises(UnsafeInputFileError, match="reparse-point input refused"):
        read_regular_file_nofollow(link, label="input")


@pytest.mark.parametrize(
    ("raw", "normalised"),
    [
        (r"\\?\C:\Fleet\state\..\input.json", r"C:\Fleet\input.json"),
        (r"\\?\UNC\Server\Share\Fleet\input.json", r"\\Server\Share\Fleet\input.json"),
        (r"C:/Fleet/input.json", r"C:\Fleet\input.json"),
    ],
)
def test_windows_final_path_normalisation(raw: str, normalised: str) -> None:
    assert safe_input_files._normalise_windows_path(raw) == normalised


def test_windows_held_handle_path_accepts_exact_normalised_identity() -> None:
    safe_input_files._validate_windows_handle_path(
        lexical_path=r"C:\Fleet\state\input.json",
        resolved_path=r"\\?\C:\Fleet\state\input.json",
        file_attributes=0x80,
    )


def test_windows_held_handle_path_refuses_leaf_reparse_and_resolved_parent() -> None:
    with pytest.raises(OSError, match="reparse-point input refused"):
        safe_input_files._validate_windows_handle_path(
            lexical_path=r"C:\Fleet\state\input.json",
            resolved_path=r"\\?\C:\Fleet\state\input.json",
            file_attributes=safe_input_files._WINDOWS_REPARSE_ATTRIBUTE,
        )
    with pytest.raises(OSError, match="reparse-point parent input refused"):
        safe_input_files._validate_windows_handle_path(
            lexical_path=r"C:\Fleet\alias\input.json",
            resolved_path=r"\\?\D:\custody\input.json",
            file_attributes=0x80,
        )
    with pytest.raises(OSError, match="reparse-point parent input refused"):
        safe_input_files._validate_windows_handle_path(
            lexical_path=r"C:\Fleet\Alias\input.json",
            resolved_path=r"\\?\C:\Fleet\alias\input.json",
            file_attributes=0x80,
        )


def test_windows_branch_delegates_to_native_held_handle_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "input.bin"
    calls: list[Path] = []

    def _open(candidate: Path) -> int:
        calls.append(candidate)
        return 73

    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(safe_input_files, "_open_windows_nofollow_descriptor", _open)

    assert safe_input_files._open_nofollow_descriptor(path) == 73
    assert calls == [path]


def test_windows_native_reader_refuses_leaf_and_parent_symlinks(tmp_path: Path) -> None:
    if os.name != "nt":
        return
    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    target = real_parent / "input.bin"
    target.write_bytes(b"must-not-cross-link")
    assert read_regular_file_nofollow(target, label="input") == b"must-not-cross-link"
    leaf = tmp_path / "leaf.bin"
    parent = tmp_path / "parent"
    leaf.symlink_to(target)
    parent.symlink_to(real_parent, target_is_directory=True)

    with pytest.raises(UnsafeInputFileError, match="reparse-point"):
        read_regular_file_nofollow(leaf, label="input")
    with pytest.raises(UnsafeInputFileError, match="reparse-point"):
        read_regular_file_nofollow(parent / "input.bin", label="input")


def test_windows_owner_proof_failure_is_refused_before_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed Windows SID/DACL proof prevents credential consumption."""
    path = tmp_path / "credential.pem"
    path.write_bytes(b"private-material")
    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(
        safe_input_files,
        "_open_windows_nofollow_descriptor",
        lambda candidate: os.open(candidate, os.O_RDONLY),
    )

    def _refuse_owner(_path: Path, *, label: str) -> None:
        del label
        raise UnsafeInputFileError("client key: Windows owner/DACL proof failed")

    monkeypatch.setattr(safe_input_files, "_assert_windows_owner_only_file_path", _refuse_owner)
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
    monkeypatch.setattr(
        safe_input_files,
        "_open_windows_nofollow_descriptor",
        lambda candidate: os.open(candidate, os.O_RDONLY),
    )
    calls = 0

    def _replace_after_first_proof(_path: Path, *, label: str) -> None:
        nonlocal calls
        del label
        calls += 1
        if calls == 2:
            raise UnsafeInputFileError("replacement path")

    monkeypatch.setattr(
        safe_input_files,
        "_assert_windows_owner_only_file_path",
        _replace_after_first_proof,
    )
    with pytest.raises(UnsafeInputFileError, match="changed while"):
        read_owner_only_file_nofollow(path, label="client key")
    assert calls == 2
