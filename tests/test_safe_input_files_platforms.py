# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — portable trust-input custody boundary tests
"""Prove unsupported and Windows custody branches remain fail closed."""

from __future__ import annotations

import ctypes
import os
import sys
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

import synapse_fleet.safe_input_files as safe_input_files
from synapse_fleet.safe_input_files import (
    UnsafeInputFileError,
    read_owner_only_file_at,
    read_owner_only_file_nofollow,
    read_regular_file_nofollow,
)


class _FakeWindowsFunction:
    def __init__(self, implementation: Callable[..., object]) -> None:
        self._implementation = implementation
        self.argtypes: list[object] | None = None
        self.restype: object | None = None

    def __call__(self, *args: object) -> object:
        return self._implementation(*args)


def _install_fake_windows_file_api(
    monkeypatch: pytest.MonkeyPatch,
    *,
    transfer: Callable[[int, int], int],
    failure: str | None = None,
) -> tuple[list[tuple[object, ...]], list[int]]:
    resolved_path = r"\\?\C:\Fleet\input.json"
    create_calls: list[tuple[object, ...]] = []
    closed_handles: list[int] = []

    def create_file(*args: object) -> int | None:
        create_calls.append(args)
        if failure == "create":
            return None
        return 97

    def get_information(
        _handle: object,
        _information_class: object,
        information: object,
        _size: object,
    ) -> int:
        if failure == "information":
            return 0
        information._obj.FileAttributes = 0x80  # type: ignore[attr-defined]
        return 1

    def get_final_path(
        _handle: object,
        buffer: object,
        _size: object,
        _flags: object,
    ) -> int:
        if buffer is None:
            if failure == "size":
                return 0
            return len(resolved_path) + 1
        if failure == "resolved":
            return 0
        if failure == "grown":
            return len(resolved_path) + 1
        buffer.value = resolved_path  # type: ignore[attr-defined]
        return len(resolved_path)

    def close_handle(handle: object) -> int:
        closed_handles.append(int(handle))
        return 1

    kernel32 = SimpleNamespace(
        CreateFileW=_FakeWindowsFunction(create_file),
        GetFileInformationByHandleEx=_FakeWindowsFunction(get_information),
        GetFinalPathNameByHandleW=_FakeWindowsFunction(get_final_path),
        CloseHandle=_FakeWindowsFunction(close_handle),
    )
    monkeypatch.setattr(
        ctypes,
        "WinDLL",
        lambda name, *, use_last_error: kernel32,
        raising=False,
    )
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 5, raising=False)
    monkeypatch.setattr(
        ctypes,
        "WinError",
        lambda code: OSError(code, f"simulated Win32 error {code}"),
        raising=False,
    )
    monkeypatch.setitem(
        sys.modules,
        "msvcrt",
        SimpleNamespace(open_osfhandle=transfer),
    )
    return create_calls, closed_handles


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


def test_windows_native_open_uses_read_only_nondelete_sharing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transfers: list[tuple[int, int]] = []

    def transfer(handle: int, flags: int) -> int:
        transfers.append((handle, flags))
        return 41

    create_calls, closed_handles = _install_fake_windows_file_api(
        monkeypatch,
        transfer=transfer,
    )

    descriptor = safe_input_files._open_windows_nofollow_descriptor(Path(r"C:\Fleet\input.json"))

    assert descriptor == 41
    assert len(create_calls) == 1
    create = create_calls[0]
    assert create[1] == 0x80000000  # GENERIC_READ
    assert create[2] == 0x00000001  # FILE_SHARE_READ; write/delete are withheld
    assert int(create[5]) & 0x00200000  # FILE_FLAG_OPEN_REPARSE_POINT
    assert int(create[5]) & 0x02000000  # FILE_FLAG_BACKUP_SEMANTICS
    assert transfers == [(97, os.O_RDONLY | getattr(os, "O_BINARY", 0))]
    assert closed_handles == []  # CRT descriptor owns the transferred handle


def test_windows_native_open_closes_handle_when_crt_transfer_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def reject_transfer(_handle: int, _flags: int) -> int:
        raise OSError("injected CRT transfer refusal")

    _create_calls, closed_handles = _install_fake_windows_file_api(
        monkeypatch,
        transfer=reject_transfer,
    )

    with pytest.raises(OSError, match="injected CRT transfer refusal"):
        safe_input_files._open_windows_nofollow_descriptor(Path(r"C:\Fleet\input.json"))

    assert closed_handles == [97]


@pytest.mark.parametrize(
    ("failure", "expected_closed"),
    [
        ("create", []),
        ("information", [97]),
        ("size", [97]),
        ("resolved", [97]),
        ("grown", [97]),
    ],
)
def test_windows_native_open_failure_paths_close_untransferred_handle(
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
    expected_closed: list[int],
) -> None:
    _create_calls, closed_handles = _install_fake_windows_file_api(
        monkeypatch,
        transfer=lambda _handle, _flags: 41,
        failure=failure,
    )

    with pytest.raises(OSError):
        safe_input_files._open_windows_nofollow_descriptor(Path(r"C:\Fleet\input.json"))

    assert closed_handles == expected_closed


def test_owner_only_reader_enforces_exact_mode_and_single_link(tmp_path: Path) -> None:
    path = tmp_path / "credential.pem"
    path.write_bytes(b"private-material")
    path.chmod(0o600)

    with pytest.raises(UnsafeInputFileError, match="mode must be 0400"):
        read_owner_only_file_nofollow(
            path,
            label="client key",
            expected_posix_mode=0o400,
        )
    assert (
        read_owner_only_file_nofollow(
            path,
            label="client key",
            expected_posix_mode=0o600,
        )
        == b"private-material"
    )

    alias = tmp_path / "credential-alias.pem"
    os.link(path, alias)
    with pytest.raises(UnsafeInputFileError, match="exactly one link"):
        read_owner_only_file_nofollow(
            path,
            label="client key",
            require_single_link=True,
        )


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows reparse-point support")
def test_windows_native_reader_refuses_leaf_and_parent_symlinks(tmp_path: Path) -> None:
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


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows descriptor behavior")
def test_windows_native_descriptor_relative_reader_fails_closed() -> None:
    with pytest.raises(UnsafeInputFileError, match="unavailable"):
        read_owner_only_file_at(0, "metadata.json", label="metadata")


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
