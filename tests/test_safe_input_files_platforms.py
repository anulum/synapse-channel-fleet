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
from types import FrameType, SimpleNamespace
from typing import Protocol, cast

import pytest

import synapse_fleet.safe_input_files as safe_input_files
from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    ensure_owner_directory,
    open_owner_directory_nofollow,
    seal_read_only,
)
from synapse_fleet.safe_input_files import (
    UnsafeInputFileError,
    read_owner_only_file_at,
    read_owner_only_file_nofollow,
    read_regular_file_nofollow,
)


@pytest.mark.parametrize("held_directory", [False, True])
def test_owner_reader_refuses_removed_read_only_protection_and_recovers(
    tmp_path: Path, held_directory: bool
) -> None:
    """Actual host protection is required and restored without changing private bytes."""
    root = tmp_path / "read-only-inputs"
    ensure_owner_directory(root, label="input directory")
    path = root / "sealed.bin"
    payload = b"PRIVATE_SEALED_INPUT"
    atomic_replace_bytes(path, payload, label="sealed input")
    descriptor = open_owner_directory_nofollow(root, label="input directory")
    assert descriptor is not None

    def read() -> bytes:
        """Read the sealed file through the selected public custody entry point."""
        if held_directory:
            return read_owner_only_file_at(
                descriptor, path.name, label="sealed input", require_read_only=True
            )
        return read_owner_only_file_nofollow(path, label="sealed input", require_read_only=True)

    try:
        with pytest.raises(UnsafeInputFileError, match="^sealed input must be read-only$"):
            read()
        assert path.read_bytes() == payload
        seal_read_only(path, label="sealed input")
        assert read() == payload
        path.chmod(0o600)
        with pytest.raises(UnsafeInputFileError, match="^sealed input must be read-only$"):
            read()
        assert path.read_bytes() == payload
        seal_read_only(path, label="sealed input")
        assert read() == payload
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("held_directory", [False, True])
def test_sealed_reader_refuses_protection_removed_at_post_read_metadata(
    tmp_path: Path, held_directory: bool
) -> None:
    """Remove real file protection at the final metadata boundary and recover safely.

    Native attribute validation follows the descriptor metadata read. POSIX
    captures protection in that read. Both public entry points must refuse
    the real transition while retaining the original private bytes.
    """
    root = tmp_path / "sealed-metadata-race"
    ensure_owner_directory(root, label="sealed input fixture")
    path = root / "sealed.bin"
    payload = b"private-sealed-metadata"
    atomic_replace_bytes(path, payload, label="sealed input")
    seal_read_only(path, label="sealed input")
    directory = open_owner_directory_nofollow(root, label="sealed input fixture")
    assert directory is not None
    changed = False

    def observe(frame: FrameType, event: str, operation: object) -> None:
        """Remove actual protection once at the real final descriptor metadata read."""
        nonlocal changed
        if (
            not changed
            and event == ("c_return" if os.name == "nt" else "c_call")
            and operation is os.fstat
            and frame.f_globals.get("__name__") == "synapse_fleet.safe_input_files"
            and frame.f_code.co_name == "_read_regular_file"
            and "raw" in frame.f_locals
        ):
            changed = True
            path.chmod(0o600)

    def read() -> bytes:
        """Consume the sealed fixture through the requested public entry point."""
        if held_directory:
            return read_owner_only_file_at(
                directory, path.name, label="sealed input", require_read_only=True
            )
        return read_owner_only_file_nofollow(path, label="sealed input", require_read_only=True)

    previous = sys.getprofile()
    assert previous is None
    try:
        sys.setprofile(observe)
        try:
            with pytest.raises(UnsafeInputFileError, match="changed while it was being read"):
                read()
        finally:
            sys.setprofile(previous)
        assert changed and path.read_bytes() == payload
        with pytest.raises(UnsafeInputFileError, match="must be read-only"):
            read()
        seal_read_only(path, label="sealed input")
        assert read() == payload
    finally:
        os.close(directory)


@pytest.mark.parametrize("require_single_link", [False, True])
def test_descriptor_reader_applies_single_link_policy_on_actual_host(
    tmp_path: Path, require_single_link: bool
) -> None:
    """Enforce the selected hardlink policy through a held directory on the actual host."""
    root = tmp_path / "held-owner-inputs"
    ensure_owner_directory(root, label="input directory")
    path = root / "input.bin"
    atomic_replace_bytes(path, b"owned-linked-input", label="input")
    os.link(path, root / "alias.bin")
    assert path.stat().st_nlink == 2
    descriptor = open_owner_directory_nofollow(root, label="input directory")
    assert descriptor is not None
    try:
        if require_single_link:
            with pytest.raises(UnsafeInputFileError, match="exactly one link"):
                read_owner_only_file_at(
                    descriptor, "input.bin", label="input", require_single_link=True
                )
        else:
            assert read_owner_only_file_at(descriptor, "input.bin", label="input") == (
                b"owned-linked-input"
            )
        assert (root / "alias.bin").read_bytes() == b"owned-linked-input"
    finally:
        os.close(descriptor)


def test_public_path_readers_preserve_private_bytes_across_policy_refusals(
    tmp_path: Path,
) -> None:
    """Read a real owned file and preserve it when size, type and link policies refuse."""
    root = tmp_path / "private-input-custody"
    ensure_owner_directory(root, label="input directory")
    path = root / "credential-λ.pem"
    payload = b"private-material\n"
    atomic_replace_bytes(path, payload, label="client key")
    assert read_regular_file_nofollow(path, label="input") == payload
    assert read_owner_only_file_nofollow(path, label="client key") == payload
    with pytest.raises(UnsafeInputFileError, match="^input exceeds 2 bytes$"):
        read_regular_file_nofollow(path, label="input", max_bytes=2)
    with pytest.raises(UnsafeInputFileError, match="^input must be a regular file$"):
        read_regular_file_nofollow(root, label="input")
    with pytest.raises(UnsafeInputFileError, match="^input is unavailable$"):
        read_regular_file_nofollow(root / "PRIVATE_ABSENT_MARKER", label="input")
    alias = root / "credential-alias.pem"
    os.link(path, alias)
    assert read_owner_only_file_nofollow(path, label="client key") == payload
    with pytest.raises(UnsafeInputFileError, match="^client key must have exactly one link"):
        read_owner_only_file_nofollow(path, label="client key", require_single_link=True)
    assert path.read_bytes() == alias.read_bytes() == payload
    alias.unlink()
    assert (
        read_owner_only_file_nofollow(path, label="client key", require_single_link=True) == payload
    )
    empty = root / "empty.pem"
    atomic_replace_bytes(empty, b"", label="empty key")
    assert read_regular_file_nofollow(empty, label="input") == b""
    with pytest.raises(UnsafeInputFileError, match="^client key is empty$"):
        read_owner_only_file_nofollow(empty, label="client key")
    assert path.read_bytes() == payload
    assert empty.read_bytes() == b""


def test_public_path_readers_refuse_real_redirects_without_echoing_lexical_paths(
    tmp_path: Path,
) -> None:
    """Leaf and parent links refuse through the real host API and preserve their target."""
    root = tmp_path / "private-redirect-target"
    ensure_owner_directory(root, label="input directory")
    path = root / "credential.pem"
    payload = b"must-not-cross-link\n"
    atomic_replace_bytes(path, payload, label="client key")
    leaf = tmp_path / "PRIVATE_LEAF_MARKER"
    parent = tmp_path / "PRIVATE_PARENT_MARKER"
    leaf.symlink_to(path)
    parent.symlink_to(root, target_is_directory=True)
    for candidate in (leaf, parent / path.name):
        with pytest.raises(UnsafeInputFileError) as regular:
            read_regular_file_nofollow(candidate, label="input")
        assert str(regular.value) == "input is unavailable"
        with pytest.raises(UnsafeInputFileError) as private:
            read_owner_only_file_nofollow(candidate, label="client key")
        assert str(private.value) == "client key is unavailable"
        assert path.read_bytes() == payload
    assert leaf.is_symlink() and parent.is_symlink()
    assert read_owner_only_file_nofollow(path, label="client key") == payload


class _AttributeTagResult(Protocol):
    """Type the attribute field populated by the legacy Windows API fixture."""

    FileAttributes: int


class _InformationArgument(Protocol):
    """Type the ctypes output argument used by the attribute API fixture."""

    _obj: _AttributeTagResult


class _WideStringResult(Protocol):
    """Type the resolved path field written by the Windows API fixture."""

    value: str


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
    """Install the legacy foreign-function fault fixture and track handle ownership."""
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
        """Populate normal attributes unless the selected metadata query fails."""
        if failure == "information":
            return 0
        cast(_InformationArgument, information)._obj.FileAttributes = 0x80
        return 1

    def get_final_path(
        _handle: object,
        buffer: object,
        _size: object,
        _flags: object,
    ) -> int:
        """Supply the fixture path or the selected bounded name-resolution refusal."""
        if buffer is None:
            if failure == "size":
                return 0
            return len(resolved_path) + 1
        if failure == "resolved":
            return 0
        if failure == "grown":
            return len(resolved_path) + 1
        cast(_WideStringResult, buffer).value = resolved_path
        return len(resolved_path)

    def close_handle(handle: object) -> int:
        """Record release of the exact fixture handle returned to the caller."""
        assert isinstance(handle, int)
        closed_handles.append(handle)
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
) -> None:
    """The installed host custody proof admits an actual private credential.

    Parameters
    ----------
    tmp_path : Path
        Disposable namespace containing the public owner-only fixture.
    """
    root = tmp_path / "installed-core-owner-proof"
    ensure_owner_directory(root, label="input directory")
    path = root / "credential.pem"
    atomic_replace_bytes(path, b"private-material", label="client key")
    assert read_owner_only_file_nofollow(path, label="client key") == b"private-material"
    assert path.read_bytes() == b"private-material"


def test_windows_owner_validator_fails_closed_when_capability_is_absent(
    tmp_path: Path,
) -> None:
    """An isolated interpreter proves actual missing-Core refusal on Windows.

    Parameters
    ----------
    tmp_path : Path
        Private fixture preserved across the isolated capability profile.
    """
    from input_process_support import run_input_profile

    root = tmp_path / "absent-core-owner-proof"
    ensure_owner_directory(root, label="input directory")
    path = root / "credential.pem"
    atomic_replace_bytes(path, b"private-material", label="client key")
    proof = run_input_profile(path, "missing-core")
    assert proof["core_resolvable"] is False
    if os.name == "nt":
        assert proof["refusal"] == (
            "client key owner validation is unavailable in the installed Core"
        )
    else:
        assert proof["posix_owner_proof_independent_of_core"] is True
    assert read_owner_only_file_nofollow(path, label="client key") == b"private-material"


def test_windows_owner_validator_maps_core_rejection(
    tmp_path: Path,
) -> None:
    """Real broad grants refuse credential consumption and restore public reading.

    Parameters
    ----------
    tmp_path : Path
        Disposable owner-only file whose broad grant is restored in finally.
    """
    import subprocess

    root = tmp_path / "refused-core-owner-proof"
    ensure_owner_directory(root, label="input directory")
    path = root / "credential.pem"
    atomic_replace_bytes(path, b"private-material", label="client key")
    try:
        if os.name == "nt":
            subprocess.run(
                ["icacls.exe", str(path), "/grant", "*S-1-1-0:R"],
                check=True,
                capture_output=True,
                timeout=HANG_GUARD_SECONDS,
            )
        else:
            path.chmod(0o640)
        expected = (
            "^client key owner validation failed$"
            if os.name == "nt"
            else "^client key must use mode 0400 or 0600, not 0640$"
        )
        with pytest.raises(UnsafeInputFileError, match=expected):
            read_owner_only_file_nofollow(path, label="client key")
        assert path.read_bytes() == b"private-material"
    finally:
        if os.name == "nt":
            subprocess.run(
                ["icacls.exe", str(path), "/remove:g", "*S-1-1-0"],
                check=True,
                capture_output=True,
                timeout=HANG_GUARD_SECONDS,
            )
        else:
            path.chmod(0o600)
    assert read_owner_only_file_nofollow(path, label="client key") == b"private-material"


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


def test_windows_path_branch_refuses_symlink_leaf(tmp_path: Path) -> None:
    """Real leaf redirects refuse public regular and owner-only reads.

    Parameters
    ----------
    tmp_path : Path
        Private input target and disposable link whose namespace is preserved.
    """
    root = tmp_path / "native-leaf-redirect"
    ensure_owner_directory(root, label="input directory")
    target = root / "input.bin"
    atomic_replace_bytes(target, b"must-not-cross-redirect", label="input")
    link = tmp_path / "PRIVATE_REDIRECT_MARKER"
    link.symlink_to(target)
    with pytest.raises(UnsafeInputFileError, match="^input is unavailable$"):
        read_regular_file_nofollow(link, label="input")
    with pytest.raises(UnsafeInputFileError, match="^client key is unavailable$"):
        read_owner_only_file_nofollow(link, label="client key")
    assert link.is_symlink()
    assert target.read_bytes() == b"must-not-cross-redirect"
    assert read_owner_only_file_nofollow(target, label="client key") == (b"must-not-cross-redirect")


@pytest.mark.parametrize("profile", ["extended_parent", "unc", "forward_slashes"])
def test_windows_final_path_normalisation(tmp_path: Path, profile: str) -> None:
    """Public reads accept identity aliases and refuse unprovable owner paths.

    Parameters
    ----------
    tmp_path : Path
        Disposable input namespace distinct from the native journal directory.
    profile : str
        Extended DOS traversal, actual Windows UNC, or slash spelling.
    """
    import hashlib
    import json
    import uuid

    from synapse_channel.core.secure_path import apply_owner_only_dir, apply_owner_only_file

    root = tmp_path / ("input-normalisation-" + profile)
    root.mkdir()
    apply_owner_only_dir(root)
    (root / "state").mkdir()
    path = root / "credential-λ.bin"
    payload = b"actual-normalised-private\x00\xff\n"
    path.write_bytes(payload)
    apply_owner_only_file(path)
    assert read_owner_only_file_nofollow(path, label="client key") == payload
    if profile == "unc":
        if os.name == "nt":
            relative = "\\".join(path.parts[1:])
            unc = Path("\\\\localhost\\" + path.drive.rstrip(":") + "$\\" + relative)
            candidates = [unc, Path("\\\\?\\UNC\\" + str(unc)[2:])]
        else:
            candidates = [Path("//" + str(path).lstrip("/"))]
    elif profile == "extended_parent":
        candidate = root / "state" / ".." / path.name
        candidates = [Path("\\\\?\\" + str(candidate))] if os.name == "nt" else [candidate]
    else:
        candidates = [Path(path.as_posix())]
    observations: list[dict[str, object]] = []
    for candidate in candidates:
        actual = read_regular_file_nofollow(candidate, label="input", max_bytes=len(payload))
        assert actual == payload
        if os.name == "nt" and profile == "extended_parent":
            with pytest.raises(UnsafeInputFileError, match="^client key owner validation failed$"):
                read_owner_only_file_nofollow(candidate, label="client key")
            owner_result = "fixed_owner_proof_refusal"
        else:
            assert read_owner_only_file_nofollow(candidate, label="client key") == payload
            owner_result = "accepted"
        observations.append(
            {
                "lexical": str(candidate),
                "sha256": hashlib.sha256(actual).hexdigest(),
                "owner_result": owner_result,
            }
        )
    assert path.read_bytes() == payload
    assert read_owner_only_file_nofollow(path, label="client key") == payload
    receipts = os.environ.get("FLEET_INPUT_RECEIPT_DIR")
    if receipts is not None:
        with (Path(receipts) / ("final-path-" + uuid.uuid4().hex + ".json")).open("x") as stream:
            json.dump(
                {
                    "kind": "input_identity_observation",
                    "profile": "final_path_" + profile,
                    "os_name": os.name,
                    "actual_windows_unc": os.name == "nt" and profile == "unc",
                    "observations": observations,
                    "public_recovery": True,
                },
                stream,
            )


def test_windows_held_handle_path_accepts_exact_normalised_identity(tmp_path: Path) -> None:
    """Public reads accept real normalized paths with the same held-file identity.

    Parameters
    ----------
    tmp_path : Path
        Private Unicode input and real parent for equivalent lexical paths.
    """
    import hashlib
    import json
    import uuid

    root = tmp_path / "native-normalised-identity"
    ensure_owner_directory(root, label="input directory")
    ensure_owner_directory(root / "state", label="input directory")
    path = root / "credential-λ.bin"
    payload = b"\x00normalised-private\xff-input\n"
    atomic_replace_bytes(path, payload, label="client key")
    identities = [path, root / "state" / ".." / path.name, Path(path.as_posix())]
    if os.name == "nt":
        identities.append(Path("\\\\?\\" + str(path)))
    observations: list[dict[str, object]] = []
    for candidate in identities:
        raw = read_regular_file_nofollow(candidate, label="input", max_bytes=len(payload))
        assert raw == payload
        assert read_owner_only_file_nofollow(candidate, label="client key") == payload
        observations.append(
            {
                "lexical": str(candidate),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": len(raw),
            }
        )
    assert path.read_bytes() == payload
    assert read_owner_only_file_nofollow(path, label="client key") == payload
    receipts = os.environ.get("FLEET_INPUT_RECEIPT_DIR")
    if receipts is not None:
        with (Path(receipts) / ("normalised-identity-" + uuid.uuid4().hex + ".json")).open(
            "x"
        ) as stream:
            json.dump(
                {
                    "kind": "input_identity_observation",
                    "profile": "normalised_paths",
                    "os_name": os.name,
                    "observations": observations,
                    "public_recovery": True,
                },
                stream,
            )


def test_windows_held_handle_path_refuses_leaf_reparse_and_resolved_parent(tmp_path: Path) -> None:
    """Public no-follow reads refuse actual leaf, parent and case redirects.

    Parameters
    ----------
    tmp_path : Path
        Owned target protected across real link and Windows junction refusals.
    """
    import hashlib
    import json
    import subprocess
    import uuid

    root = tmp_path / "IdentityParent"
    ensure_owner_directory(root, label="input directory")
    path = root / "input.bin"
    payload = b"must-not-cross-real-identity\x00\xff"
    atomic_replace_bytes(path, payload, label="input")
    leaf = tmp_path / "PRIVATE_LEAF_REDIRECT"
    parent = tmp_path / "PRIVATE_PARENT_REDIRECT"
    leaf.symlink_to(path)
    creation: dict[str, object] = {"kind": "directory_symlink"}
    if os.name == "nt":
        argv = ["cmd.exe", "/d", "/c", "mklink", "/J", str(parent), str(root)]
        child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
            creation = {
                "kind": "nt_junction",
                "argv": argv,
                "owned_pid": child.pid,
                "exit_code": child.returncode,
                "stdout": stdout,
                "stderr": stderr,
            }
            assert child.returncode == 0, creation
        finally:
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=HANG_GUARD_SECONDS)
    else:
        parent.symlink_to(root, target_is_directory=True)
    wrong_case = root.with_name("identityparent") / path.name
    try:
        if os.name == "nt":
            assert getattr(parent.lstat(), "st_file_attributes", 0) & 0x400
            assert wrong_case.exists()
            assert wrong_case.read_bytes() == payload
        for candidate in (leaf, parent / path.name, wrong_case):
            with pytest.raises(UnsafeInputFileError, match="^input is unavailable$"):
                read_regular_file_nofollow(candidate, label="input")
            with pytest.raises(UnsafeInputFileError, match="^client key is unavailable$"):
                read_owner_only_file_nofollow(candidate, label="client key")
            assert path.read_bytes() == payload
            assert read_owner_only_file_nofollow(path, label="client key") == payload
    finally:
        if os.name == "nt":
            parent.rmdir()
        else:
            parent.unlink()
    assert leaf.is_symlink()
    assert read_owner_only_file_nofollow(path, label="client key") == payload
    receipts = os.environ.get("FLEET_INPUT_RECEIPT_DIR")
    if receipts is not None:
        with (Path(receipts) / ("refused-identity-" + uuid.uuid4().hex + ".json")).open(
            "x"
        ) as stream:
            json.dump(
                {
                    "kind": "input_identity_observation",
                    "profile": "refused_redirects",
                    "os_name": os.name,
                    "creation": creation,
                    "refused_paths": [str(leaf), str(parent / path.name), str(wrong_case)],
                    "target_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    "public_recovery": True,
                    "owned_parent_redirect_removed": True,
                },
                stream,
            )


def test_windows_branch_delegates_to_native_held_handle_open(tmp_path: Path) -> None:
    """Public path and held-directory readers return identical native file bytes.

    Parameters
    ----------
    tmp_path : Path
        Real Unicode namespace opened through the host's production backend.
    """
    root = tmp_path / "native input-λ-目录"
    ensure_owner_directory(root, label="input directory")
    path = root / "credential-λ.bin"
    payload = b"\x00private\xff-material\n"
    atomic_replace_bytes(path, payload, label="input")
    assert read_regular_file_nofollow(path, label="input", max_bytes=len(payload)) == payload
    assert read_owner_only_file_nofollow(path, label="client key") == payload
    parent = open_owner_directory_nofollow(root, label="input directory")
    assert parent is not None
    try:
        assert (
            read_owner_only_file_at(parent, path.name, label="client key", require_single_link=True)
            == payload
        )
    finally:
        os.close(parent)
    assert path.read_bytes() == payload
    assert read_owner_only_file_nofollow(path, label="client key") == payload


def test_windows_native_open_uses_read_only_nondelete_sharing(tmp_path: Path) -> None:
    """Real native sharing refuses concurrent mutation and releases it after reading.

    Parameters
    ----------
    tmp_path : Path
        Disposable bounded input read by a supervised isolated child.
    """
    from input_sharing_support import run_input_sharing_profile

    proof = run_input_sharing_profile(tmp_path / "actual-input-sharing")
    assert proof["namespace_bytes_preserved"] is True
    assert proof["public_recovery"] is True
    attempts = proof["attempts"]
    assert isinstance(attempts, list) and attempts
    final = attempts[-1]
    if os.name == "nt":
        assert final["write_refused"] is True
        assert final["rename_refused"] is True
    else:
        assert final["held_posix_input_observed"] is True
        assert final["rename_allowed"] is True


def test_windows_native_open_closes_handle_when_crt_transfer_fails(
    tmp_path: Path,
) -> None:
    """Actual descriptor exhaustion refuses public reads without leaked NT handles.

    Parameters
    ----------
    tmp_path : Path
        Private input bytes preserved during child-local descriptor pressure.
    """
    import errno

    from input_process_support import run_input_profile

    root = tmp_path / "input-descriptor-pressure"
    ensure_owner_directory(root, label="input directory")
    path = root / "input.json"
    atomic_replace_bytes(path, b"protected-input", label="input")
    proof = run_input_profile(path, "pressure")
    assert proof["quota_errno"] == errno.EMFILE
    assert proof["refused_reads"] == 3
    if os.name == "nt":
        assert proof["handles_before"] == proof["handles_after"]
    assert read_regular_file_nofollow(path, label="input") == b"protected-input"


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
    """Close owned native handles exactly once when descriptor transfer cannot complete."""
    _create_calls, closed_handles = _install_fake_windows_file_api(
        monkeypatch,
        transfer=lambda _handle, _flags: 41,
        failure=failure,
    )

    with pytest.raises(OSError):
        safe_input_files._open_windows_nofollow_descriptor(Path(r"C:\Fleet\input.json"))

    assert closed_handles == expected_closed


def test_owner_only_reader_enforces_exact_mode_and_single_link(tmp_path: Path) -> None:
    """Exact POSIX mode and native owner proofs retain the same link-count policy.

    Parameters
    ----------
    tmp_path : Path
        Private fixture whose actual hardlink is removed before recovery.
    """
    root = tmp_path / "exact-owner-policy"
    ensure_owner_directory(root, label="input directory")
    path = root / "credential.pem"
    atomic_replace_bytes(path, b"private-material", label="client key")
    if os.name == "posix":
        with pytest.raises(UnsafeInputFileError, match="mode must be 0400"):
            read_owner_only_file_nofollow(path, label="client key", expected_posix_mode=0o400)
    else:
        assert (
            read_owner_only_file_nofollow(path, label="client key", expected_posix_mode=0o400)
            == b"private-material"
        )
    assert (
        read_owner_only_file_nofollow(
            path,
            label="client key",
            expected_posix_mode=0o600,
        )
        == b"private-material"
    )

    alias = root / "credential-alias.pem"
    os.link(path, alias)
    with pytest.raises(UnsafeInputFileError, match="exactly one link"):
        read_owner_only_file_nofollow(
            path,
            label="client key",
            require_single_link=True,
        )
    assert path.read_bytes() == alias.read_bytes() == b"private-material"
    alias.unlink()
    assert (
        read_owner_only_file_nofollow(path, label="client key", require_single_link=True)
        == b"private-material"
    )


def test_windows_native_reader_refuses_leaf_and_parent_symlinks(tmp_path: Path) -> None:
    """Both native kernels refuse real redirects with fixed caller-safe labels.

    Parameters
    ----------
    tmp_path : Path
        Actual file and directory symlinks with protected target bytes.
    """
    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    target = real_parent / "input.bin"
    target.write_bytes(b"must-not-cross-link")
    assert read_regular_file_nofollow(target, label="input") == b"must-not-cross-link"
    leaf = tmp_path / "leaf.bin"
    parent = tmp_path / "parent"
    leaf.symlink_to(target)
    parent.symlink_to(real_parent, target_is_directory=True)

    with pytest.raises(UnsafeInputFileError, match="^input is unavailable$"):
        read_regular_file_nofollow(leaf, label="input")
    with pytest.raises(UnsafeInputFileError, match="^input is unavailable$"):
        read_regular_file_nofollow(parent / "input.bin", label="input")
    assert target.read_bytes() == b"must-not-cross-link"
    assert read_regular_file_nofollow(target, label="input") == b"must-not-cross-link"


def test_windows_native_descriptor_relative_reader_fails_closed(tmp_path: Path) -> None:
    """A held real file cannot be used as a directory; the valid parent recovers.

    Parameters
    ----------
    tmp_path : Path
        Private owning namespace with an actual file used as an invalid parent.
    """
    root = tmp_path / "invalid-held-parent"
    ensure_owner_directory(root, label="input directory")
    target = root / "metadata.json"
    atomic_replace_bytes(target, b"protected-metadata", label="metadata")
    invalid_parent = os.open(target, os.O_RDONLY)
    try:
        with pytest.raises(UnsafeInputFileError, match="^metadata is unavailable$"):
            read_owner_only_file_at(invalid_parent, target.name, label="metadata")
        assert target.read_bytes() == b"protected-metadata"
    finally:
        os.close(invalid_parent)
    parent = open_owner_directory_nofollow(root, label="input directory")
    assert parent is not None
    try:
        assert read_owner_only_file_at(parent, target.name, label="metadata") == (
            b"protected-metadata"
        )
    finally:
        os.close(parent)


def test_windows_owner_proof_failure_is_refused_before_read(tmp_path: Path) -> None:
    """Actual broad custody refuses before the bounded-content policy can admit input.

    Parameters
    ----------
    tmp_path : Path
        Disposable private credential whose real permissions are restored.
    """
    import subprocess

    root = tmp_path / "owner-policy-before-content"
    ensure_owner_directory(root, label="input directory")
    path = root / "credential.pem"
    payload = b"private-material"
    atomic_replace_bytes(path, payload, label="client key")
    with pytest.raises(UnsafeInputFileError, match="^input exceeds 1 bytes$"):
        read_regular_file_nofollow(path, label="input", max_bytes=1)
    try:
        if os.name == "nt":
            subprocess.run(
                ["icacls.exe", str(path), "/grant", "*S-1-1-0:R"],
                check=True,
                capture_output=True,
                timeout=HANG_GUARD_SECONDS,
            )
        else:
            path.chmod(0o640)
        expected = (
            "^client key owner validation failed$"
            if os.name == "nt"
            else "^client key must use mode 0400 or 0600, not 0640$"
        )
        with pytest.raises(UnsafeInputFileError, match=expected):
            read_owner_only_file_nofollow(path, label="client key", max_bytes=1)
        assert path.read_bytes() == payload
    finally:
        if os.name == "nt":
            subprocess.run(
                ["icacls.exe", str(path), "/remove:g", "*S-1-1-0"],
                check=True,
                capture_output=True,
                timeout=HANG_GUARD_SECONDS,
            )
        else:
            path.chmod(0o600)
    with pytest.raises(UnsafeInputFileError, match="^client key exceeds 1 bytes$"):
        read_owner_only_file_nofollow(path, label="client key", max_bytes=1)
    assert read_owner_only_file_nofollow(path, label="client key") == payload


def test_windows_owner_proof_is_rechecked_after_read(
    tmp_path: Path,
) -> None:
    """Actual permission mutation after a real read refuses and restores safely.

    Parameters
    ----------
    tmp_path : Path
        Private input whose permissions change only during the owned read.
    """
    from input_owner_race_support import run_input_owner_race_profile

    proof = run_input_owner_race_profile(tmp_path / "actual-owner-after-read")
    assert proof["bytes_preserved"] is True
    assert proof["permissions_restored"] is True
    assert proof["public_recovery"] is True
