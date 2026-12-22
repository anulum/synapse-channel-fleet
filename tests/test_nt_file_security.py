# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — genuine public status custody and malformed-data refusal
"""Reject real broad grants, aliased files and invalid data on each host kernel."""

from __future__ import annotations

import ctypes
import errno
import os
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.claim_forward_status import (
    FORWARD_STATUS_NAME,
    MAX_FORWARD_STATUS_BYTES,
    ForwardStatusError,
    read_forward_status,
    record_forward_metrics,
)
from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    ensure_owner_directory,
    open_owner_directory_nofollow,
    seal_read_only,
)
from synapse_fleet.journal_codec import JournalIntegrityError
from synapse_fleet.journal_storage import append_journal, read_journal
from synapse_fleet.nt_file_api import native_file_api
from synapse_fleet.nt_file_ops import directory_view
from synapse_fleet.nt_file_security import current_sid
from synapse_fleet.nt_file_types import AclHeader

_DELTA = dict.fromkeys(("forwarded", "granted", "denied", "failed", "retries", "deduplicated"), 0)


def _fixture_owner_record(path: Path) -> tuple[str, bytes]:
    """Read the actual disposable fixture owner and complete DACL allocation.

    Parameters
    ----------
    path : Path
        Native file or directory whose fixture metadata is inspected.

    Returns
    -------
    tuple[str, bytes]
        Actual owner SID and byte-exact DACL, with SDK allocations released.
    """
    api = native_file_api()
    pointer = ctypes.c_void_p
    get = api.function("security", "GetNamedSecurityInfoW")
    get.argtypes = [ctypes.c_wchar_p, ctypes.c_int32, ctypes.c_uint32] + [pointer] * 5
    get.restype = ctypes.c_uint32
    convert = api.function("security", "ConvertSidToStringSidW")
    convert.argtypes = [pointer, pointer]
    convert.restype = ctypes.c_int32
    owner, dacl, allocation = pointer(), pointer(), pointer()
    encoded = ctypes.c_wchar_p()
    api.check_windows_error(
        int(
            get(
                str(path),
                1,
                5,
                ctypes.byref(owner),
                None,
                ctypes.byref(dacl),
                None,
                ctypes.byref(allocation),
            )
        )
    )
    try:
        api.check_boolean(convert(owner, ctypes.byref(encoded)))
        sid = encoded.value
        assert sid and dacl.value
        size = ctypes.cast(dacl, ctypes.POINTER(AclHeader)).contents.AclSize
        return sid, ctypes.string_at(dacl, size)
    finally:
        if encoded.value:
            api.free(encoded)
        api.free(allocation)


@contextmanager
def _fixture_foreign_owner(path: Path) -> Iterator[None]:
    """Change only the fixture owner SID and restore its exact custody record.

    Parameters
    ----------
    path : Path
        Disposable native object created with the public owner-only API.

    Yields
    ------
    None
        The actual SYSTEM-owned fixture with its original DACL unchanged.
    """
    original = _fixture_owner_record(path)
    assert original[0] == current_sid() != "S-1-5-18"
    try:
        changed = subprocess.run(
            ["icacls.exe", str(path), "/setowner", "*S-1-5-18"],
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )
        assert changed.returncode == 0, (changed.stdout, changed.stderr)
        assert _fixture_owner_record(path) == ("S-1-5-18", original[1])
        yield
    finally:
        if _fixture_owner_record(path)[0] != original[0]:
            subprocess.run(
                ["icacls.exe", str(path), "/setowner", "*" + original[0]],
                check=True,
                capture_output=True,
                timeout=HANG_GUARD_SECONDS,
            )
        assert _fixture_owner_record(path) == original


@pytest.mark.parametrize("operation", ["seal", "prepare", "append"])
def test_public_journal_refuses_actual_foreign_owner_and_recovers(
    tmp_path: Path, operation: str
) -> None:
    """Foreign SID/UID refuses metadata mutation, preserving the original object.

    Parameters
    ----------
    tmp_path : Path
        Disposable pytest namespace for the native ownership fixture.
    operation : str
        Public segment sealing, directory preparation, or journal append.
    """
    if os.name != "nt":
        from journal_owner_support import foreign_owner_refusal

        proof = foreign_owner_refusal(operation)
        assert proof["original_metadata_preserved"] is True
        assert proof["public_recovery"] is True
        return
    root = tmp_path / "foreign-journal-owner"
    ensure_owner_directory(root, label="owner fixture directory")
    target = root / operation
    if operation in {"seal", "append"}:
        atomic_replace_bytes(target, b"protected", label="owner fixture segment")
    else:
        ensure_owner_directory(target, label="owner fixture child")
    before = getattr(target.stat(), "st_file_attributes", None)
    assert isinstance(before, int)
    try:
        with _fixture_foreign_owner(target):
            refusal = {
                "seal": "cannot seal foreign segment",
                "prepare": "cannot prepare foreign directory",
                "append": "cannot persist journal for 'peer'",
            }[operation]
            with pytest.raises(JournalIntegrityError, match="^" + refusal + "$"):
                if operation == "seal":
                    seal_read_only(target, label="foreign segment")
                elif operation == "append":
                    append_journal(target, "peer", b"must-not-append\n")
                else:
                    ensure_owner_directory(target, label="foreign directory")
            assert getattr(target.stat(), "st_file_attributes", None) == before
            if operation in {"seal", "append"}:
                assert target.read_bytes() == b"protected"
            else:
                assert list(target.iterdir()) == []
            assert [p.name for p in root.iterdir()] == [operation]
        if operation == "append":
            append_journal(target, "peer", b"\nrecovered")
            assert read_journal(target, "peer") == b"protected\nrecovered"
        elif operation == "seal":
            seal_read_only(target, label="recovered segment")
            assert target.read_bytes() == b"protected"
            sealed_attributes = getattr(target.stat(), "st_file_attributes", None)
            assert isinstance(sealed_attributes, int) and sealed_attributes & 1
        else:
            ensure_owner_directory(target, label="recovered directory")
            assert list(target.iterdir()) == []
    finally:
        if operation == "seal":
            target.chmod(0o600)


@pytest.mark.parametrize("object_kind", ["status", "status-lock"])
def test_public_counters_refuse_actual_foreign_owner_and_recover(
    tmp_path: Path, object_kind: str
) -> None:
    """Refuse real owner mismatches before changing counters or lock custody.

    Parameters
    ----------
    tmp_path : Path
        Disposable owner-controlled native counter state.
    object_kind : str
        Counter snapshot or sibling lock assigned an actual foreign SID/UID.
    """
    if os.name != "nt":
        from journal_owner_support import foreign_owner_refusal

        proof = foreign_owner_refusal(object_kind)
        assert proof["original_metadata_preserved"] is True
        assert proof["public_recovery"] is True
        return
    root = tmp_path / "foreign-counter-owner"
    expected = record_forward_metrics(root, {**_DELTA, "forwarded": 3}, clock=lambda: 1.0)
    status = root / FORWARD_STATUS_NAME
    lock = root / ".claim-forward-status.lock"
    target = status if object_kind == "status" else lock
    original_status = status.read_bytes()
    original_target = target.read_bytes()
    before = target.stat()
    with _fixture_foreign_owner(target):
        with pytest.raises(ForwardStatusError) as reader_refusal:
            read_forward_status(root)
        with pytest.raises(ForwardStatusError) as writer_refusal:
            record_forward_metrics(root, {**_DELTA, "forwarded": 1}, clock=lambda: 2.0)
        assert str(reader_refusal.value) == "native claim-forward status snapshot is unavailable"
        assert str(writer_refusal.value) == (
            "native claim-forward status is unreadable"
            if object_kind == "status"
            else "claim-forward status directory is unavailable"
        )
        after = target.stat()
        assert (after.st_dev, after.st_ino, after.st_mode, after.st_nlink, after.st_size) == (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_nlink,
            before.st_size,
        )
        assert status.read_bytes() == original_status
        assert target.read_bytes() == original_target
        assert sorted(path.name for path in root.iterdir()) == [
            ".claim-forward-status.lock",
            FORWARD_STATUS_NAME,
        ]
    assert read_forward_status(root) == expected
    recovered = record_forward_metrics(root, {**_DELTA, "forwarded": 2}, clock=lambda: 3.0)
    assert recovered["counters"]["forwarded"] == 5
    assert read_forward_status(root) == recovered


class _Luid(ctypes.Structure):
    """Represent the SDK privilege identifier without platform-sized integers."""

    _fields_ = [("LowPart", ctypes.c_uint32), ("HighPart", ctypes.c_int32)]


class _LuidAndAttributes(ctypes.Structure):
    """Carry one actual token privilege and its current attributes."""

    _fields_ = [("Luid", _Luid), ("Attributes", ctypes.c_uint32)]


class _TwoTokenPrivileges(ctypes.Structure):
    """Bound the restore allocation to the two selected process privileges."""

    _fields_ = [("PrivilegeCount", ctypes.c_uint32), ("Privileges", _LuidAndAttributes * 2)]


@contextmanager
def _without_backup_restore_privileges() -> Iterator[None]:
    """Disable only this test process's backup privileges and restore prior state."""
    if os.name != "nt":
        yield
        return
    api = native_file_api()
    pointer = ctypes.c_void_p
    open_token = api.function("security", "OpenProcessToken")
    open_token.argtypes = [pointer, ctypes.c_uint32, pointer]
    open_token.restype = ctypes.c_int32
    lookup = api.function("security", "LookupPrivilegeValueW")
    lookup.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, pointer]
    lookup.restype = ctypes.c_int32
    adjust = api.function("security", "AdjustTokenPrivileges")
    adjust.argtypes = [pointer, ctypes.c_int32, pointer, ctypes.c_uint32, pointer, pointer]
    adjust.restype = ctypes.c_int32
    last_error = api.function("kernel", "GetLastError")
    last_error.argtypes = []
    last_error.restype = ctypes.c_uint32
    token = pointer()
    api.check_boolean(open_token(pointer(-1), 0x28, ctypes.byref(token)))
    previous = _TwoTokenPrivileges()
    try:
        selected = _TwoTokenPrivileges()
        selected.PrivilegeCount = 2
        for index, name in enumerate(("SeBackupPrivilege", "SeRestorePrivilege")):
            api.check_boolean(lookup(None, name, ctypes.byref(selected.Privileges[index].Luid)))
        required = ctypes.c_uint32()
        outcome = adjust(
            token,
            False,
            ctypes.byref(selected),
            ctypes.sizeof(previous),
            ctypes.byref(previous),
            ctypes.byref(required),
        )
        error = int(last_error())
        try:
            api.check_boolean(outcome)
            if error not in {0, 1300}:
                api.check_windows_error(error)
            yield
        finally:
            if previous.PrivilegeCount:
                restored = adjust(token, False, ctypes.byref(previous), 0, None, None)
                restore_error = int(last_error())
                api.check_boolean(restored)
                api.check_windows_error(restore_error)
    finally:
        api.check_boolean(api.function("kernel", "CloseHandle")(token))


def test_native_owner_identity_matches_the_actual_host_security_profile() -> None:
    """Native custody uses Core's real SID and refuses a POSIX identity as a SID."""
    if os.name == "nt":
        from synapse_channel.core.secure_path import current_user_key

        actual = current_user_key()
        assert actual.kind == "windows_sid"
        assert current_sid() == actual.value
    else:
        with pytest.raises(OSError) as caught:
            current_sid()
        assert caught.value.errno == errno.ENOTSUP


def _set_other_reader(path: Path, *, enabled: bool) -> None:
    """Change only the disposable fixture's actual Everyone grant or POSIX mode."""
    if os.name == "nt":
        arguments = ["/grant", "*S-1-1-0:R"] if enabled else ["/remove:g", "*S-1-1-0"]
        subprocess.run(
            ["icacls.exe", str(path), *arguments],
            check=True,
            capture_output=True,
            timeout=HANG_GUARD_SECONDS,
        )
    else:
        path.chmod(
            (0o755 if enabled else 0o700) if path.is_dir() else (0o640 if enabled else 0o600)
        )


@contextmanager
def _fixture_file_acl(path: Path, *, native_acl: str) -> Iterator[None]:
    """Install one actual fixture ACL and retain its original restore allocation."""
    if os.name != "nt":
        original_mode = path.stat().st_mode & 0o777
        try:
            mode = (0o500 if path.is_dir() else 0o400) if native_acl == "read-only" else 0o666
            path.chmod(mode)
            yield
        finally:
            path.chmod(original_mode)
        return
    api = native_file_api()
    pointer = ctypes.c_void_p
    get_security = api.function("security", "GetNamedSecurityInfoW")
    get_security.argtypes = [ctypes.c_wchar_p, ctypes.c_int32, ctypes.c_uint32] + [pointer] * 5
    get_security.restype = ctypes.c_uint32
    set_security = api.function("security", "SetNamedSecurityInfoW")
    set_security.argtypes = [ctypes.c_wchar_p, ctypes.c_int32, ctypes.c_uint32] + [pointer] * 4
    set_security.restype = ctypes.c_uint32
    original_dacl = pointer()
    allocation = pointer()
    changed_descriptor = pointer()
    api.check_windows_error(
        int(
            get_security(
                str(path),
                1,
                4,
                None,
                None,
                ctypes.byref(original_dacl),
                None,
                ctypes.byref(allocation),
            )
        )
    )
    try:
        changed_dacl = pointer()
        if native_acl in {"object-allow", "read-only"}:
            sid = current_sid()
            grant = "FR" if native_acl == "read-only" else "FA"
            extra = (
                f"(OA;;FA;00000000-0000-0000-0000-000000000001;;{sid})"
                if native_acl == "object-allow"
                else ""
            )
            api.check_boolean(
                api.function("security", "ConvertStringSecurityDescriptorToSecurityDescriptorW")(
                    f"O:{sid}D:P(A;;{grant};;;{sid})(A;;FA;;;SY){extra}",
                    1,
                    ctypes.byref(changed_descriptor),
                    None,
                )
            )
            get_dacl = api.function("security", "GetSecurityDescriptorDacl")
            get_dacl.argtypes = [pointer] * 4
            get_dacl.restype = ctypes.c_int32
            present = ctypes.c_int32()
            defaulted = ctypes.c_int32()
            api.check_boolean(
                get_dacl(
                    changed_descriptor,
                    ctypes.byref(present),
                    ctypes.byref(changed_dacl),
                    ctypes.byref(defaulted),
                )
            )
            assert present.value and changed_dacl.value
        api.check_windows_error(
            int(set_security(str(path), 1, 0x80000004, None, None, changed_dacl, None))
        )
        try:
            observed_dacl = pointer()
            observed_allocation = pointer()
            api.check_windows_error(
                int(
                    get_security(
                        str(path),
                        1,
                        4,
                        None,
                        None,
                        ctypes.byref(observed_dacl),
                        None,
                        ctypes.byref(observed_allocation),
                    )
                )
            )
            try:
                if native_acl in {"object-allow", "read-only"}:
                    from synapse_fleet.nt_file_types import AclHeader

                    assert observed_dacl.value
                    header = ctypes.cast(observed_dacl, ctypes.POINTER(AclHeader)).contents
                    observed_types = set()
                    for index in range(header.AceCount):
                        entry = pointer()
                        api.check_boolean(
                            api.function("security", "GetAce")(
                                observed_dacl, index, ctypes.byref(entry)
                            )
                        )
                        assert entry.value
                        observed_types.add(ctypes.c_ubyte.from_address(entry.value).value)
                    if native_acl == "object-allow":
                        assert 5 in observed_types
                    else:
                        assert observed_types == {0}
                else:
                    assert observed_dacl.value is None
            finally:
                api.free(observed_allocation)
            yield
        finally:
            api.check_windows_error(
                int(set_security(str(path), 1, 0x80000004, None, None, original_dacl, None))
            )
    finally:
        if changed_descriptor.value:
            api.free(changed_descriptor)
        api.free(allocation)


@pytest.mark.parametrize("native_acl", ["null"] + (["object-allow"] if os.name == "nt" else []))
def test_public_snapshot_refuses_unsafe_file_permissions_and_recovers_original_acl(
    tmp_path: Path,
    native_acl: str,
) -> None:
    """Null/unsupported Windows ACLs and unrestricted POSIX mode refuse both operations."""
    root = tmp_path / "unrestricted-counters"
    expected = record_forward_metrics(root, {**_DELTA, "forwarded": 3}, clock=lambda: 1.0)
    status = root / FORWARD_STATUS_NAME
    before = status.read_bytes()
    with _fixture_file_acl(status, native_acl=native_acl):
        with pytest.raises(ForwardStatusError):
            read_forward_status(root)
        with pytest.raises(ForwardStatusError):
            record_forward_metrics(root, _DELTA)
        assert status.read_bytes() == before
    assert read_forward_status(root) == expected
    assert record_forward_metrics(root, {**_DELTA, "forwarded": 2})["counters"]["forwarded"] == 5


def test_native_writable_directory_view_refuses_revoked_access_and_recovers_after_acl_restore(
    tmp_path: Path,
) -> None:
    """A fresh held-object view must recheck the actual current write permission."""
    root = tmp_path / "revoked-directory-write"
    expected = record_forward_metrics(root, {**_DELTA, "forwarded": 3})
    status = root / FORWARD_STATUS_NAME
    original = status.read_bytes()
    descriptor = open_owner_directory_nofollow(root, label="write revocation fixture")
    assert descriptor is not None
    try:
        with _fixture_file_acl(root, native_acl="read-only"):
            with _without_backup_restore_privileges(), pytest.raises(OSError) as refused:
                unexpected = native_file_api().reopen_directory(descriptor, writable=True)
                os.close(unexpected)
            if os.name == "nt":
                assert getattr(refused.value, "winerror", None) == 5
            else:
                assert refused.value.errno == errno.ENOTSUP
            assert status.read_bytes() == original
            assert sorted(path.name for path in root.iterdir()) == [
                ".claim-forward-status.lock",
                FORWARD_STATUS_NAME,
            ]
        if os.name == "nt":
            recovered = directory_view(descriptor, writable=True)
            try:
                assert os.fstat(recovered).st_ino == os.fstat(descriptor).st_ino
            finally:
                os.close(recovered)
    finally:
        os.close(descriptor)
    assert read_forward_status(root) == expected
    assert record_forward_metrics(root, {**_DELTA, "forwarded": 2})["counters"]["forwarded"] == 5


@pytest.mark.parametrize("object_kind", ["directory", "status"])
def test_public_snapshot_refuses_broad_grants_and_recovers_after_restoration(
    tmp_path: Path, object_kind: str
) -> None:
    """An actual other-user grant refuses custody without altering stored counters."""
    root = tmp_path / "private-counters"
    expected = record_forward_metrics(root, {**_DELTA, "forwarded": 3}, clock=lambda: 1.0)
    status = root / FORWARD_STATUS_NAME
    original = status.read_bytes()
    target = root if object_kind == "directory" else status
    assert read_forward_status(root) == expected
    try:
        _set_other_reader(target, enabled=True)
        with pytest.raises(ForwardStatusError):
            read_forward_status(root)
        assert status.read_bytes() == original
        assert sorted(p.name for p in root.iterdir()) == [
            ".claim-forward-status.lock",
            FORWARD_STATUS_NAME,
        ]
    finally:
        _set_other_reader(target, enabled=False)
    assert read_forward_status(root) == expected
    updated = record_forward_metrics(root, {**_DELTA, "forwarded": 2}, clock=lambda: 2.0)
    assert updated["counters"]["forwarded"] == 5
    assert read_forward_status(root) == updated


def test_public_snapshot_refuses_a_real_hardlink_without_changing_either_name(
    tmp_path: Path,
) -> None:
    """An aliased counter inode refuses both reader and writer until unaliased."""
    root = tmp_path / "aliased-counters"
    expected = record_forward_metrics(root, {**_DELTA, "forwarded": 3}, clock=lambda: 1.0)
    status = root / FORWARD_STATUS_NAME
    original = status.read_bytes()
    alias = tmp_path / "status-alias"
    os.link(status, alias)
    assert status.stat().st_nlink == 2
    with pytest.raises(ForwardStatusError):
        read_forward_status(root)
    with pytest.raises(ForwardStatusError):
        record_forward_metrics(root, _DELTA)
    assert status.read_bytes() == alias.read_bytes() == original
    assert sorted(p.name for p in root.iterdir()) == [
        ".claim-forward-status.lock",
        FORWARD_STATUS_NAME,
    ]
    alias.unlink()
    assert read_forward_status(root) == expected


@pytest.mark.parametrize(
    "damaged",
    [
        b"",
        b"\xff",
        b"{",
        b'{"version":1,"version":1,"written_at":1,"counters":{}}',
        b'{"version":1,"written_at":NaN,"counters":{}}',
        b"x" * (MAX_FORWARD_STATUS_BYTES + 1),
    ],
    ids=["empty", "invalid-utf8", "truncated-json", "duplicate-field", "nonfinite", "oversized"],
)
def test_public_status_refuses_damaged_bytes_without_replacing_evidence(
    tmp_path: Path, damaged: bytes
) -> None:
    """Read and accumulation refuse actual damaged bytes and leave them intact."""
    root = tmp_path / "damaged-counters"
    expected = record_forward_metrics(root, {**_DELTA, "forwarded": 3}, clock=lambda: 1.0)
    status = root / FORWARD_STATUS_NAME
    original = status.read_bytes()
    status.write_bytes(damaged)
    with pytest.raises(ForwardStatusError):
        read_forward_status(root)
    with pytest.raises(ForwardStatusError):
        record_forward_metrics(root, _DELTA)
    assert status.read_bytes() == damaged
    assert sorted(p.name for p in root.iterdir()) == [
        ".claim-forward-status.lock",
        FORWARD_STATUS_NAME,
    ]
    status.write_bytes(original)
    assert read_forward_status(root) == expected
