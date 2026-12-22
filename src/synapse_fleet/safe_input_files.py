# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — fail-closed regular-file reads for config and trust material
"""Read operator input files without following path symlink components.

Fleet configuration JSON and trust/certificate material are security-sensitive
inputs. This module walks POSIX paths through directory descriptors with
``O_NOFOLLOW``, holds the final descriptor for validation and content, and
rechecks stable metadata after reading. Owner-only inputs additionally prove
effective-service ownership (or the equivalent Windows SID/DACL floor).
"""

from __future__ import annotations

import errno
import ntpath
import os
import stat
from pathlib import Path

DEFAULT_MAX_INPUT_FILE_BYTES = 1_048_576
"""Default upper bound for one config, trust, or certificate input file."""

_WINDOWS_REPARSE_ATTRIBUTE = 0x00000400
"""Win32 ``FILE_ATTRIBUTE_REPARSE_POINT`` used for held-handle refusal."""


class UnsafeInputFileError(RuntimeError):
    """An operator input path is missing, not a regular file, or unreadable."""


class InputReplacedError(UnsafeInputFileError):
    """The held leaf was unlinked by an atomic replacement.

    The bytes on this descriptor are not the file now at that name. Callers
    that publish by rename may retry against the new leaf. An in-place write
    does not raise this error.
    """


def _assert_windows_owner_only_file_path(path: Path, *, label: str) -> None:
    """Use the product Core's Windows SID/DACL proof, failing closed if absent.

    Core 0.99.5 is a Linux-only diagnostic compatibility member and predates
    this Windows capability. Fleet's product dependency is exactly 0.99.81;
    the packaged capability contract records the conditional public symbol.
    """
    try:
        from synapse_channel.federation_api.security import (
            assert_owner_only_file_path,
        )
    except (AttributeError, ImportError):
        raise UnsafeInputFileError(
            f"{label} owner validation is unavailable in the installed Core"
        ) from None
    try:
        assert_owner_only_file_path(path, purpose=label)
    except Exception:
        raise UnsafeInputFileError(f"{label} owner validation failed") from None


def _validate_permissions(metadata: os.stat_result, *, label: str, owner_only: bool) -> None:
    """Refuse group/world-accessible credential material when requested."""
    if not owner_only or os.name == "nt":
        return
    if os.name != "posix":
        raise UnsafeInputFileError(f"{label} owner validation is unavailable on this platform")
    if not hasattr(os, "geteuid") or metadata.st_uid != os.geteuid():
        raise UnsafeInputFileError(f"{label} is not owned by the effective service user")
    permissions = stat.S_IMODE(metadata.st_mode)
    if permissions not in {0o400, 0o600}:
        raise UnsafeInputFileError(f"{label} must use mode 0400 or 0600, not {permissions:04o}")


def _open_nofollow_descriptor(path: Path) -> int:
    """Open every POSIX path component without following symlinks."""
    if os.name == "nt":
        return _open_windows_nofollow_descriptor(path)
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise OSError("full-component no-follow open is unavailable")
    directory_flags = (
        os.O_RDONLY
        | os.O_NOFOLLOW
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    descriptor = os.open(path.anchor or ".", directory_flags)
    components = path.parts[1:] if path.is_absolute() else path.parts
    try:
        for component in components:
            flags = (
                os.O_RDONLY
                | os.O_NOFOLLOW
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            next_descriptor = os.open(component, flags, dir_fd=descriptor)
            previous, descriptor = descriptor, next_descriptor
            os.close(previous)
    except BaseException:
        closing, descriptor = descriptor, -1
        os.close(closing)
        raise
    opened, descriptor = descriptor, -1
    return opened


def _open_nofollow_leaf_descriptor(
    directory_descriptor: int,
    name: str,
    *,
    require_single_link: bool = True,
    allow_replacement: bool = False,
) -> int:
    """Open one literal leaf with the caller's native link-count policy."""
    if os.name == "nt":
        from synapse_fleet.nt_file_ops import open_leaf_at

        return open_leaf_at(
            directory_descriptor,
            name,
            owner_only=False,
            require_single_link=require_single_link,
            allow_replacement=allow_replacement,
        )
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise OSError(errno.ENOTSUP, "descriptor-relative no-follow open is unavailable")
    if not name or name in {".", ".."} or Path(name).parts != (name,):
        raise OSError(errno.EINVAL, "input name must be one relative leaf")
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    return os.open(name, flags, dir_fd=directory_descriptor)


def _normalise_windows_path(value: str) -> str:
    """Return one case-preserving DOS/UNC path for held-handle comparison.

    Windows can enable case-sensitive lookup per directory. Folding case here
    would let a reparse parent redirect between distinct names that differ only
    by case, so non-canonical caller casing intentionally fails closed.
    """
    candidate = value.replace("/", "\\")
    if candidate.startswith("\\\\?\\UNC\\"):
        candidate = "\\\\" + candidate[8:]
    elif candidate.startswith("\\\\?\\"):
        candidate = candidate[4:]
    return ntpath.normpath(candidate)


def _validate_windows_handle_path(
    *, lexical_path: str, resolved_path: str, file_attributes: int
) -> None:
    """Refuse a reparse leaf or a held handle resolved through a reparse parent."""
    if file_attributes & _WINDOWS_REPARSE_ATTRIBUTE:
        raise OSError(errno.ELOOP, "reparse-point input refused", lexical_path)
    expected = _normalise_windows_path(lexical_path)
    resolved = _normalise_windows_path(resolved_path)
    if resolved != expected:
        raise OSError(errno.ELOOP, "reparse-point parent input refused", lexical_path)


def _open_windows_nofollow_descriptor(path: Path) -> int:
    """Open one Windows file while refusing leaf and parent reparse traversal.

    ``FILE_FLAG_OPEN_REPARSE_POINT`` binds the returned handle to a reparse
    leaf rather than its target. The handle's attribute tag rejects that leaf,
    and its fully resolved DOS path must equal the operator's lexical absolute
    path. A parent junction/symlink therefore resolves to a different final
    path and is refused. The same handle is converted into the descriptor used
    for validation and content, with delete/write sharing withheld so its
    namespace identity and bytes cannot be replaced during the read.
    """
    import ctypes
    import msvcrt
    from ctypes import wintypes
    from typing import Any

    generic_read = 0x80000000
    file_share_read = 0x00000001
    open_existing = 3
    file_attribute_normal = 0x00000080
    file_flag_open_reparse_point = 0x00200000
    file_flag_backup_semantics = 0x02000000
    file_attribute_tag_info = 9

    class FILE_ATTRIBUTE_TAG_INFO(ctypes.Structure):
        _fields_ = [
            ("FileAttributes", wintypes.DWORD),
            ("ReparseTag", wintypes.DWORD),
        ]

    ctypes_mod: Any = ctypes
    msvcrt_mod: Any = msvcrt
    kernel32 = ctypes_mod.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE
    get_information = kernel32.GetFileInformationByHandleEx
    get_information.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    get_information.restype = wintypes.BOOL
    get_final_path = kernel32.GetFinalPathNameByHandleW
    get_final_path.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    get_final_path.restype = wintypes.DWORD
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL

    lexical_path = ntpath.abspath(str(path))
    handle = create_file(
        lexical_path,
        generic_read,
        file_share_read,
        None,
        open_existing,
        file_attribute_normal | file_flag_open_reparse_point | file_flag_backup_semantics,
        None,
    )
    invalid_handle = wintypes.HANDLE(-1).value
    if handle is None or handle == invalid_handle:
        raise ctypes_mod.WinError(ctypes_mod.get_last_error())
    handle_value = int(handle)
    descriptor: int | None = None
    try:
        tag = FILE_ATTRIBUTE_TAG_INFO()
        if not get_information(
            handle_value,
            file_attribute_tag_info,
            ctypes.byref(tag),
            ctypes.sizeof(tag),
        ):
            raise ctypes_mod.WinError(ctypes_mod.get_last_error())
        required = get_final_path(handle_value, None, 0, 0)
        if required == 0:
            raise ctypes_mod.WinError(ctypes_mod.get_last_error())
        final_path = ctypes.create_unicode_buffer(required)
        written = get_final_path(handle_value, final_path, required, 0)
        if written == 0:
            raise ctypes_mod.WinError(ctypes_mod.get_last_error())
        if written >= required:
            raise OSError(errno.ENAMETOOLONG, "resolved input path changed size", str(path))

        _validate_windows_handle_path(
            lexical_path=lexical_path,
            resolved_path=final_path.value,
            file_attributes=tag.FileAttributes,
        )

        opened: int = msvcrt_mod.open_osfhandle(
            handle_value,
            os.O_RDONLY | getattr(os, "O_BINARY", 0),
        )
        descriptor = opened
        return opened
    finally:
        if descriptor is None:
            close_handle(handle_value)


def _metadata_identity(metadata: os.stat_result) -> tuple[int, ...]:
    """Return stable descriptor metadata used to detect concurrent mutation."""
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_uid,
        stat.S_IMODE(metadata.st_mode),
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _snapshot_metadata_identity(metadata: os.stat_result) -> tuple[int, ...]:
    """Bind native snapshot bytes and custody while permitting namespace unlink.

    The read handle denies in-place writes. Replacement can change link count
    or change time without changing its held bytes. Object identity, owner,
    permissions, size and modification time must still agree.
    """
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_uid,
        stat.S_IMODE(metadata.st_mode),
        metadata.st_size,
        metadata.st_mtime_ns,
    )


def _read_regular_file(
    path: Path,
    *,
    label: str,
    max_bytes: int,
    owner_only: bool,
    require_nonempty: bool,
    expected_posix_mode: int | None,
    require_single_link: bool,
    require_read_only: bool = False,
    allow_replacement: bool = False,
    directory_descriptor: int | None = None,
) -> bytes:
    """Perform one bounded descriptor read under the selected input policy."""
    if max_bytes < 1:
        raise UnsafeInputFileError(f"{label} max_bytes must be >= 1")
    if "\x00" in str(path):
        raise UnsafeInputFileError(f"{label} is unavailable")
    try:
        if directory_descriptor is None:
            descriptor = _open_nofollow_descriptor(path)
        else:
            descriptor = _open_nofollow_leaf_descriptor(
                directory_descriptor,
                str(path),
                require_single_link=require_single_link,
                allow_replacement=allow_replacement,
            )
    except OSError as exc:
        if require_single_link and exc.errno == errno.EMLINK:
            raise UnsafeInputFileError(f"{label} must have exactly one link") from None
        raise UnsafeInputFileError(f"{label} is unavailable") from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise UnsafeInputFileError(f"{label} must be a regular file")
        if owner_only and os.name == "nt":
            if directory_descriptor is None:
                _assert_windows_owner_only_file_path(path, label=label)
            else:
                from synapse_fleet.nt_file_security import assert_owner_only_descriptor

                assert_owner_only_descriptor(descriptor)
        if expected_posix_mode is not None and os.name == "posix":
            mode = stat.S_IMODE(metadata.st_mode)
            if mode != expected_posix_mode:
                raise UnsafeInputFileError(
                    f"{label} mode must be {expected_posix_mode:04o}, got {mode:04o}"
                )
        _validate_permissions(metadata, label=label, owner_only=owner_only)
        if require_read_only:
            if os.name == "nt":
                from synapse_fleet.nt_file_ops import attributes_at_descriptor

                writable = not attributes_at_descriptor(descriptor) & 0x1
            else:
                writable = bool(metadata.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
            if writable:
                raise UnsafeInputFileError(f"{label} must be read-only")
        if require_single_link and metadata.st_nlink != 1:
            if allow_replacement and os.name != "nt" and metadata.st_nlink == 0:
                raise InputReplacedError(f"{label} was replaced while it was being read")
            raise UnsafeInputFileError(
                f"{label} must have exactly one link, found {metadata.st_nlink}"
            )
        if metadata.st_size > max_bytes:
            raise UnsafeInputFileError(f"{label} exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(descriptor, max_bytes + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        if len(raw) > max_bytes:
            raise UnsafeInputFileError(f"{label} exceeds {max_bytes} bytes")
        after = os.fstat(descriptor)
        if allow_replacement and os.name != "nt" and require_single_link and after.st_nlink == 0:
            raise InputReplacedError(f"{label} was replaced while it was being read")
        identity = (
            _snapshot_metadata_identity
            if allow_replacement and os.name == "nt"
            else _metadata_identity
        )
        if identity(metadata) != identity(after):
            raise UnsafeInputFileError(f"{label} changed while it was being read")
        if allow_replacement and os.name == "nt" and after.st_nlink not in {0, 1}:
            raise UnsafeInputFileError(f"{label} changed while it was being read")
        if require_read_only and os.name == "nt" and not attributes_at_descriptor(descriptor) & 0x1:
            raise UnsafeInputFileError(f"{label} changed while it was being read")
        if owner_only and os.name == "nt":
            try:
                if directory_descriptor is None:
                    _assert_windows_owner_only_file_path(path, label=label)
                else:
                    assert_owner_only_descriptor(descriptor)
            except (UnsafeInputFileError, OSError):
                raise UnsafeInputFileError(f"{label} changed while it was being read") from None
    except OSError:
        raise UnsafeInputFileError(f"{label} could not be read") from None
    finally:
        os.close(descriptor)
    if require_nonempty and not raw:
        raise UnsafeInputFileError(f"{label} is empty")
    return raw


def read_regular_file_nofollow(
    path: Path,
    *,
    label: str,
    max_bytes: int = DEFAULT_MAX_INPUT_FILE_BYTES,
) -> bytes:
    """Read one regular file without following path symlink components.

    Parameters
    ----------
    path : Path
        Final path the operator configured (not a directory of secrets).
    label : str
        Bounded diagnostic name used in errors; never includes file contents.
    max_bytes : int, default=DEFAULT_MAX_INPUT_FILE_BYTES
        Hard size ceiling for the read (default 1 MiB).

    Returns
    -------
    bytes
        Exact file contents.

    Raises
    ------
    UnsafeInputFileError
        If the path is unavailable, is a symlink/FIFO/device/directory, exceeds
        ``max_bytes``, or cannot be read.
    """
    return _read_regular_file(
        path,
        label=label,
        max_bytes=max_bytes,
        owner_only=False,
        require_nonempty=False,
        expected_posix_mode=None,
        require_single_link=False,
    )


def read_owner_only_file_nofollow(
    path: Path,
    *,
    label: str,
    max_bytes: int = DEFAULT_MAX_INPUT_FILE_BYTES,
    expected_posix_mode: int | None = None,
    require_single_link: bool = False,
    require_read_only: bool = False,
) -> bytes:
    """Read one owner-only regular credential file without following symlinks.

    This is the credential-bearing counterpart to
    :func:`read_regular_file_nofollow`. Only exact modes ``0400`` and ``0600``
    are admitted on POSIX and the effective uid must own the descriptor. On
    Windows, Core's current-user SID/DACL proof supplies the equivalent owner
    check. ``expected_posix_mode`` can narrow the accepted POSIX mode, and
    ``require_single_link`` refuses aliased inodes on every platform.
    ``require_read_only`` additionally requires no POSIX write bits or the
    Windows read-only attribute on the opened descriptor, checked across the
    read. It is a metadata policy; it does not make an owner unable to change
    permissions later.
    Certificate and private-key contents never enter errors.
    """
    return _read_regular_file(
        path,
        label=label,
        max_bytes=max_bytes,
        owner_only=True,
        require_nonempty=True,
        expected_posix_mode=expected_posix_mode,
        require_single_link=require_single_link,
        require_read_only=require_read_only,
    )


def read_owner_only_file_at(
    directory_descriptor: int,
    name: str,
    *,
    label: str,
    max_bytes: int = DEFAULT_MAX_INPUT_FILE_BYTES,
    expected_posix_mode: int | None = None,
    require_single_link: bool = False,
    require_read_only: bool = False,
    allow_replacement: bool = False,
) -> bytes:
    """Read one owner-only leaf relative to a held validated directory.

    The caller retains ownership of ``directory_descriptor``. The file leaf is
    opened without following a symbolic link, then the same file descriptor is
    used for bounded content, owner, mode, link-count, and stable-metadata
    verification.
    ``expected_posix_mode`` narrows POSIX modes only.
    ``require_read_only`` requires no POSIX write bits or the native Windows
    read-only attribute on that same descriptor before and after the read.
    ``allow_replacement`` permits a native operator snapshot to be unlinked
    while held. Native in-place writes remain excluded, and custody and byte
    identity remain checked. On other platforms a held inode with no remaining
    links raises :class:`InputReplacedError` and its bytes are not returned.
    An in-place change is still refused.
    """
    return _read_regular_file(
        Path(name),
        label=label,
        max_bytes=max_bytes,
        owner_only=True,
        require_nonempty=True,
        expected_posix_mode=expected_posix_mode,
        require_single_link=require_single_link,
        require_read_only=require_read_only,
        allow_replacement=allow_replacement,
        directory_descriptor=directory_descriptor,
    )
