# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — fixed-width NT filesystem ABI records
"""Describe NT filesystem records without host-dependent C integer widths."""

from __future__ import annotations

import ctypes


class UnicodeString(ctypes.Structure):
    """Counted UTF-16 name whose backing buffer must outlive the syscall."""

    _fields_ = [
        ("Length", ctypes.c_uint16),
        ("MaximumLength", ctypes.c_uint16),
        ("Buffer", ctypes.c_void_p),
    ]


class ObjectAttributes(ctypes.Structure):
    """Bind a counted object name and birth security to one held directory."""

    _fields_ = [
        ("Length", ctypes.c_uint32),
        ("RootDirectory", ctypes.c_void_p),
        ("ObjectName", ctypes.POINTER(UnicodeString)),
        ("Attributes", ctypes.c_uint32),
        ("SecurityDescriptor", ctypes.c_void_p),
        ("SecurityQualityOfService", ctypes.c_void_p),
    ]


class IoStatusBlock(ctypes.Structure):
    """Receive the pointer-width status union and operation byte count."""

    _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_size_t)]


class FileAttributeTagInfo(ctypes.Structure):
    """Identify held reparse objects without traversing their targets."""

    _fields_ = [("FileAttributes", ctypes.c_uint32), ("ReparseTag", ctypes.c_uint32)]


class FileIdInfo(ctypes.Structure):
    """Combine a volume serial number with the held object's 128-bit identity."""

    _fields_ = [("VolumeSerialNumber", ctypes.c_uint64), ("FileId", ctypes.c_uint8 * 16)]


class FileIdValue(ctypes.Union):
    """Preserve native LARGE_INTEGER alignment for the SDK identity union."""

    _fields_ = [("FileId", ctypes.c_int64), ("ExtendedFileId", ctypes.c_uint8 * 16)]


class FileIdDescriptor(ctypes.Structure):
    """Select an extended file ID when reopening an already-held object."""

    _fields_ = [("Size", ctypes.c_uint32), ("Type", ctypes.c_int32), ("Id", FileIdValue)]


class FileBasicInformation(ctypes.Structure):
    """Update only file attributes by leaving all four timestamps unchanged."""

    _fields_ = [
        ("CreationTime", ctypes.c_int64),
        ("LastAccessTime", ctypes.c_int64),
        ("LastWriteTime", ctypes.c_int64),
        ("ChangeTime", ctypes.c_int64),
        ("FileAttributes", ctypes.c_uint32),
    ]


class RenameInformation(ctypes.Structure):
    """Prefix of a variable-size rename record with a UTF-16 filename tail."""

    _fields_ = [
        ("ReplaceIfExists", ctypes.c_uint32),
        ("RootDirectory", ctypes.c_void_p),
        ("FileNameLength", ctypes.c_uint32),
        ("FileName", ctypes.c_uint16 * 1),
    ]


class AclHeader(ctypes.Structure):
    """Bound the number and size of ACEs returned by the NT security API."""

    _fields_ = [
        ("AclRevision", ctypes.c_uint8),
        ("Sbz1", ctypes.c_uint8),
        ("AclSize", ctypes.c_uint16),
        ("AceCount", ctypes.c_uint16),
        ("Sbz2", ctypes.c_uint16),
    ]


class AceHeader(ctypes.Structure):
    """Identify a simple allow or deny entry before interpreting its SID."""

    _fields_ = [
        ("AceType", ctypes.c_uint8),
        ("AceFlags", ctypes.c_uint8),
        ("AceSize", ctypes.c_uint16),
    ]


class Overlapped(ctypes.Structure):
    """Supply the zero-offset SDK record for synchronous byte-range locks."""

    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", ctypes.c_uint32),
        ("OffsetHigh", ctypes.c_uint32),
        ("hEvent", ctypes.c_void_p),
    ]
