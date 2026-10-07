# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real OTel receipt custody parity
"""Qualify public receipt publication and refusal using actual OS files and permissions."""

from __future__ import annotations

import base64
import errno
import json
import os
import subprocess
from pathlib import Path

import pytest

from cli_offline_runtime_support import object_map
from otel_test_support import sample_receipt
from receipt_sharing_support import held_parent_reader
from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory
from synapse_fleet.otel_receipt import ReceiptIntegrityError
from synapse_fleet.otel_receipt_io import (
    MAX_RECEIPT_BYTES,
    preflight_export_receipt,
    read_export_receipt,
    write_export_receipt,
)


def test_public_receipt_round_trip_refuses_collision_and_hardlink_alias(tmp_path: Path) -> None:
    """Keep accepted evidence immutable and refuse an actual aliased receipt inode."""
    root = tmp_path / "receipts"
    ensure_owner_directory(root, label="owned receipt test")
    receipt = sample_receipt(root / "state")
    target = root / "receipt.json"
    assert write_export_receipt(target, receipt) == target
    original = target.read_bytes()
    assert read_export_receipt(target) == receipt
    with pytest.raises(FileExistsError):
        write_export_receipt(target, receipt)
    if os.name == "nt":
        from synapse_fleet.otel_receipt_windows import preflight_receipt, write_receipt

        with pytest.raises(FileExistsError):
            preflight_receipt(target)
        with pytest.raises(FileExistsError):
            write_receipt(target, b"competing writer must not overwrite evidence")
    assert target.read_bytes() == original
    alias = root / "aliased.json"
    os.link(target, alias)
    try:
        for path in (target, alias):
            with pytest.raises(ReceiptIntegrityError, match="one link|unsafe"):
                read_export_receipt(path)
    finally:
        alias.unlink()
    assert target.read_bytes() == original and read_export_receipt(target) == receipt


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"\xff", "strict JSON"),
        (b"[]", "JSON object"),
        (b'{"collector_base":1,"collector_base":2}', "repeats field"),
        (b'{"schema_version":99}', "envelope"),
        pytest.param(b"x" * (MAX_RECEIPT_BYTES + 1), "exceeds", id="oversized-receipt"),
    ],
)
def test_public_receipt_refuses_real_invalid_bytes_and_recovers(
    tmp_path: Path, raw: bytes, message: str
) -> None:
    """Reject malformed, oversized and ambiguous receipts before recovering original bytes."""
    root = tmp_path / "bytes"
    ensure_owner_directory(root, label="owned receipt bytes test")
    receipt = sample_receipt(root / "state")
    target = write_export_receipt(root / "receipt.json", receipt)
    original = target.read_bytes()
    atomic_replace_bytes(target, raw, label="invalid owned receipt")
    try:
        with pytest.raises(ReceiptIntegrityError, match=message):
            read_export_receipt(target)
    finally:
        atomic_replace_bytes(target, original, label="restored owned receipt")
    assert read_export_receipt(target) == receipt


@pytest.mark.parametrize(
    "field", ["generated_at", "clock_skew_seconds", "status_written_at", "last_success_at"]
)
def test_public_receipt_refuses_unrepresentable_numbers_and_recovers(
    tmp_path: Path, field: str
) -> None:
    """Refuse real JSON integers outside float range with a typed integrity error."""
    root = tmp_path / "numbers"
    ensure_owner_directory(root, label="owned receipt number test")
    receipt = sample_receipt(root / "state")
    target = write_export_receipt(root / "receipt.json", receipt)
    original = target.read_bytes()
    document = receipt.to_dict()
    if field == "generated_at":
        document[field] = 10**400
    else:
        hubs = document["hubs"]
        assert isinstance(hubs, list)
        object_map(hubs[0])[field] = 10**400
    atomic_replace_bytes(
        target, json.dumps(document).encode("utf-8"), label="invalid owned receipt number"
    )
    try:
        with pytest.raises(ReceiptIntegrityError, match="finite number"):
            read_export_receipt(target)
    finally:
        atomic_replace_bytes(target, original, label="restored owned receipt number")
    assert read_export_receipt(target) == receipt


def test_public_receipt_refuses_private_collector_port_without_echo(tmp_path: Path) -> None:
    """Keep interpreter URL diagnostics out of the public receipt refusal."""
    root = tmp_path / "collector-port"
    ensure_owner_directory(root, label="owned receipt URL test")
    receipt = sample_receipt(root / "state")
    target = write_export_receipt(root / "receipt.json", receipt)
    original = target.read_bytes()
    document = receipt.to_dict()
    document["collector_base"] = "http://collector:PRIVATE_RECEIPT_PORT"
    atomic_replace_bytes(
        target, json.dumps(document).encode("utf-8"), label="invalid owned receipt URL"
    )
    try:
        with pytest.raises(ReceiptIntegrityError) as refused:
            read_export_receipt(target)
        assert str(refused.value) == "receipt collector URL is malformed"
    finally:
        atomic_replace_bytes(target, original, label="restored owned receipt URL")
    assert read_export_receipt(target) == receipt


def test_public_receipt_refuses_missing_nonregular_and_reparse_paths(tmp_path: Path) -> None:
    """Refuse actual absent, directory, leaf-symlink and parent-reparse inputs."""
    root = tmp_path / "paths"
    ensure_owner_directory(root, label="owned receipt path test")
    receipt = sample_receipt(root / "state")
    target = write_export_receipt(root / "receipt.json", receipt)
    with pytest.raises(ReceiptIntegrityError, match="unavailable"):
        read_export_receipt(root / "missing.json")
    with pytest.raises(ReceiptIntegrityError, match="regular file|unavailable"):
        read_export_receipt(root)
    with pytest.raises(OSError, match="directory is unavailable"):
        preflight_export_receipt(root / "missing" / "new.json")
    leaf = root / "linked.json"
    leaf.symlink_to(target)
    parent = tmp_path / "linked-parent"
    parent.symlink_to(root, target_is_directory=True)
    with pytest.raises(ReceiptIntegrityError, match="regular file|unavailable"):
        read_export_receipt(leaf)
    with pytest.raises(OSError, match="real directory"):
        preflight_export_receipt(parent / "new.json")
    with pytest.raises(ReceiptIntegrityError):
        read_export_receipt(parent / target.name)
    assert read_export_receipt(target) == receipt


def test_public_receipt_refuses_actual_broad_permissions_then_recovers(tmp_path: Path) -> None:
    """Change only the private test receipt's real permissions and restore owner custody."""
    root = tmp_path / "permissions"
    ensure_owner_directory(root, label="owned receipt permissions test")
    receipt = sample_receipt(root / "state")
    target = write_export_receipt(root / "receipt.json", receipt)
    original = target.read_bytes()
    try:
        if os.name == "nt":
            changed = subprocess.run(
                ["icacls.exe", str(target), "/grant", "*S-1-1-0:R"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            assert changed.returncode == 0, (changed.stdout, changed.stderr)
        else:
            target.chmod(0o644)
        with pytest.raises(ReceiptIntegrityError, match="0600|owner validation"):
            read_export_receipt(target)
    finally:
        if os.name == "nt":
            restored = subprocess.run(
                ["icacls.exe", str(target), "/remove:g", "*S-1-1-0"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            assert restored.returncode == 0, (restored.stdout, restored.stderr)
        else:
            target.chmod(0o600)
    assert target.read_bytes() == original and read_export_receipt(target) == receipt


def test_public_receipt_refuses_actual_parent_write_denial_then_recovers(tmp_path: Path) -> None:
    """Preserve existing evidence during a kernel-denied create and restore parent custody."""
    root = tmp_path / "write-denied-parent"
    ensure_owner_directory(root, label="owned receipt parent denial")
    receipt = sample_receipt(root / "state")
    accepted = write_export_receipt(root / "accepted.json", receipt)
    original = accepted.read_bytes()
    target = root / "new.json"
    original_mode = root.stat().st_mode & 0o777
    if os.name == "nt":
        from synapse_fleet.nt_file_security import current_sid

        principal = "*" + current_sid()
        # Initialise the fixture through the same ACL editor before capturing its baseline.
        # Otherwise icacls converts the birth descriptor to its inheritance model mid-test.
        prepared = subprocess.run(
            ["icacls.exe", str(root), "/grant:r", principal + ":(OI)(CI)(F)"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        assert prepared.returncode == 0, (prepared.stdout, prepared.stderr)
        script = "(Get-Acl -LiteralPath '" + str(root).replace("'", "''") + "').Sddl"
        acl_command = [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            base64.b64encode(script.encode("utf-16-le")).decode("ascii"),
        ]
        before = subprocess.run(acl_command, capture_output=True, text=True, timeout=8, check=False)
        assert before.returncode == 0 and before.stdout.strip(), before.stderr
        original_acl = before.stdout.strip()
    try:
        if os.name == "nt":
            changed = subprocess.run(
                ["icacls.exe", str(root), "/deny", principal + ":(WD,AD,WEA,WA)"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            assert changed.returncode == 0, (changed.stdout, changed.stderr)
        else:
            root.chmod(0o500)
        assert preflight_export_receipt(target) == target
        with pytest.raises(PermissionError) as refused:
            write_export_receipt(target, receipt)
        assert refused.value.errno == errno.EACCES
        assert not target.exists()
        assert accepted.read_bytes() == original
    finally:
        if os.name == "nt":
            restored = subprocess.run(
                ["icacls.exe", str(root), "/remove:d", principal],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            assert restored.returncode == 0, (restored.stdout, restored.stderr)
        else:
            root.chmod(original_mode)
    if os.name == "nt":
        after = subprocess.run(acl_command, capture_output=True, text=True, timeout=8, check=False)
        assert after.returncode == 0 and after.stdout.strip() == original_acl, (
            original_acl,
            after.stdout,
            after.stderr,
        )
    else:
        assert root.stat().st_mode & 0o777 == original_mode
    assert read_export_receipt(accepted) == receipt
    assert write_export_receipt(target, receipt) == target
    assert read_export_receipt(target) == receipt
    with (tmp_path / "parent-permission-proof.json").open("x", encoding="utf-8") as handle:
        json.dump(
            {
                "kernel_errno": refused.value.errno,
                "preflight_succeeded_while_write_denied": True,
                "unpublished_target_absent": True,
                "existing_receipt_bytes_preserved": True,
                "directory_permissions_restored": True,
                "same_target_round_trip_recovered": True,
            },
            handle,
        )


def test_public_receipt_respects_actual_parent_reader_sharing_then_recovers(tmp_path: Path) -> None:
    """Refuse incompatible native write sharing and preserve POSIX advisory semantics."""
    root = tmp_path / "reader-held-parent"
    ensure_owner_directory(root, label="owned receipt sharing parent")
    receipt = sample_receipt(root / "state")
    accepted = write_export_receipt(root / "accepted.json", receipt)
    original = accepted.read_bytes()
    target = root / "new.json"
    kernel_errno = 0
    native_error = 0
    with held_parent_reader(root) as custody:
        assert preflight_export_receipt(target) == target
        if os.name == "nt":
            with pytest.raises(PermissionError) as refused:
                write_export_receipt(target, receipt)
            kernel_errno = refused.value.errno or 0
            native_error = getattr(refused.value, "winerror", 0)
            assert kernel_errno == errno.EACCES and native_error == 32
            assert not target.exists()
        else:
            assert write_export_receipt(target, receipt) == target
            assert read_export_receipt(target) == receipt
        assert accepted.read_bytes() == original
        assert read_export_receipt(accepted) == receipt
    assert custody["closed"] is True
    if os.name == "nt":
        assert write_export_receipt(target, receipt) == target
    else:
        target = root / "after-release.json"
        assert write_export_receipt(target, receipt) == target
    assert read_export_receipt(target) == receipt
    with (tmp_path / "parent-sharing-proof.json").open("x", encoding="utf-8") as handle:
        json.dump(
            {
                **custody,
                "kernel_errno": kernel_errno,
                "native_error": native_error,
                "original_receipt_preserved": True,
                "public_round_trip_after_release": True,
            },
            handle,
        )
