# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real OTel platform fixtures
"""Prepare protected synthetic evidence and restore its original bytes after refusals."""

from __future__ import annotations

import base64
import json
import os
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from cli_offline_runtime_support import object_map
from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.journal_atomic import atomic_replace_bytes


def status_document(state: Path) -> dict[str, object]:
    """Decode the genuine daemon snapshot as a validated mutable JSON object."""
    return object_map(json.loads((state / "status.json").read_text(encoding="utf-8")))


def status_peers(document: dict[str, object]) -> list[object]:
    """Retain the actual peer array so each test mutates its on-disk evidence."""
    rows = document["peers"]
    assert isinstance(rows, list)
    return rows


def publish_status(state: Path, document: dict[str, object]) -> None:
    """Persist the mutated fixture using the production owner-only atomic writer."""
    atomic_replace_bytes(
        state / "status.json", json.dumps(document).encode("utf-8"), label="owned OTel status"
    )


def journal_evidence(state: Path) -> dict[str, bytes]:
    """Capture immutable journal and cursor bytes independently of status and locks."""
    return {
        str(path.relative_to(state)): path.read_bytes()
        for directory in (state / "journal", state / "cursor")
        for path in directory.rglob("*")
        if path.is_file()
    }


def edit_status_acl(path: Path, operation: str, principal: str) -> None:
    """Apply one bounded real ACL edit to this test's owned status file."""
    result = subprocess.run(
        ["icacls.exe", str(path), operation, principal],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert result.returncode == 0, (result.stdout, result.stderr)


# A cold Windows PowerShell start, with the first import of the module behind
# Get-Acl, has taken longer than 8 s on hosted runners. The deadline only bounds a
# hang; the read must still succeed.
POWERSHELL_DEADLINE_SECONDS = 60.0


def status_acl(path: Path) -> str:
    """Read the real status security descriptor for exact restoration verification."""
    script = "(Get-Acl -LiteralPath '" + str(path).replace("'", "''") + "').Sddl"
    result = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            base64.b64encode(script.encode("utf-16-le")).decode("ascii"),
        ],
        capture_output=True,
        text=True,
        timeout=POWERSHELL_DEADLINE_SECONDS,
        check=False,
    )
    assert result.returncode == 0 and result.stdout.strip(), result.stderr
    return result.stdout.strip()


@contextmanager
def denied_native_status_reads(path: Path) -> Iterator[None]:
    """Deny real Windows file reads and recover the prepared owner ACL exactly."""
    from synapse_fleet.nt_file_security import current_sid

    principal = "*" + current_sid()
    # Normalise this fresh fixture through the same editor before measuring restoration.
    edit_status_acl(path, "/grant:r", principal + ":(F)")
    original = status_acl(path)
    try:
        edit_status_acl(path, "/deny", principal + ":(RD)")
        yield
    finally:
        edit_status_acl(path, "/remove:d", principal)
        # icacls /deny also subtracts matching rights from the explicit allow entry.
        edit_status_acl(path, "/grant:r", principal + ":(F)")
    restored = status_acl(path)
    assert restored == original, (original, restored)


@contextmanager
def denied_status_reads(path: Path) -> Iterator[None]:
    """Refuse actual kernel reads while preserving metadata and restoring permissions."""
    if os.name == "nt":
        with denied_native_status_reads(path):
            yield
        return
    original = path.stat().st_mode & 0o777
    try:
        path.chmod(0)
        yield
    finally:
        path.chmod(original)
    assert path.stat().st_mode & 0o777 == original
