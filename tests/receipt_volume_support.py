# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — isolated native NTFS receipt pressure volume
"""Create and detach only an exactly mapped, disposable 64 MiB VHD fixture."""

from __future__ import annotations

import base64
import json
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.journal_atomic import ensure_owner_directory

_DISKS = (
    "@(Get-Disk | Sort-Object Number | Select-Object "
    "Number,Size,BusType,PartitionStyle,IsBoot,IsSystem)"
)
# Provisioning deadline for the storage commands. The first storage cmdlet on a
# fresh runner loads the storage management provider, and the first Get-Disk has
# taken longer than 10 s on hosted Windows runners; diskpart likewise waits for the
# virtual disk service. The deadline only bounds a hang and is independent of the
# receipt's storage-failure assertions.
_PROVISIONING_DEADLINE = 60.0


def _command(
    root: Path, label: str, argv: list[str], *, timeout: float = HANG_GUARD_SECONDS
) -> str:
    """Capture one exact owned native child and join it on success or timeout."""
    started = time.monotonic()
    child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    timed_out = False
    try:
        stdout, stderr = child.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        child.kill()
        stdout, stderr = child.communicate(timeout=HANG_GUARD_SECONDS)
    record = {
        "argv": argv,
        "owned_pid": child.pid,
        "joined": child.poll() is not None,
        "timed_out": timed_out,
        "timeout_seconds": timeout,
        "elapsed_seconds": time.monotonic() - started,
        "exit_code": child.returncode,
        "stdout": stdout,
        "stderr": stderr,
    }
    with (root / (label + ".json")).open("x", encoding="utf-8") as handle:
        json.dump(record, handle)
    assert not timed_out and child.returncode == 0, record
    return stdout


def _powershell(
    root: Path, label: str, script: str, *, timeout: float = HANG_GUARD_SECONDS
) -> object:
    """Run literal encoded PowerShell without interpolating a shell command line."""
    prefix = "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';"
    encoded = base64.b64encode((prefix + script).encode("utf-16-le")).decode("ascii")
    stdout = _command(
        root,
        label,
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        timeout=timeout,
    )
    result: object = json.loads(stdout)
    return result


@contextmanager
def bounded_ntfs_volume(root: Path) -> Iterator[Path]:
    """Yield a private NTFS volume, then prove detach and physical-disk restoration.

    Parameters
    ----------
    root : Path
        New fixture control directory on the existing host filesystem.

    Yields
    ------
    Path
        Root of the newly created, exactly identified NTFS volume.

    Raises
    ------
    AssertionError
        If creation, mapping, restoration or a bounded native command fails.
    """
    assert not root.exists(), "existing pressure-volume namespace"
    ensure_owner_directory(root, label="owned pressure volume control")
    image = root / "bounded.vhd"
    assert not any(character in str(image) for character in ('"', "\r", "\n"))
    literal = str(image).replace("'", "''")
    before = _powershell(
        root,
        "before",
        "ConvertTo-Json -InputObject " + _DISKS + " -Compress",
        timeout=_PROVISIONING_DEADLINE,
    )
    assert isinstance(before, list) and before
    numbers: list[int] = []
    for row in before:
        assert isinstance(row, dict) and isinstance(row["Number"], int)
        numbers.append(row["Number"])
    known = ",".join(str(number) for number in numbers)
    commands = root / "create.txt"
    with commands.open("x", encoding="ascii") as handle:
        handle.write(f'create vdisk file="{image}" maximum=64 type=expandable\n')
        handle.write("attach vdisk\nexit\n")
    try:
        _command(
            root, "create", ["diskpart.exe", "/s", str(commands)], timeout=_PROVISIONING_DEADLINE
        )
        formatted = _powershell(
            root,
            "formatted",
            "$i=Get-DiskImage -ImagePath '" + literal + "';"
            "$d=$i|Get-Disk;"
            "if($d.Number -in @(" + known + ")){throw 'pre-existing disk refused'};"
            "if(-not $i.Attached -or $d.Size -ne 67108864 -or $d.IsBoot -or $d.IsSystem "
            "-or $d.BusType -ne 'File Backed Virtual' -or $d.PartitionStyle -ne 'RAW')"
            "{throw 'bounded VHD identity refused'};"
            "$d|Initialize-Disk -PartitionStyle GPT -PassThru|"
            "New-Partition -UseMaximumSize -AssignDriveLetter|"
            "Format-Volume -FileSystem NTFS -AllocationUnitSize 4096 "
            "-NewFileSystemLabel SYNFLEETFAIL -Confirm:$false|Out-Null;"
            "$d=Get-DiskImage -ImagePath '" + literal + "'|Get-Disk;"
            "$p=@($d|Get-Partition|Where-Object{$_.DriveLetter});"
            "$v=@($p|Get-Volume);"
            "if($p.Count -ne 1 -or $v.Count -ne 1 -or $v[0].FileSystem -ne 'NTFS' "
            "-or $v[0].FileSystemLabel -ne 'SYNFLEETFAIL' -or $v[0].Size -gt 67108864)"
            "{throw 'formatted VHD mapping refused'};"
            "[ordered]@{number=$d.Number;size=$d.Size;drive=[string]$p[0].DriveLetter;"
            "filesystem=$v[0].FileSystem;label=$v[0].FileSystemLabel}|ConvertTo-Json -Compress",
            # The storage cmdlets also initialise the partition, assign its letter and
            # format NTFS before returning.
            timeout=_PROVISIONING_DEADLINE,
        )
        assert isinstance(formatted, dict)
        disk_number = formatted["number"]
        assert all(isinstance(row, dict) and row["Number"] != disk_number for row in before)
        drive = formatted["drive"]
        assert isinstance(drive, str) and len(drive) == 1 and drive.isascii() and drive.isalpha()
        yield Path(drive + ":/")
    finally:
        after = _powershell(
            root,
            "restored",
            "if(Test-Path -LiteralPath '" + literal + "'){"
            "$i=Get-DiskImage -ImagePath '" + literal + "';"
            "if($i.Attached){Dismount-DiskImage -ImagePath '" + literal + "'|Out-Null};"
            "if((Get-DiskImage -ImagePath '" + literal + "').Attached)"
            "{throw 'owned VHD remained attached'}};"
            + "ConvertTo-Json -InputObject "
            + _DISKS
            + " -Compress",
            timeout=_PROVISIONING_DEADLINE,
        )
        assert after == before, "physical disk inventory changed during pressure fixture"
