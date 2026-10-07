# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — malformed input names and real CLI recovery
"""Reject embedded NUL names without reading a truncated native filename."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from cli_offline_runtime_support import object_map
from doctor_live_process_support import live_diagnostic, peer_finding
from synapse_fleet.journal_atomic import (
    atomic_replace_bytes,
    ensure_owner_directory,
    open_owner_directory_nofollow,
)
from synapse_fleet.safe_input_files import (
    UnsafeInputFileError,
    read_owner_only_file_at,
    read_owner_only_file_nofollow,
    read_regular_file_nofollow,
)


@pytest.mark.parametrize("surface", ["regular", "owner", "held"])
@pytest.mark.parametrize("placement", ["leading", "suffix", "parent"])
def test_public_readers_refuse_null_names_and_preserve_original(
    tmp_path: Path, surface: str, placement: str
) -> None:
    """Refuse actual malformed names and recover the original protected file.

    Parameters
    ----------
    tmp_path : Path
        Fresh exclusively owned input namespace.
    surface : str
        Select the regular, owner-only or held-directory public reader.
    placement : str
        Position the forbidden byte in the leaf or a parent component.
    """
    root = tmp_path / "input-name-proof"
    ensure_owner_directory(root, label="input directory")
    path = root / "credential-λ.bin"
    payload = b"PRIVATE_ORIGINAL_BYTES\x00\xff\n"
    atomic_replace_bytes(path, payload, label="input fixture")
    original = path.stat()
    descriptor = open_owner_directory_nofollow(root, label="input directory")
    assert descriptor is not None
    name = {
        "leading": "\x00PRIVATE_NAME",
        "suffix": path.name + "\x00PRIVATE_NAME",
        "parent": "PRIVATE_PARENT\x00/" + path.name,
    }[placement]
    try:
        with pytest.raises(UnsafeInputFileError) as refusal:
            if surface == "held":
                read_owner_only_file_at(descriptor, name, label="input")
            elif surface == "owner":
                read_owner_only_file_nofollow(root / name, label="input")
            else:
                read_regular_file_nofollow(root / name, label="input")
        assert str(refusal.value) == "input is unavailable"
        assert path.read_bytes() == payload and set(root.iterdir()) == {path}
        after = path.stat()
        assert (original.st_dev, original.st_ino, original.st_mode, original.st_size) == (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_size,
        )
        assert read_regular_file_nofollow(path, label="input") == payload
        assert read_owner_only_file_nofollow(path, label="input") == payload
        assert read_owner_only_file_at(descriptor, path.name, label="input") == payload
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("surface", ["regular", "owner", "held"])
@pytest.mark.parametrize("max_bytes", [-1, 0])
def test_public_readers_refuse_invalid_size_bounds_and_recover(
    tmp_path: Path, surface: str, max_bytes: int
) -> None:
    """Reject an invalid read budget before opening a malformed input name.

    Parameters
    ----------
    tmp_path : Path
        Fresh private namespace whose protected original remains readable.
    surface : str
        Select the regular, owner-only or held-directory public reader.
    max_bytes : int
        Nonpositive byte budget rejected before name or content access.
    """
    root = tmp_path / "invalid-input-budget"
    ensure_owner_directory(root, label="input directory")
    path = root / "credential.bin"
    payload = b"private-bounded-input"
    atomic_replace_bytes(path, payload, label="input")
    descriptor = open_owner_directory_nofollow(root, label="input directory")
    assert descriptor is not None
    name = path.name + "\x00PRIVATE_SUFFIX"
    try:
        with pytest.raises(UnsafeInputFileError) as refusal:
            if surface == "held":
                read_owner_only_file_at(descriptor, name, label="input", max_bytes=max_bytes)
            elif surface == "owner":
                read_owner_only_file_nofollow(root / name, label="input", max_bytes=max_bytes)
            else:
                read_regular_file_nofollow(root / name, label="input", max_bytes=max_bytes)
        assert str(refusal.value) == "input max_bytes must be >= 1"
        assert path.read_bytes() == payload and set(root.iterdir()) == {path}
        assert read_regular_file_nofollow(path, label="input", max_bytes=len(payload)) == payload
        assert read_owner_only_file_nofollow(path, label="input", max_bytes=len(payload)) == payload
        assert (
            read_owner_only_file_at(descriptor, path.name, label="input", max_bytes=len(payload))
            == payload
        )
    finally:
        os.close(descriptor)


async def test_configured_cli_refuses_null_token_path_and_recovers(tmp_path: Path) -> None:
    """Diagnose a real malformed credential reference and restore actual mTLS health.

    Parameters
    ----------
    tmp_path : Path
        Fresh fixture containing a real pinned mTLS hub and operator config.
    """
    async with live_diagnostic(tmp_path / "null-token-config") as runtime:
        await runtime.invoke(["sync", "run", "--config", str(runtime.config), "--once"], 0)
        args = [*runtime.doctor_args(), "--json"]
        baseline, peer = peer_finding(await runtime.invoke(args, 0))
        assert baseline["healthy"] is True and peer["reachable"] is True
        original_config = runtime.config.read_bytes()
        durable = {
            path: path.read_bytes()
            for path in runtime.state.rglob("*")
            if path.is_file() and not path.name.endswith(".lock")
        }
        body = object_map(json.loads(original_config))
        peers = body["peers"]
        assert isinstance(peers, list) and len(peers) == 1
        object_map(peers[0])["token_file"] = str(runtime.root / "PRIVATE_TOKEN_PATH") + "\x00suffix"
        damaged = json.dumps(body).encode()
        atomic_replace_bytes(runtime.config, damaged, label="owned malformed credential reference")
        try:
            denied = await runtime.invoke(args, 2)
            assert denied["stdout"] == ""
            assert denied["stderr"] == (
                "error: token file for peer 'doctor-live-peer' is unavailable" + os.linesep
            )
            assert "PRIVATE_" not in str(denied["stdout"]) + str(denied["stderr"])
            assert "embedded null byte" not in str(denied["stdout"]) + str(denied["stderr"])
            assert runtime.config.read_bytes() == damaged
            assert all(path.read_bytes() == raw for path, raw in durable.items())
        finally:
            atomic_replace_bytes(runtime.config, original_config, label="restored original config")
        recovered, finding = peer_finding(await runtime.invoke(args, 0))
        assert recovered["healthy"] is True and finding["reachable"] is True
        assert finding["failure_kind"] is None and finding["error"] is None
        assert runtime.config.read_bytes() == original_config
        assert all(path.read_bytes() == raw for path, raw in durable.items())
        assert len(runtime.calls) == 4
