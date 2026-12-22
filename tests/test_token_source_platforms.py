# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — native token and operator workflow parity
"""Exercise protected token rotation and real configured diagnostics on both platforms."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from cli_offline_runtime_support import config_fixture, document, object_map, prepare_root
from hang_guard import HANG_GUARD_SECONDS
from licence_test_support import write_licence_material
from synapse_fleet.journal_atomic import atomic_replace_bytes, ensure_owner_directory
from synapse_fleet.safe_input_files import read_owner_only_file_nofollow
from synapse_fleet.token_source import MAX_TOKEN_BYTES, TokenFileSource, TokenSourceError


def test_protected_token_rotation_and_file_refusals(tmp_path: Path) -> None:
    """Admit real owner-protected replacements and refuse unsafe or malformed inputs."""
    root = tmp_path / "tokens"
    ensure_owner_directory(root, label="owned token test")
    path = root / "peer.token"
    atomic_replace_bytes(path, b"first-credential\n", label="owned token")
    assert read_owner_only_file_nofollow(path, label="owned token") == b"first-credential\n"
    source = TokenFileSource(path, "peer")
    first = source.read()
    assert first.value == "first-credential" and first.value not in repr(first)
    atomic_replace_bytes(path, b"second-credential\r\n", label="rotated token")
    second = source.read()
    assert second.value == "second-credential" and second.value not in repr(second)
    assert first.fingerprint != second.fingerprint
    for raw, message in [
        (b"", "empty"),
        (b"\xff", "UTF-8"),
        (b"line\nline", "control characters"),
        (b"value\x00suffix", "control characters"),
        (b"x" * (MAX_TOKEN_BYTES + 1), "exceeds"),
    ]:
        atomic_replace_bytes(path, raw, label="malformed owned token")
        with pytest.raises(TokenSourceError, match=message) as failure:
            source.read()
        assert "Traceback" not in str(failure.value)
        if raw:
            assert raw.decode(errors="replace") not in str(failure.value)
    with pytest.raises(TokenSourceError, match="unavailable"):
        TokenFileSource(root / "absent", "peer").read()
    with pytest.raises(TokenSourceError, match="regular file|unavailable"):
        TokenFileSource(root, "peer").read()
    atomic_replace_bytes(path, b"protected-again", label="restored owned token")
    leaf = root / "linked.token"
    leaf.symlink_to(path)
    parent = tmp_path / "linked-parent"
    if os.name == "nt":
        created = subprocess.run(
            ["cmd.exe", "/d", "/c", "mklink", "/J", str(parent), str(root)],
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
            check=False,
        )
        assert created.returncode == 0, (created.stdout, created.stderr)
    else:
        parent.symlink_to(root, target_is_directory=True)
    for linked in (leaf, parent / path.name):
        with pytest.raises(TokenSourceError):
            TokenFileSource(linked, "peer").read()
    try:
        if os.name == "nt":
            changed = subprocess.run(
                ["icacls.exe", str(path), "/grant", "*S-1-1-0:R"],
                capture_output=True,
                text=True,
                timeout=HANG_GUARD_SECONDS,
                check=False,
            )
            assert changed.returncode == 0, (changed.stdout, changed.stderr)
        else:
            path.chmod(0o640)
        with pytest.raises(TokenSourceError, match="owner validation failed|0400 or 0600"):
            source.read()
    finally:
        if os.name == "nt":
            restored = subprocess.run(
                ["icacls.exe", str(path), "/remove:g", "*S-1-1-0"],
                capture_output=True,
                text=True,
                timeout=HANG_GUARD_SECONDS,
                check=False,
            )
            assert restored.returncode == 0, (restored.stdout, restored.stderr)
        else:
            path.chmod(0o600)
    assert source.read().value == "protected-again"


def test_doctor_accepts_protected_token_and_revalidates_rotation(tmp_path: Path) -> None:
    """Reach the real peer probe after protected reads and refuse malformed replacements."""
    material = write_licence_material(tmp_path, hub_limit=2)
    runtime = prepare_root(tmp_path / "token-doctor")
    try:
        config = config_fixture(runtime, material.licence_path, material.trust_path)
        body = object_map(json.loads(config.read_text()))
        peers = body["peers"]
        assert isinstance(peers, list) and len(peers) == 1
        peer = object_map(peers[0])
        uri = peer["uri"]
        assert isinstance(uri, str)
        token = runtime.root / "peer.token"
        peer["token_file"] = str(token)
        atomic_replace_bytes(config, json.dumps(body).encode(), label="token configuration")
        args = [
            "doctor",
            "--local-id",
            "offline-cli-proof",
            "--state-dir",
            str(runtime.state),
            "--peer",
            "offline-peer=" + uri,
            "--config",
            str(config),
            "--json",
        ]
        for raw in (b"PRIVATE_FIRST_TOKEN\n", b"PRIVATE_ROTATED_TOKEN\r\n"):
            atomic_replace_bytes(token, raw, label="operator token replacement")
            result = runtime.invoke(args, 1)
            report = document(result)
            reported = report["peers"]
            assert isinstance(reported, list) and len(reported) == 1
            finding = object_map(reported[0])
            assert finding["reachable"] is False and finding["error"] == "Peer probe failed."
            assert raw.decode().strip() not in str(result)
        atomic_replace_bytes(token, b"", label="invalid operator token replacement")
        result = runtime.invoke(args, 2)
        assert result["stdout"] == "" and "is empty" in str(result["stderr"])
        atomic_replace_bytes(token, b"PRIVATE_RECOVERED_TOKEN", label="recovered operator token")
        runtime.invoke(args, 1)
        assert len(runtime.calls) == 4
    finally:
        runtime.close()
