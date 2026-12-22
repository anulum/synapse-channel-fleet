# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — signed licence admission through portable input custody
"""Exercise signed admission and real file refusals through the API and CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from synapse_channel.core.secure_path import apply_owner_only_file

import synapse_fleet.licence_gate as licence_gate
from hang_guard import HANG_GUARD_SECONDS
from licence_test_support import LicenceMaterial, write_licence_material
from synapse_fleet.licence_gate import LicenceError, verify_licence


def _material(directory: Path, *, hub_limit: int = 2) -> LicenceMaterial:
    material = write_licence_material(directory, hub_limit=hub_limit)
    for path in (material.licence_path, material.trust_path):
        apply_owner_only_file(path)
    return material


def _portable_route(monkeypatch: pytest.MonkeyPatch) -> None:
    # Linux also exercises the portable reader's licence wiring on real files.
    # Native Windows runs use the actual platform and NT handle/DACL checks.
    if os.name != "nt":
        monkeypatch.setattr(licence_gate, "os", SimpleNamespace(name="nt"))


def _config(material: LicenceMaterial, *, missing_token: bool = False) -> Path:
    directory = material.licence_path.parent
    peer: dict[str, object] = {
        "id": "peer",
        "uri": "ws://127.0.0.1:1",
        "interval": 0.1,
        "limit": 10,
    }
    if missing_token:
        peer["token_file"] = str(directory / "missing-peer.token")
    path = directory / "fleet.json"
    path.write_text(
        json.dumps(
            {
                "version": 2,
                "local_id": "fleet-portable-licence",
                "state_dir": str(directory / "state"),
                "licence_file": str(material.licence_path),
                "licence_trust_store": str(material.trust_path),
                "scheduler": {
                    "max_concurrency": 1,
                    "max_pages": 2,
                    "max_events": 100,
                    "max_peer_seconds": 1.0,
                },
                "peers": [peer],
            }
        ),
        encoding="utf-8",
    )
    return path


def _validate(config: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-c",
            "from synapse_fleet.cli import main; raise SystemExit(main())",
            "config",
            "validate",
            str(config),
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )


def _assert_refusal(result: subprocess.CompletedProcess[str], label: str) -> None:
    assert result.returncode == 2, (result.stdout, result.stderr)
    assert label in result.stderr
    assert "Traceback" not in result.stderr
    assert "licensee-test" not in result.stdout + result.stderr
    assert "missing-peer.token" not in result.stderr


def test_valid_signed_licence_and_public_config_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    material = _material(tmp_path)
    _portable_route(monkeypatch)

    scope = verify_licence(material.licence_path, material.trust_path, required_hubs=2)
    result = _validate(_config(material))

    assert scope.hub_limit == 2
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    assert "licensee-test" not in result.stdout
    assert not (tmp_path / "state").exists()


@pytest.mark.parametrize("target", ["licence", "trust"])
def test_loose_permissions_refuse_before_peer_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    material = _material(tmp_path)
    path = material.licence_path if target == "licence" else material.trust_path
    if os.name == "nt":
        subprocess.run(
            ["icacls", str(path), "/grant", "*S-1-1-0:(R)"],
            capture_output=True,
            timeout=HANG_GUARD_SECONDS,
            check=True,
        )
    else:
        path.chmod(0o666)
    _portable_route(monkeypatch)
    label = "licence file" if target == "licence" else "licence trust store"

    with pytest.raises(LicenceError, match=label):
        verify_licence(material.licence_path, material.trust_path, required_hubs=2)
    _assert_refusal(_validate(_config(material, missing_token=True)), label)


@pytest.mark.parametrize("target", ["licence", "trust"])
def test_symlink_inputs_refuse_before_peer_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    material = _material(tmp_path)
    path = material.licence_path if target == "licence" else material.trust_path
    original = path.with_suffix(".original")
    path.rename(original)
    path.symlink_to(original)
    _portable_route(monkeypatch)
    label = "licence file" if target == "licence" else "licence trust store"

    with pytest.raises(LicenceError, match=label):
        verify_licence(material.licence_path, material.trust_path, required_hubs=2)
    _assert_refusal(_validate(_config(material, missing_token=True)), label)


@pytest.mark.parametrize("damage", ["missing", "empty", "oversized"])
def test_unavailable_or_unbounded_licence_inputs_refuse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, damage: str
) -> None:
    material = _material(tmp_path)
    if damage == "missing":
        material.licence_path.unlink()
    else:
        payload = b"" if damage == "empty" else b"x" * 262_145
        material.licence_path.write_bytes(payload)
    _portable_route(monkeypatch)

    with pytest.raises(LicenceError, match="licence file"):
        verify_licence(material.licence_path, material.trust_path, required_hubs=2)
    _assert_refusal(_validate(_config(material, missing_token=True)), "licence file")


@pytest.mark.parametrize("damage", ["signature", "scope"])
def test_portable_custody_preserves_signature_and_hub_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, damage: str
) -> None:
    material = _material(tmp_path, hub_limit=1 if damage == "scope" else 2)
    if damage == "signature":
        altered = {**material.document, "hub_limit": 99}
        material.licence_path.write_text(json.dumps(altered), encoding="utf-8")
    _portable_route(monkeypatch)
    diagnostic = "signature does not verify" if damage == "signature" else "hub limit"

    with pytest.raises(LicenceError, match=diagnostic):
        verify_licence(material.licence_path, material.trust_path, required_hubs=2)
    _assert_refusal(_validate(_config(material, missing_token=True)), "licence")
