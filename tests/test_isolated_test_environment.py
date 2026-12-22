# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — spawned test hubs and clients never see the developer's Synapse settings
"""A spawned test process gets its own home and none of the parent's Synapse variables."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from hang_guard import HANG_GUARD_SECONDS
from otel_test_support import isolated_environment

SENTINELS = {
    "SYN_HOME": "/developer/synapse",
    "SYN_IDENTITY": "PROJ/developer-seat",
    "SYN_PROJECT": "PROJ",
    "SYNAPSE_TOKEN": "developer-secret-token",
}


def _child_view(environment: dict[str, str]) -> dict[str, str | None]:
    """Report, from inside a real child process, what it inherited."""
    names = [*SENTINELS, "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME"]
    script = (
        "import json, os, sys; "
        "print(json.dumps({name: os.environ.get(name) for name in sys.argv[1:]}))"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script, *names],
        env=environment,
        check=True,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    view: dict[str, str | None] = json.loads(completed.stdout)
    return view


def test_spawned_process_ignores_the_parents_synapse_variables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Home, token and ambient seat identity of the developer never reach the child."""
    for name, value in SENTINELS.items():
        monkeypatch.setenv(name, value)
    home = tmp_path / "hub-home"
    view = _child_view(isolated_environment(home))
    assert {name: view[name] for name in SENTINELS} == dict.fromkeys(SENTINELS)
    resolved = str(home.resolve())
    assert view["HOME"] == resolved
    assert str(view["XDG_CONFIG_HOME"]).startswith(resolved)
    assert str(view["XDG_DATA_HOME"]).startswith(resolved)


def test_no_home_keeps_the_inherited_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Callers that pass no home deliberately keep the parent's environment."""
    monkeypatch.setenv("SYN_HOME", SENTINELS["SYN_HOME"])
    assert isolated_environment(None)["SYN_HOME"] == SENTINELS["SYN_HOME"]
