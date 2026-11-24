# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — tests for the operator CLI
"""Observed task and claim export through public CLI commands."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest
from synapse_channel.core.persistence import StoredEvent

from cli_legacy_support import (
    TransportState,
    _licence_args,
)
from cli_legacy_support import (
    fake_transport as fake_transport,
)
from synapse_fleet import cli


def test_observed_renders_mirror_after_a_sync(
    tmp_path: Path, fake_transport: TransportState, capsys: pytest.CaptureFixture[str]
) -> None:
    """Render replayed task and claim observations with their originating hub."""
    fake_transport["events"] = [
        StoredEvent(
            seq=1,
            ts=1001.0,
            kind="ledger_task",
            payload={"task_id": "t1", "status": "open", "title": "thing"},
        ),
        StoredEvent(seq=2, ts=1002.0, kind="claim", payload={"task_id": "t1", "owner": "alice"}),
    ]
    state = tmp_path / "state"
    cli.main(
        [
            "sync",
            "run",
            "--state-dir",
            str(state),
            "--local-id",
            "fleet-a",
            "--peer",
            "hub-b=ws://peer:8876",
            *_licence_args(tmp_path),
            "--once",
        ]
    )
    capsys.readouterr()

    assert cli.main(["observed", "--state-dir", str(state)]) == 0
    out = capsys.readouterr().out
    assert "advisory" in out
    assert "claimed_by=alice [observed@hub-b]" in out

    assert cli.main(["observed", "--state-dir", str(state), "--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["tasks"][0]["claim_hub"] == "hub-b"


def test_observed_corrupt_mirror_exits_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refuse malformed journal bytes during observed-state rendering."""
    state = tmp_path / "state"
    for directory in (state, state / "journal", state / "cursor"):
        directory.mkdir(mode=0o700)
        directory.chmod(0o700)
    mirror = state / "journal" / "hub-b.jsonl"
    mirror.write_text("garbage\n")
    mirror.chmod(0o600)
    assert cli.main(["observed", "--state-dir", str(state)]) == 1
    assert "corrupt" in capsys.readouterr().err


def test_observed_refuses_a_state_directory_that_is_not_owner_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Refuse a 0755 state directory on read, and neither tighten it nor add layout to it."""
    state = tmp_path / "state"
    state.mkdir()
    state.chmod(0o755)
    assert cli.main(["observed", "--state-dir", str(state)]) == 1
    assert "directory must be effective-user-owned mode 0700" in capsys.readouterr().err
    assert stat.S_IMODE(state.stat().st_mode) == 0o755
    assert list(state.iterdir()) == []
