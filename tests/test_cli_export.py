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
    (state / "journal").mkdir(parents=True)
    mirror = state / "journal" / "hub-b.jsonl"
    mirror.write_text("garbage\n")
    mirror.chmod(0o600)
    (state / "cursor").mkdir()
    assert cli.main(["observed", "--state-dir", str(state)]) == 1
    assert "corrupt" in capsys.readouterr().err
