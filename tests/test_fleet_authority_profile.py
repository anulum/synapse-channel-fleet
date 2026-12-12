# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
"""A restored older snapshot cannot act as authority again."""

from __future__ import annotations

import json
from typing import cast

import pytest

from runtime_type_support import raises_for_invalid_argument
from synapse_fleet.authority_profile import (
    decide_authority,
    decision_to_json,
    render_decision,
)
from synapse_fleet.cli import main


def test_restored_backup_cannot_decide() -> None:
    """An older snapshot epoch loses to the fence kept outside the backup."""
    decision = decide_authority("claim", snapshot_epoch=3, fence_epoch=4)
    assert not decision.may_decide
    assert decision.reason == "restored_backup"
    rendered = render_decision(decision)
    payload = decision_to_json(decision)
    assert "refused (restored_backup)" in rendered
    assert payload["may_decide"] is False
    assert payload["deciding_node"] == "owner_hub"
    assert payload["partition"] == "stop"
    assert payload["offline_allowed"] is False


def test_current_epoch_follows_the_written_profile() -> None:
    """Equal epochs apply stop, local continuation, operator, and offline rules."""
    current = decide_authority("release", snapshot_epoch=5, fence_epoch=5)
    assert current.may_decide and current.reason == "current_epoch"
    stopped = decide_authority("claim", snapshot_epoch=5, fence_epoch=5, partitioned=True)
    assert stopped.reason == "partition_stop"
    local = decide_authority(
        "journal_verify",
        snapshot_epoch=5,
        fence_epoch=5,
        partitioned=True,
        offline=True,
    )
    assert local.may_decide
    assert local.deciding_node == "local_node"
    assert "may decide" in render_decision(local)
    operator = decide_authority("spend_reserve", snapshot_epoch=5, fence_epoch=5, partitioned=True)
    assert operator.reason == "operator_required"
    offline = decide_authority("spend_reserve", snapshot_epoch=5, fence_epoch=5, offline=True)
    assert offline.reason == "offline_refused"


def test_unissued_epoch_and_bad_inputs_are_refused() -> None:
    """A snapshot ahead of the fence, and inputs outside the written set, fail."""
    ahead = decide_authority("claim", snapshot_epoch=6, fence_epoch=5)
    assert ahead.reason == "unissued_epoch"
    with pytest.raises(ValueError, match="unknown authority profile"):
        decide_authority("chat", snapshot_epoch=1, fence_epoch=1)
    with pytest.raises(ValueError, match="snapshot_epoch"):
        decide_authority("claim", snapshot_epoch=-1, fence_epoch=1)
    with raises_for_invalid_argument(ValueError, match="booleans", untyped=True):
        decide_authority(
            "claim",
            snapshot_epoch=1,
            fence_epoch=1,
            partitioned=cast(bool, "yes"),
        )


def test_journal_authority_command_refuses_a_restored_backup(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The fleet CLI exercises the same fence as the library."""
    refused = main(
        [
            "journal",
            "authority",
            "--operation",
            "claim",
            "--snapshot-epoch",
            "3",
            "--fence-epoch",
            "4",
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert refused == 1
    assert payload["reason"] == "restored_backup"
    allowed = main(
        [
            "journal",
            "authority",
            "--operation",
            "journal_verify",
            "--snapshot-epoch",
            "4",
            "--fence-epoch",
            "4",
        ]
    )
    text = capsys.readouterr().out
    assert allowed == 0
    assert "may decide (current_epoch)" in text
    broken = main(
        [
            "journal",
            "authority",
            "--operation",
            "missing",
            "--snapshot-epoch",
            "1",
            "--fence-epoch",
            "1",
        ]
    )
    assert broken == 2
    assert "unknown authority profile" in capsys.readouterr().out
