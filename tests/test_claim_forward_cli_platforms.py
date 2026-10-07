# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — registered claim-forward status workflow
"""Exercise actual forward counters and safe corrupt-state diagnostics on each OS."""

from __future__ import annotations

from pathlib import Path

from cli_offline_runtime_support import document, output, prepare_root
from synapse_fleet.claim_forward_status import read_forward_status, record_forward_metrics
from synapse_fleet.journal_atomic import atomic_replace_bytes


def test_registered_forward_status_tracks_real_commits_and_corruption(tmp_path: Path) -> None:
    """Read cold, accumulated, corrupt and restored counters through the installed CLI."""
    runtime = prepare_root(tmp_path / "forward-status")
    try:
        args = ["forward", "status", "--state-dir", str(runtime.state)]
        cold = runtime.invoke([*args, "--json"], 1)
        assert output(cold) == "" and "no claim-forward status yet" in str(cold["stderr"])
        delta = {
            "forwarded": 2,
            "granted": 1,
            "denied": 1,
            "failed": 0,
            "retries": 1,
            "deduplicated": 0,
        }
        record_forward_metrics(runtime.state, delta)
        first = document(runtime.invoke([*args, "--json"], 0))
        assert first == read_forward_status(runtime.state) and first["counters"] == delta
        record_forward_metrics(runtime.state, delta)
        combined = document(runtime.invoke([*args, "--json"], 0))
        assert combined["counters"] == {key: value * 2 for key, value in delta.items()}
        text = output(runtime.invoke(args, 0))
        assert "forwarded=4" in text and "granted=2" in text and "retries=2" in text
        path = runtime.state / "claim-forward-status.json"
        original = path.read_bytes()
        atomic_replace_bytes(path, b"invalid owned status\n", label="owned malformed status")
        refused = runtime.invoke([*args, "--json"], 2)
        assert output(refused) == "" and "error:" in str(refused["stderr"])
        atomic_replace_bytes(path, original, label="restored owned forward status")
        assert document(runtime.invoke([*args, "--json"], 0)) == combined
        assert len(runtime.calls) == 6
    finally:
        runtime.close()
