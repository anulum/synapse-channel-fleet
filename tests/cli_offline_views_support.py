# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — actual offline operator views
"""Verify advisory observations, atomic dashboard exports and minimized health."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cli_offline_runtime_support import (
    Runtime,
    config_fixture,
    document,
    journal_fixture,
    object_map,
    output,
)
from synapse_fleet.journal_atomic import atomic_replace_bytes


def observed(runtime: Runtime) -> None:
    """Prove real retained observations and refuse invalid exports without data loss."""
    journal = journal_fixture(runtime)
    original = journal.read_events("offline-peer")
    args = ["observed", "--state-dir", str(runtime.state)]
    rendered = output(runtime.invoke(args, 0))
    assert "advisory" in rendered and "offline-task" in rendered
    assert "offline-owner" in rendered and "observed@offline-peer" in rendered
    result = document(runtime.invoke([*args, "--json"], 0))
    tasks = result["tasks"]
    assert isinstance(tasks, list) and len(tasks) == 1
    assert object_map(tasks[0])["claim_hub"] == "offline-peer"
    export = runtime.root / "export" / "dashboard.json"
    flags = ["--export-file", str(export), "--source-id", "offline-proof"]
    runtime.invoke([*args, *flags], 0)
    body = object_map(json.loads(export.read_text()))
    assert body["version"] == 1 and body["advisory"] is True
    assert body["source_id"] == "offline-proof"
    assert object_map(body["snapshot"])["tasks"] == tasks
    original_export = hashlib.sha256(export.read_bytes()).hexdigest()
    for bad in (
        ["--export-file", str(export)],
        ["--source-id", "offline-proof"],
        ["--export-file", str(export), "--source-id", "../invalid"],
        ["--export-file", str(runtime.state / "status.json"), "--source-id", "offline-proof"],
    ):
        runtime.invoke([*args, *bad], 1)
        assert hashlib.sha256(export.read_bytes()).hexdigest() == original_export
    assert journal.read_events("offline-peer") == original


def corrupt_views(runtime: Runtime) -> None:
    """Refuse malformed durable input consistently through all offline view commands."""
    journal_fixture(runtime)
    broken = runtime.state / "journal" / "offline-peer.jsonl"
    atomic_replace_bytes(broken, b"not valid journal JSON\n", label="owned corrupt journal fixture")
    original = broken.read_bytes()
    for command in ("observed", "pools", "health"):
        result = runtime.invoke([command, "--state-dir", str(runtime.state), "--json"], 1)
        assert output(result) == ""
        assert broken.read_bytes() == original


def health(runtime: Runtime, licence: Path, trust: Path) -> None:
    """Prove minimized semantic health and precise configured-readiness refusals."""
    journal_fixture(runtime)
    args = ["health", "--state-dir", str(runtime.state)]
    rendered = output(runtime.invoke(args, 0))
    parsed = document(runtime.invoke([*args, "--json"], 0))
    assert parsed["level"] == "green" and parsed["retained_events"] == 2
    for response in (rendered, json.dumps(parsed)):
        assert "offline-task" not in response and "offline-owner" not in response
    for flags in (["--max-status-age", "1"], ["--credentials-dir", str(runtime.root)]):
        result = runtime.invoke([*args, *flags], 2)
        assert "configured-readiness" in str(result["stderr"])
    cfg = config_fixture(runtime, licence, trust)
    configured = document(runtime.invoke(["health", "--config", str(cfg), "--json"], 1))
    assert configured["expected_peers"] == 1 and not configured["status_present"]
    assert configured["level"] == "red"
    failure = runtime.invoke(["health", "--config", str(runtime.root / "missing.json")], 1)
    assert output(failure) == ""


def pools(runtime: Runtime) -> None:
    """Render explicit advisory pool absence and reject invalid observation ages."""
    journal_fixture(runtime)
    args = ["pools", "--state-dir", str(runtime.state)]
    rendered = output(runtime.invoke(args, 0))
    assert "ADVISORY" in rendered
    parsed = document(runtime.invoke([*args, "--json"], 0))
    assert parsed["candidates"] == [] and parsed["excluded"] == []
    filtered = document(
        runtime.invoke([*args, "--project", "QUALIFICATION", "--capability", "code", "--json"], 0)
    )
    assert object_map(filtered["filters"])["project"] == "QUALIFICATION"
    for age in ("0", "nan"):
        result = runtime.invoke([*args, "--max-age", age], 2)
        assert output(result) == "" and "positive number" in str(result["stderr"])
