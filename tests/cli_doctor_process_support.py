# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real offline operator workflow process
"""Check real doctor input binding and safe unavailable-peer reports."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from cli_offline_runtime_support import (
    Runtime,
    config_fixture,
    document,
    journal_fixture,
    object_map,
    output,
    prepare_root,
    receipt,
)
from synapse_fleet.journal_atomic import atomic_replace_bytes


def coordinates(runtime: Runtime, config: Path) -> list[str]:
    """Bind the actual diagnostic peer to the owned reserved endpoint."""
    body = object_map(json.loads(config.read_text()))
    peers = body["peers"]
    assert isinstance(peers, list) and len(peers) == 1
    uri = object_map(peers[0])["uri"]
    assert isinstance(uri, str)
    return [
        "doctor",
        "--local-id",
        "offline-cli-proof",
        "--state-dir",
        str(runtime.state),
        "--peer",
        "offline-peer=" + uri,
    ]


def bindings(runtime: Runtime, config: Path) -> None:
    """Refuse unpaired authority, duplicate peers and invalid numerical limits."""
    base = coordinates(runtime, config)
    peer = base[-1]
    cases = [
        (["--credentials-dir", str(runtime.root)], "requires --config"),
        (["--trust-config", str(runtime.root / "absent-trust")], "must be used together"),
        (["--federation-store", str(runtime.root / "absent-store")], "must be used together"),
        (["--peer", peer], "duplicate id"),
        (["--config", str(runtime.root / "absent-config")], "error:"),
        (["--max-clock-skew", "nan"], "maximum clock skew"),
        (["--max-forward-backlog-age", "nan"], "maximum forward backlog age"),
        (["--max-status-age", "-1"], "maximum status age"),
    ]
    for args, expected in cases:
        result = runtime.invoke([*base, *args, "--json"], 2)
        assert output(result) == "" and expected in str(result["stderr"])


def mismatches(runtime: Runtime, config: Path) -> None:
    """Refuse coordinates that disagree with the configured credential authority."""
    base = coordinates(runtime, config)
    for index, replacement, expected in [
        (2, "different-local", "local_id disagrees"),
        (4, str(runtime.root / "different-state"), "state_dir disagrees"),
        (6, "absent-peer=" + base[6].split("=", 1)[1], "absent from --config"),
        (6, "offline-peer=ws://127.0.0.1:1", "URI disagrees"),
    ]:
        args = list(base)
        args[index] = replacement
        result = runtime.invoke([*args, "--config", str(config), "--json"], 2)
        assert output(result) == "" and expected in str(result["stderr"])


def safe_report(runtime: Runtime, args: list[str]) -> dict[str, object]:
    """Require an unreachable peer with a fixed caller-safe failure sentence."""
    result = runtime.invoke([*args, "--json"], 1)
    report = document(result)
    assert report["healthy"] is False
    peers = report["peers"]
    assert isinstance(peers, list) and len(peers) == 1
    peer = object_map(peers[0])
    assert peer["reachable"] is False and peer["error"] == "Peer probe failed."
    raw = output(result)
    assert all(marker not in raw for marker in ("Errno", "MultiHubFetchError", "Traceback"))
    return peer


def diagnostics(runtime: Runtime, config: Path) -> None:
    """Preserve JSON, text, TLS and corrupt-state findings without runtime exception text."""
    journal_fixture(runtime)
    base = coordinates(runtime, config)
    peer = safe_report(runtime, base)
    assert peer["cursor"] == 2 and peer["journal_ok"] is True
    result = runtime.invoke(base, 1)
    assert "UNREACHABLE" in output(result) and "local_id: offline-cli-proof" in output(result)
    safe_report(runtime, [*base, "--config", str(config)])
    tls = list(base)
    tls[-1] = tls[-1].replace("ws://", "wss://")
    peer = safe_report(runtime, tls)
    tls_warnings = peer["warnings"]
    assert isinstance(tls_warnings, list) and "system-CA tls probe failed" in tls_warnings
    assert peer["tls_not_after"] is None
    body = object_map(json.loads(config.read_text()))
    configured_peers = body["peers"]
    assert isinstance(configured_peers, list) and len(configured_peers) == 1
    object_map(configured_peers[0])["health"] = {}
    atomic_replace_bytes(config, json.dumps(body).encode(), label="owned doctor health probe")
    peer = safe_report(runtime, [*base, "--config", str(config)])
    assert peer["forward_backlog_state"] == "failed"
    backlog_warnings = peer["warnings"]
    assert isinstance(backlog_warnings, list) and "forward backlog unavailable" in backlog_warnings
    path = runtime.state / "journal" / "offline-peer.jsonl"
    atomic_replace_bytes(path, b"invalid journal\n", label="owned corrupt doctor fixture")
    peer = safe_report(runtime, base)
    mirror_warnings = peer["warnings"]
    assert isinstance(mirror_warnings, list) and "local mirror corrupt" in mirror_warnings
    assert peer["journal_ok"] is False
    status = runtime.state / "status.json"
    atomic_replace_bytes(
        status,
        json.dumps(
            {"local_id": "offline-cli-proof", "written_at": "invalid", "peers": []}
        ).encode(),
        label="owned invalid doctor status",
    )
    result = runtime.invoke([*base, "--json"], 1)
    assert output(result) == "" and "finite written_at" in str(result["stderr"])


def main() -> None:
    """Run one finite real CLI workflow and retain every original command receipt."""
    parser = argparse.ArgumentParser()
    for name in ("root", "licence", "trust"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument(
        "--phase", choices=("bindings", "coordinates", "diagnostics"), required=True
    )
    args = parser.parse_args()
    runtime = prepare_root(Path(args.root))
    try:
        config = config_fixture(runtime, Path(args.licence), Path(args.trust))
        if args.phase == "bindings":
            bindings(runtime, config)
        elif args.phase == "coordinates":
            mismatches(runtime, config)
        else:
            diagnostics(runtime, config)
        proof: dict[str, object] = {
            "os": os.name,
            "phase": args.phase,
            "actual_probe_pid": os.getpid(),
            "actual_cli_commands": runtime.calls,
            "standing_services_changed": False,
            "hubs_started": 0,
        }
        receipt(runtime.root / "installed-doctor-proof.json", proof)
        print(json.dumps(proof))
    finally:
        runtime.close()


if __name__ == "__main__":
    main()
