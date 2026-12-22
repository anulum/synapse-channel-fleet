# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — real-file replay of the cross-hub audit-equality ceremony
"""Run the shipped source, mirror, and offline phases through real CLIs."""

from __future__ import annotations

import json
import stat
import subprocess
import sys
from pathlib import Path

from synapse_channel.core.journal import EventKind
from synapse_channel.core.persistence import EventStore
from synapse_channel.core.receipt_signing import generate_receipt_signing_key

from hang_guard import HANG_GUARD_SECONDS
from synapse_fleet.journal_audit_files import (
    MIRROR_RECEIPT_KIND,
    SOURCE_RECEIPT_KIND,
)
from synapse_fleet.peer_journal import PeerJournal

_ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = _ROOT / "demos" / "cross-hub" / "audit_equality.sh"
_FLEET_BIN = Path(sys.executable).with_name("synapse-fleet")


def _run(phase: str, *args: str) -> subprocess.CompletedProcess[str]:
    """Run one shipped demo phase with the current isolated environment."""
    return subprocess.run(
        [
            "bash",
            str(_SCRIPT),
            phase,
            *args,
            "--fleet-bin",
            str(_FLEET_BIN),
            "--python-bin",
            sys.executable,
        ],
        cwd=_ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )


def _append(store: EventStore, status: str) -> None:
    """Append one durable, production-shaped task transition."""
    store.append(
        EventKind.TASK_UPDATE,
        {"task_id": "CROSS-HUB", "status": status},
        durable=True,
    )


def test_three_phase_script_proves_a_prefix_and_refuses_tampering(tmp_path: Path) -> None:
    db_path = tmp_path / "hub.db"
    store = EventStore(db_path)
    _append(store, "open")
    _append(store, "running")
    initial_events = store.read_since(0)

    state = tmp_path / "state"
    journal = PeerJournal(state)
    journal.append_events("hub-a", initial_events)

    source_key = tmp_path / "source.key"
    mirror_key = tmp_path / "mirror.key"
    source_public = generate_receipt_signing_key(source_key)
    mirror_public = generate_receipt_signing_key(mirror_key)
    source_receipt = tmp_path / "source-receipt.json"
    mirror_receipt = tmp_path / "mirror-receipt.json"
    verdict = tmp_path / "offline-verdict.json"

    source = _run(
        "source",
        "--db",
        str(db_path),
        "--source-id",
        "hub-a",
        "--signing-key",
        str(source_key),
        "--out",
        str(source_receipt),
    )
    assert source.returncode == 0, source.stderr
    assert "signed source receipt" in source.stdout
    source_document = json.loads(source_receipt.read_text(encoding="utf-8"))
    assert source_document["receipt_kind"] == SOURCE_RECEIPT_KIND
    assert source_document["verification"]["merkle"]["tree_size"] == 2

    tampered_source = json.loads(source_receipt.read_text(encoding="utf-8"))
    tampered_source["verification"]["merkle"]["root"] = "0" * 64
    source_receipt.write_text(json.dumps(tampered_source), encoding="utf-8")
    refused_mirror_path = tmp_path / "refused-mirror.json"
    refused_mirror = _run(
        "mirror",
        "--source-receipt",
        str(source_receipt),
        "--source-key",
        str(source_key) + ".pub",
        "--state-dir",
        str(state),
        "--peer",
        "hub-a",
        "--signing-key",
        str(mirror_key),
        "--out",
        str(refused_mirror_path),
    )
    assert refused_mirror.returncode == 1
    assert "source receipt signature refused" in refused_mirror.stderr
    assert not refused_mirror_path.exists()
    source_receipt.write_text(json.dumps(source_document), encoding="utf-8")

    # Both logs may grow after the source receipt. The mirror phase deliberately
    # commits only the signed source last_seq, so append-only growth is harmless.
    _append(store, "done")
    extra = store.read_since(2)
    store.close()
    journal.append_events("hub-a", extra)

    mirror = _run(
        "mirror",
        "--source-receipt",
        str(source_receipt),
        "--source-key",
        str(source_key) + ".pub",
        "--state-dir",
        str(state),
        "--peer",
        "hub-a",
        "--signing-key",
        str(mirror_key),
        "--out",
        str(mirror_receipt),
    )
    assert mirror.returncode == 0, mirror.stderr
    assert "signed mirror receipt" in mirror.stdout
    mirror_document = json.loads(mirror_receipt.read_text(encoding="utf-8"))
    assert mirror_document["receipt_kind"] == MIRROR_RECEIPT_KIND
    assert mirror_document["verification"]["merkle"]["tree_size"] == 2
    assert mirror_document["comparison"]["matches_expected"] is True

    offline = _run(
        "offline",
        "--source-receipt",
        str(source_receipt),
        "--mirror-receipt",
        str(mirror_receipt),
        "--source-key",
        str(source_key) + ".pub",
        "--mirror-key",
        str(mirror_key) + ".pub",
        "--out",
        str(verdict),
    )
    assert offline.returncode == 0, offline.stderr
    assert "offline equality verified" in offline.stdout
    equality = json.loads(verdict.read_text(encoding="utf-8"))
    assert equality["status"] == "verified"
    assert equality["tree_size"] == 2
    assert equality["source"]["key_id"] == source_public.key_id
    assert equality["mirror"]["key_id"] == mirror_public.key_id
    assert source_public.key_id != mirror_public.key_id
    for path in (source_receipt, mirror_receipt, verdict):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    tampered = json.loads(mirror_receipt.read_text(encoding="utf-8"))
    tampered["verification"]["merkle"]["root"] = "0" * 64
    mirror_receipt.write_text(json.dumps(tampered), encoding="utf-8")
    refused_path = tmp_path / "refused.json"
    refused = _run(
        "offline",
        "--source-receipt",
        str(source_receipt),
        "--mirror-receipt",
        str(mirror_receipt),
        "--source-key",
        str(source_key) + ".pub",
        "--mirror-key",
        str(mirror_key) + ".pub",
        "--out",
        str(refused_path),
    )
    assert refused.returncode == 1
    assert "mirror receipt signature refused" in refused.stderr
    assert not refused_path.exists()


def test_script_usage_and_output_path_guards_fail_before_writing(tmp_path: Path) -> None:
    help_result = subprocess.run(
        ["bash", str(_SCRIPT), "--help"],
        cwd=_ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert help_result.returncode == 0
    assert "audit_equality.sh offline" in help_result.stdout

    unknown = subprocess.run(
        ["bash", str(_SCRIPT), "unknown"],
        cwd=_ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert unknown.returncode == 2
    assert "unknown phase" in unknown.stderr

    db_path = tmp_path / "hub.db"
    EventStore(db_path).close()
    key_path = tmp_path / "source.key"
    generate_receipt_signing_key(key_path)
    protected = tmp_path / "protected.json"
    protected.write_text("preserve", encoding="utf-8")
    output = tmp_path / "output.json"
    output.symlink_to(protected)
    refused = _run(
        "source",
        "--db",
        str(db_path),
        "--source-id",
        "hub-a",
        "--signing-key",
        str(key_path),
        "--out",
        str(output),
    )
    assert refused.returncode == 2
    assert "refusing symlink output" in refused.stderr
    assert protected.read_text(encoding="utf-8") == "preserve"

    directory_output = tmp_path / "directory-output"
    directory_output.mkdir()
    refused_directory = _run(
        "source",
        "--db",
        str(db_path),
        "--source-id",
        "hub-a",
        "--signing-key",
        str(key_path),
        "--out",
        str(directory_output),
    )
    assert refused_directory.returncode == 2
    assert "output must be absent or a regular file" in refused_directory.stderr
    assert not any(directory_output.iterdir())
