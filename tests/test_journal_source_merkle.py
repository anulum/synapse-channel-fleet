# SPDX-License-Identifier: LicenseRef-SYNAPSE-Enterprise
# Proprietary — not open source; licensed per signed agreement only
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE Fleet — authenticated source database and receipt Merkle boundaries
"""Exercise source commitment creation and authenticated mirror prefixing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from synapse_channel.core.journal import EventKind
from synapse_channel.core.merkle import build_root, root_to_json
from synapse_channel.core.persistence import EventStore
from synapse_channel.core.receipt_signing import (
    check_receipt_merkle_signature,
    generate_receipt_signing_key,
)

from journal_test_support import event
from synapse_fleet import cli
from synapse_fleet.journal_audit_files import SOURCE_RECEIPT_KIND
from synapse_fleet.journal_audit_signing import build_signed_source_receipt
from synapse_fleet.peer_journal import PeerJournal


def _mirror_command(state: Path, *extra: str) -> int:
    return cli.main(
        [
            "journal",
            "merkle",
            "--state-dir",
            str(state),
            "--peer",
            "hub-b",
            *extra,
        ]
    )


def test_authenticated_source_receipt_drives_the_mirror_prefix(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state = tmp_path / "state"
    events = [event(1), event(2), event(3)]
    PeerJournal(state).append_events("hub-b", events)
    source_private = tmp_path / "source.key"
    source_public = generate_receipt_signing_key(source_private)
    source_receipt = tmp_path / "source.json"
    source_receipt.write_text(
        json.dumps(
            build_signed_source_receipt(
                source_id="hub-b",
                root=build_root(events[:2]),
                signing_key_path=source_private,
            )
        ),
        encoding="utf-8",
    )
    mirror_private = tmp_path / "mirror.key"
    generate_receipt_signing_key(mirror_private)

    assert (
        _mirror_command(
            state,
            "--source-receipt",
            str(source_receipt),
            "--source-key",
            str(source_private) + ".pub",
            "--signing-key",
            str(mirror_private),
            "--json",
        )
        == 0
    )
    captured = capsys.readouterr()
    receipt = json.loads(captured.out)
    assert receipt["verification"]["merkle"] == root_to_json(build_root(events, through_seq=2))
    assert receipt["comparison"]["matches_expected"] is True
    assert source_public.key_id != receipt["verification"]["merkle_signature"]["key_id"]
    assert "root matches" in captured.err


def test_source_receipt_mode_refuses_partial_conflicting_or_tampered_input(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state = tmp_path / "state"
    events = [event(1)]
    PeerJournal(state).append_events("hub-b", events)
    source_private = tmp_path / "source.key"
    generate_receipt_signing_key(source_private)
    source_receipt = tmp_path / "source.json"
    document = build_signed_source_receipt(
        source_id="hub-a",
        root=build_root(events),
        signing_key_path=source_private,
    )
    source_receipt.write_text(json.dumps(document), encoding="utf-8")

    assert (
        _mirror_command(
            state,
            "--source-receipt",
            str(source_receipt),
            "--source-key",
            str(source_private) + ".pub",
            "--json",
        )
        == 1
    )
    assert "source receipt source_id and selected mirror peer must match" in capsys.readouterr().err

    assert _mirror_command(state, "--source-receipt", str(source_receipt), "--json") == 1
    assert "must be supplied together" in capsys.readouterr().err

    assert (
        _mirror_command(
            state,
            "--source-key",
            str(source_private) + ".pub",
            "--json",
        )
        == 1
    )
    assert "must be supplied together" in capsys.readouterr().err

    assert (
        _mirror_command(
            state,
            "--source-receipt",
            str(source_receipt),
            "--source-key",
            str(source_private) + ".pub",
            "--expect",
            build_root(events).root,
            "--json",
        )
        == 1
    )
    assert "cannot be combined" in capsys.readouterr().err

    verification = document["verification"]
    assert isinstance(verification, dict)
    merkle = verification["merkle"]
    assert isinstance(merkle, dict)
    merkle["root"] = "0" * 64
    source_receipt.write_text(json.dumps(document), encoding="utf-8")
    assert (
        _mirror_command(
            state,
            "--source-receipt",
            str(source_receipt),
            "--source-key",
            str(source_private) + ".pub",
            "--json",
        )
        == 1
    )
    assert "source receipt signature refused" in capsys.readouterr().err


def test_source_database_receipt_is_signed_with_the_core_envelope(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "hub.db"
    store = EventStore(db_path)
    store.append(EventKind.TASK_UPDATE, {"task_id": "CROSS-HUB", "status": "open"}, durable=True)
    store.append(EventKind.CHAT, {"payload": "audit"}, durable=True)
    store.close()
    key_path = tmp_path / "source.key"
    public_key = generate_receipt_signing_key(key_path)

    assert (
        cli.main(
            [
                "journal",
                "source-merkle",
                "--db",
                str(db_path),
                "--source-id",
                "hub-a",
                "--signing-key",
                str(key_path),
                "--json",
            ]
        )
        == 0
    )
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["receipt_kind"] == SOURCE_RECEIPT_KIND
    assert receipt["source_id"] == "hub-a"
    assert receipt["verification"]["merkle"]["tree_size"] == 2
    check = check_receipt_merkle_signature(
        receipt,
        trusted_keys={public_key.key_id: public_key.public_key},
    )
    assert check.status == "pass"


def test_source_database_receipt_refuses_bad_boundaries(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key_path = tmp_path / "source.key"
    generate_receipt_signing_key(key_path)
    base = [
        "journal",
        "source-merkle",
        "--db",
        str(tmp_path / "missing.db"),
        "--source-id",
        "hub-a",
        "--signing-key",
        str(key_path),
    ]

    assert cli.main(base) == 1
    assert "requires --json" in capsys.readouterr().err

    assert cli.main([*base, "--through", "-1", "--json"]) == 1
    assert "--through must be a non-negative sequence" in capsys.readouterr().err

    assert cli.main([*base, "--json"]) == 1
    assert "source Merkle root unavailable" in capsys.readouterr().err
