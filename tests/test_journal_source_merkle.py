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
from synapse_channel.core.merkle import build_root, root_to_json, run_root
from synapse_channel.core.persistence import EventStore, StoredEvent
from synapse_channel.core.receipt_signing import (
    check_receipt_merkle_signature,
    generate_receipt_signing_key,
    load_receipt_signing_key,
    sign_merkle_commitment,
)
from synapse_channel.core.state_models import TaskClaim

from journal_test_support import event
from synapse_fleet import cli
from synapse_fleet.journal_audit_files import (
    LEGACY_AUDIT_RECEIPT_SCHEMA_VERSION,
    SOURCE_RECEIPT_KIND,
)
from synapse_fleet.journal_audit_signing import build_signed_source_receipt
from synapse_fleet.journal_merkle import public_view_source_root
from synapse_fleet.journal_public_view import MIRROR_VIEW, viewed_events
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
                root=build_root(viewed_events(events[:2])),
                view=MIRROR_VIEW,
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
    assert receipt["verification"]["merkle"] == {
        **root_to_json(build_root(viewed_events(events), through_seq=2)),
        "view": MIRROR_VIEW,
    }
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
        view=MIRROR_VIEW,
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
    assert receipt["verification"]["merkle"]["view"] == MIRROR_VIEW
    assert receipt["verification"]["merkle"]["root"] == public_view_source_root(db_path).root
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


def _raw_source_receipt(
    events: list[StoredEvent], key_path: Path, *, legacy_fleet: bool
) -> dict[str, object]:
    """Return a signed source receipt that names no view: legacy Fleet or Core shaped."""
    merkle = root_to_json(build_root(events))
    receipt: dict[str, object] = {
        "verification": {
            "merkle": merkle,
            "merkle_signature": sign_merkle_commitment(
                merkle, key=load_receipt_signing_key(key_path)
            ),
        },
    }
    if legacy_fleet:
        receipt.update(
            schema_version=LEGACY_AUDIT_RECEIPT_SCHEMA_VERSION,
            receipt_kind=SOURCE_RECEIPT_KIND,
            source_id="hub-b",
        )
    return receipt


@pytest.mark.parametrize("legacy_fleet", [True, False], ids=["legacy-fleet", "core-release"])
def test_a_raw_source_receipt_is_refused_before_the_mirror_is_committed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    legacy_fleet: bool,
) -> None:
    """A source root over the raw journal cannot gate a mirror that commits the view."""
    state = tmp_path / "state"
    events = [
        event(1, payload={"task_id": "T1", "status": "open"}),
        event(2, payload={"task_id": "T1", "status": "done"}),
    ]
    PeerJournal(state).append_events("hub-b", events)
    source_private = tmp_path / "source.key"
    generate_receipt_signing_key(source_private)
    source_receipt = tmp_path / "source.json"
    # These rows are unchanged by the view, so the roots are equal: only the view
    # name refuses.
    assert build_root(events).root == build_root(viewed_events(events)).root
    source_receipt.write_text(
        json.dumps(_raw_source_receipt(events, source_private, legacy_fleet=legacy_fleet)),
        encoding="utf-8",
    )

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
    captured = capsys.readouterr()
    assert captured.out == ""
    assert (
        "source receipt commits the raw journal, but a Fleet mirror commits "
        "'public-v2', 'public-v3'" in captured.err
    )


def _unprojected_store(path: Path) -> None:
    """Write a hub store whose every row the public view leaves unchanged."""
    store = EventStore(path)
    store.append(EventKind.LEDGER_TASK, {"task_id": "T1", "title": "audit"}, durable=True)
    store.append(EventKind.TASK_UPDATE, {"task_id": "T1", "status": "open"}, durable=True)
    store.append(
        EventKind.OPERATION_DECLARED,
        {"operation_id": "op-1", "scope": "fleet", "task_id": "T1"},
        durable=True,
    )
    store.append(EventKind.TASK_UPDATE, {"task_id": "T1", "status": "done"}, durable=True)
    store.close()


@pytest.mark.parametrize("through_seq", [None, 2, 4, 9])
def test_the_viewed_source_root_is_cores_run_root_when_the_view_changes_nothing(
    tmp_path: Path, through_seq: int | None
) -> None:
    """Pin the leaf rule: with nothing to project, the viewed root is Core's own root."""
    db_path = tmp_path / "hub.db"
    _unprojected_store(db_path)

    assert public_view_source_root(db_path, through_seq=through_seq) == run_root(
        db_path, through_seq=through_seq
    )


def test_the_viewed_source_root_commits_the_view_of_private_and_withheld_rows(
    tmp_path: Path,
) -> None:
    """A store with private accounting and a withheld kind commits only the served view."""
    db_path = tmp_path / "hub.db"
    store = EventStore(db_path)
    claim = TaskClaim(
        task_id="T1",
        owner="agent-a",
        note="",
        claimed_at=1000.0,
        lease_expires_at=1600.0,
        quota_principal="principal-a",
        via_peer="hub-z",
    )
    store.append(EventKind.CLAIM, claim.as_persisted_dict(), durable=True)
    store.append(EventKind.CHAT, {"payload": "private words"}, durable=True)
    rows = store.read_since(0)
    store.close()

    viewed_root = public_view_source_root(db_path)
    assert viewed_root == build_root(viewed_events(rows))
    assert viewed_root != run_root(db_path)


def test_the_viewed_source_root_refuses_a_missing_store(tmp_path: Path) -> None:
    """Core's read-only reader refuses a missing store, and nothing is created."""
    missing = tmp_path / "missing.db"

    with pytest.raises(ValueError, match="missing event store"):
        public_view_source_root(missing)
    assert not missing.exists()
